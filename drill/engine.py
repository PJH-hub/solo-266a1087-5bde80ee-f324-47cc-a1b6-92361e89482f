"""Session state machine for step-by-step plan execution.

A session owns one generated plan and the execution cursor ``index`` (number
of steps successfully committed).  Executing the next step is a transaction:

  1. reload exactly the plan's one node (optionally with an injected failure
     at the material-write or listener-start phase);
  2. on any reload failure the node runtime has already restored the previous
     committed cert/key/trust and restarted the previous listener; the engine
     then re-verifies the restored configuration with fresh mTLS connections;
  3. on a successful reload, every selected link is probed with a fresh real
     mTLS connection.  If any probe fails (including an injected link outage),
     the node is rolled back to the previous step's configuration as well;
  4. the step is only marked complete when *all* selected links pass their
     fresh mTLS probes against the new configuration;
  5. after a failure the cursor does not advance and the session enters
     ``failed``.  A retry is accepted only after a fresh re-check confirms the
     node accepts new mTLS connections with the restored (previous-step)
     configuration; otherwise the retry is refused (HTTP 409).
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from typing import Any

from .nodes import (
    DrillWorld,
    NodeReloadError,
    PHASE_LABELS,
    PHASE_LISTENER_START,
    PHASE_MATERIAL_WRITE,
    PHASE_VERIFY,
    ProbeResult,
)
from .planner import Plan, make_plan


class NoActiveSession(RuntimeError):
    pass


class RecoveryNotConfirmed(RuntimeError):
    """Raised when a retry is blocked because rollback recovery is unproven."""


@dataclass
class Session:
    session_id: str
    links: list[str]
    cap: int
    plan: Plan
    index: int = 0
    status: str = "ready"  # ready | failed | completed
    events: list[dict[str, Any]] = field(default_factory=list)
    failed_step: int | None = None
    last_error: str | None = None
    last_failure_phase: str | None = None
    # Recovery evidence from the most recent failure of ``failed_step``.
    recovery: dict[str, Any] | None = None
    _attempts: dict[int, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "links": self.links,
            "cap": self.cap,
            "plan": self.plan.to_dict(),
            "index": self.index,
            "status": self.status,
            "events": self.events,
            "failed_step": self.failed_step,
            "last_error": self.last_error,
            "last_failure_phase": self.last_failure_phase,
            "recovery": self.recovery,
        }


class DrillEngine:
    def __init__(self, world: DrillWorld):
        self.world = world
        self._lock = threading.RLock()
        self.session: Session | None = None

    # ------------------------------------------------------------------ session
    def create_session(self, link_keys: list[str], cap: int) -> Session:
        with self._lock:
            plan = make_plan(link_keys, cap)
            # Every new plan starts from the physical baseline A config.
            self.world.reset_initial()
            self.session = Session(
                session_id=uuid.uuid4().hex[:12],
                links=list(link_keys),
                cap=int(cap),
                plan=plan,
            )
            return self.session

    def reset(self) -> None:
        with self._lock:
            self.world.reset_initial()
            self.session = None

    def require_session(self) -> Session:
        if self.session is None:
            raise NoActiveSession("尚未生成迁移计划，请先勾选调用关系并生成计划。")
        return self.session

    # ------------------------------------------------------------- recovery I/O
    def _record_recovery(
        self,
        session: Session,
        node_id: str,
        reason: str,
        rollback_probe: ProbeResult | None = None,
    ) -> dict[str, Any]:
        """Probe the restored config with fresh mTLS connections and persist it."""
        try:
            self_probe = rollback_probe or self.world.probe_self(node_id)
        except Exception as exc:  # pragma: no cover - defensive
            self_probe = ProbeResult(
                key=f"{node_id}-><self>", source=node_id, target=node_id,
                ok=False, error=f"{type(exc).__name__}: {exc}",
            )
        link_probes = self.world.probe_all(session.links)
        recovery = {
            "node_id": node_id,
            "reason": reason,
            "self_probe": self_probe.to_dict(),
            "link_probes": [p.to_dict() for p in link_probes],
            "live_states": self.world.state_dict(),
            "confirmed": bool(
                self_probe.ok and all(p.ok for p in link_probes)
            ),
        }
        session.recovery = recovery
        return recovery

    # ------------------------------------------------------------------ execute
    def execute_next(
        self,
        inject_failure: bool = False,
        fault_phase: str | None = None,
    ) -> Session:
        with self._lock:
            session = self.require_session()
            if not session.plan.feasible:
                raise RuntimeError("当前计划无解，不能执行；请调整上限或调用关系后重新生成。")
            if session.status == "completed":
                return session

            step_index = session.index

            # Retry gate: a failed step may be retried only after the restored
            # previous-step configuration has been re-verified with fresh
            # mTLS connections.  Re-check on every attempt while failed.
            if session.status == "failed":
                if session.failed_step != step_index:  # pragma: no cover - defensive
                    raise RecoveryNotConfirmed("失败步骤与游标不一致，请重置演练后重试。")
                recovery = self._record_recovery(
                    session,
                    session.plan.steps[step_index].node_id,
                    reason="重试前恢复复测",
                )
                if not recovery["confirmed"]:
                    raise RecoveryNotConfirmed(
                        "上一步配置的恢复尚未通过实测：该节点还不能用上一步配置接受新的双向 "
                        "TLS 连接，暂不允许重试本步。请先检查节点监听与证书材料后再试。"
                    )

            step = session.plan.steps[step_index]
            attempt = session._attempts.get(step_index, 0) + 1
            session._attempts[step_index] = attempt
            if inject_failure and fault_phase is None:
                fault_phase = PHASE_MATERIAL_WRITE
            event: dict[str, Any] = {
                "seq": len(session.events) + 1,
                "step_index": step_index,
                "node_id": step.node_id,
                "node_label": step.node_label,
                "title": step.title,
                "attempt": attempt,
                "inject_failure": bool(inject_failure) or fault_phase is not None,
                "fault_phase": fault_phase,
                "ok": False,
                "phase": "reload",
                "error": None,
                "probes": [],
                "rollback_check": None,
                "post_failure_probes": [],
                "recovery": None,
                "live_states": self.world.state_dict(),
            }

            # --------------------------------------------------- 1. node reload
            try:
                self.world.reload_node(
                    step.node_id,
                    step.to_state,
                    inject_failure=inject_failure,
                    fault_phase=fault_phase,
                    # The new bundle stays pending until link probes confirm it.
                    auto_commit=False,
                )
            except NodeReloadError as exc:
                return self._fail_step(
                    session,
                    event,
                    phase=getattr(exc, "phase", PHASE_MATERIAL_WRITE),
                    error=str(exc),
                    rolled_back_by_node=True,
                )
            except OSError as exc:
                # Any unexpected listener/IO failure still must not leave the
                # node on a half-swapped configuration.
                self.world.rollback_node(step.node_id)
                return self._fail_step(
                    session,
                    event,
                    phase=PHASE_LISTENER_START,
                    error=f"{type(exc).__name__}: {exc}",
                    rolled_back_by_node=False,
                )

            # ---------------- 2. fresh mTLS verification of every selected link
            if fault_phase == PHASE_VERIFY:
                # Real one-shot link outage: refuse the TCP connection of the
                # first selected link that touches the reloaded node (falling
                # back to the first selected link).
                target_key = self._pick_verify_failure_link(session, step.node_id)
                self.world.arm_probe_refusal(target_key)

            probes: list[ProbeResult] = self.world.probe_all(session.links)
            event["probes"] = [p.to_dict() for p in probes]
            event["live_states"] = self.world.state_dict()
            probe_failures = [p for p in probes if not p.ok]
            if probe_failures:
                injected = any(getattr(p, "injected", False) for p in probe_failures)
                prefix = "注入链路中断，" if injected else ""
                error = (
                    f"{prefix}重载后有 {len(probe_failures)}/{len(probes)} 条选定链路 "
                    "双向 TLS 实测失败："
                    + "；".join(f"{p.key}({p.error})" for p in probe_failures)
                    + "。本步不予确认，编排器已把该节点恢复到上一步配置。"
                )
                # Physically roll the node back to the previous step, then
                # gather fresh recovery evidence on the restored configuration.
                self.world.rollback_node(step.node_id)
                return self._fail_step(
                    session,
                    event,
                    phase=PHASE_VERIFY,
                    error=error,
                    rolled_back_by_node=False,
                )

            # ---------------- 3. all links green on the new config: commit
            self.world.commit_node_reload(step.node_id)
            event["ok"] = True
            event["phase"] = "done"
            event["error"] = None
            event["live_states"] = self.world.state_dict()
            session.events.append(event)
            session.last_error = None
            session.last_failure_phase = None
            session.failed_step = None
            session.recovery = None
            session.index = step_index + 1
            if session.index >= len(session.plan.steps):
                session.status = "completed"
            else:
                session.status = "ready"
            return session

    def _pick_verify_failure_link(self, session: Session, node_id: str) -> str:
        for key in session.links:
            src, dst = key.split("->", 1)
            if node_id in (src, dst):
                return key
        return session.links[0]

    def _fail_step(
        self,
        session: Session,
        event: dict[str, Any],
        *,
        phase: str,
        error: str,
        rolled_back_by_node: bool,
    ) -> Session:
        """Common failure path: record evidence, verify recovery, halt cursor."""
        node_id = event["node_id"]
        event["phase"] = phase
        event["phase_label"] = PHASE_LABELS.get(phase, phase)
        event["error"] = error
        event["rolled_back_by_node"] = rolled_back_by_node
        # Fresh mTLS evidence that the restored previous-step config works.
        recovery = self._record_recovery(
            session, node_id, reason=f"{PHASE_LABELS.get(phase, phase)}失败后的恢复实测"
        )
        event["recovery"] = recovery
        # Backward-compatible field names used by the first UI revision.
        event["rollback_check"] = recovery["self_probe"]
        event["post_failure_probes"] = recovery["link_probes"]
        event["live_states"] = recovery["live_states"]
        session.events.append(event)
        session.status = "failed"
        session.failed_step = event["step_index"]
        session.last_error = error
        session.last_failure_phase = phase
        return session

    def probe_current_links(self, link_keys: list[str] | None = None) -> list[ProbeResult]:
        with self._lock:
            keys = link_keys
            if keys is None:
                keys = self.require_session().links
            return self.world.probe_all(keys)
