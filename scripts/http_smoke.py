#!/usr/bin/env python3
"""HTTP smoke driver for a running drill server (used by scripts/ and CI).

Usage: python3 scripts/http_smoke.py [base_url]
Drives the full API flow: topology -> feasible plan -> injected failures at
each of the three phases (material write / listener start / link verification)
with real rollback and recovery evidence -> retry gating -> completion ->
live probes -> unsolvable diagnostic -> page/static assets.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.request
import urllib.error

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"


def call(path: str, payload=None, expect: int | None = None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    method = "POST" if payload is not None else "GET"
    req = urllib.request.Request(
        BASE + path,
        data=data,
        headers={"Content-Type": "application/json"},
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            status = resp.status
    except urllib.error.HTTPError as exc:
        body = json.loads(exc.read().decode("utf-8"))
        status = exc.code
    if expect is not None:
        assert status == expect, f"{path} expected {expect} got {status}: {body}"
    else:
        assert status == 200, f"{path} got {status}: {body}"
    return body


def get_raw(path: str) -> bytes:
    with urllib.request.urlopen(BASE + path, timeout=10) as resp:
        return resp.read()


def assert_rolled_back(failed: dict, phase: str, baseline_states: dict) -> dict:
    session = failed["session"]
    assert session["status"] == "failed", session["status"]
    assert session["last_failure_phase"] == phase
    ev = session["events"][-1]
    assert ev["phase"] == phase and ev["ok"] is False
    # Live node is back on the previous-step configuration.
    assert failed["live_states"] == baseline_states, failed["live_states"]
    recovery = session["recovery"]
    assert recovery["confirmed"] is True
    assert recovery["self_probe"]["ok"] is True
    assert all(p["ok"] for p in recovery["link_probes"]), recovery
    print(f"    rollback+recovery confirmed for phase={phase}")
    return recovery


def main() -> int:
    health = None
    for _ in range(60):
        try:
            health = call("/api/healthz")
            break
        except Exception:
            time.sleep(0.5)
    if health is None:
        print("FAIL: server never became healthy", file=sys.stderr)
        return 1
    print("[1] healthz:", health["ok"], health["live_states"])
    assert health["ok"] is True

    topo = call("/api/topology")
    links = topo["default_selected"]
    print("[2] topology nodes:", [n["id"] for n in topo["nodes"]],
          "candidate links:", len(topo["candidate_links"]))
    assert len(topo["nodes"]) == 4 and len(topo["candidate_links"]) == 12
    baseline = {n["id"]: 0 for n in topo["nodes"]}

    plan_resp = call("/api/plan", {"links": links, "cap": 4})
    session = plan_resp["session"]
    plan = session["plan"]
    print("[3] plan: feasible=%s reloads=%s peak=%s required=%s"
          % (plan["feasible"], plan["reload_count"], plan["peak_dual"], plan["required_cap"]))
    assert plan["feasible"] and plan["reload_count"] == 8 and plan["peak_dual"] == 4

    # ---- [4] material-write failure (legacy boolean injection) -------------
    fail_resp = call("/api/step", {"inject_failure": True})
    failed = fail_resp["session"]
    print("[4] material_write failure -> status=%s index=%s" % (failed["status"], failed["index"]))
    print("    error:", failed["last_error"])
    assert failed["index"] == 0 and "写入中断" in failed["last_error"]
    assert_rolled_back(fail_resp, "material_write", baseline)

    retried = call("/api/step", {"inject_failure": False})["session"]
    print("[5] retry -> status=%s index=%s" % (retried["status"], retried["index"]))
    assert retried["status"] == "ready" and retried["index"] == 1

    # ---- [6] listener-start failure on the next step -----------------------
    states_after_one = call("/api/state")["live_states"]
    fail2 = call("/api/step", {"fault_phase": "listener_start"})
    print("[6] listener_start failure -> status=%s" % fail2["session"]["status"])
    assert_rolled_back(fail2, "listener_start", states_after_one)
    bad_phase = call("/api/step", {"fault_phase": "bogus"}, expect=400)
    assert bad_phase["ok"] is False
    print("    unknown fault phase rejected with 400")

    # ---- [7] verify-phase failure (real link outage) then rollback ---------
    fail3 = call("/api/step", {"fault_phase": "verify"})
    s3 = fail3["session"]
    print("[7] verify failure -> status=%s" % s3["status"])
    ev3 = s3["events"][-1]
    bad_probes = [p for p in ev3["probes"] if not p["ok"]]
    assert bad_probes and all(p.get("injected") for p in bad_probes)
    assert any("ConnectionRefused" in (p.get("error") or "") for p in bad_probes)
    assert_rolled_back(fail3, "verify", states_after_one)

    # ---- [8] retry gate: broken restored config blocks retry (409) ---------
    # We cannot mutate container files over HTTP, so instead verify the gate's
    # happy path contract: a failed session retries once recovery is confirmed.
    retried2 = call("/api/step", {})["session"]
    print("[8] retry after confirmed recovery -> index=%s status=%s"
          % (retried2["index"], retried2["status"]))
    assert retried2["index"] == 2

    session = retried2
    steps = 0
    while session["status"] != "completed":
        session = call("/api/step", {})["session"]
        steps += 1
    print("[9] completed after %s further steps; index=%s" % (steps, session["index"]))
    assert session["status"] == "completed" and session["index"] == 8
    for e in session["events"]:
        if e["ok"]:
            assert all(p["ok"] for p in e["probes"]), e["error"]

    state = call("/api/state")
    print("[10] final live states:", state["live_states"])
    assert all(v == 3 for v in state["live_states"].values())

    probes = call("/api/probe", {})["probes"]
    for p in probes:
        print("    probe", p["key"], p["ok"], p["server_issuer"], "->", p["client_issuer"])
    assert all(p["ok"] and p["server_issuer"] == "DRILL-NEW-CA"
               and p["client_issuer"] == "DRILL-NEW-CA" for p in probes)

    page = get_raw("/").decode("utf-8")
    assert "双向 TLS 换根演练台" in page
    js = get_raw("/static/app.js")
    css = get_raw("/static/styles.css")
    assert b"generatePlan" in js and b"state-badge" in css
    assert b"faultMode" in js and b"recovery-box" in css
    print("[11] page + static assets served OK")

    bad = call("/api/plan", {"links": links, "cap": 2})["session"]["plan"]
    print("[12] cap=2 -> feasible=%s required_cap=%s" % (bad["feasible"], bad["required_cap"]))
    assert bad["feasible"] is False and bad["required_cap"] == 4 and bad["reason"]

    print("HTTP SMOKE OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
