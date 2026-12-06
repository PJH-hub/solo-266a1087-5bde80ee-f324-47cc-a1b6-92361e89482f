"""Live mTLS nodes and link probes.

Each built-in node is a real TLS server listening on ``127.0.0.1`` on an
ephemeral port.  The server presents the node's current leaf certificate and
requires a client certificate signed by one of the CAs in its current trust
bundle (``CERT_REQUIRED``).  A node reload swaps the PEM material under
``runtime/<node>/live`` and rebuilds the TLS listener on a fresh port.

Transaction semantics of a reload (see :meth:`NodeServer.reload_to`):

  * the previously *committed* PEM bundle (cert/key/trust) is snapshotted
    before anything is touched;
  * new material is written file by file with atomic ``os.replace`` and the
    old listener is torn down first, so a brief connection gap during the
    switch is expected and allowed;
  * a failure while writing the material or while bringing the new listener
    up restores the snapshot and brings the previous listener back;
  * the engine additionally calls :meth:`NodeServer.rollback_to_committed`
    when the post-reload mTLS verification fails, so a node never keeps a
    configuration whose step has not been confirmed.

``probe_link`` opens a *fresh* mutual-TLS connection from the source node's
current identity/trust to the target node's listener and exchanges a small
HTTP ping over the TLS channel.  Both directions of certificate verification
therefore really happen in the OpenSSL stack.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import threading
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .pki import Pki
from .topology import NODE_ORDER, NODES, STATE_A, STATE_INFO, TRUST_KIND, CERT_GENERATION


# Failure phases reported to the engine / UI.
PHASE_MATERIAL_WRITE = "material_write"
PHASE_LISTENER_START = "listener_start"
PHASE_VERIFY = "verify"

PHASE_LABELS = {
    PHASE_MATERIAL_WRITE: "写入证书/私钥/信任根材料",
    PHASE_LISTENER_START: "用新配置启动监听",
    PHASE_VERIFY: "选定链路双向 TLS 实测",
}


class NodeReloadError(RuntimeError):
    """Raised when a node reload fails and the node has rolled back.

    ``phase`` identifies the stage at which the failure happened
    (``material_write`` or ``listener_start``).  When raised, the node's
    cert/key/trust files and its listener are already back to the previous
    committed configuration.
    """

    def __init__(self, message: str, phase: str = PHASE_MATERIAL_WRITE):
        super().__init__(message)
        self.phase = phase


class NodeMaterialWriteError(NodeReloadError):
    """The new PEM material could not be fully written (e.g. key write)."""

    def __init__(self, message: str):
        super().__init__(message, phase=PHASE_MATERIAL_WRITE)


class NodeListenerStartError(NodeReloadError):
    """The new TLS listener could not be started with the new material."""

    def __init__(self, message: str):
        super().__init__(message, phase=PHASE_LISTENER_START)


@dataclass
class ProbeResult:
    key: str
    source: str
    target: str
    ok: bool
    detail: str = ""
    tls_version: str | None = None
    cipher: str | None = None
    server_issuer: str | None = None
    client_issuer: str | None = None
    server_subject: str | None = None
    error: str | None = None
    injected: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _rdn_cn(rdn: Any) -> str | None:
    """Extract the commonName from an ssl ``getpeercert()`` RDN structure."""
    try:
        for rdn_seq in rdn or ():
            for attr in rdn_seq:
                if isinstance(attr, tuple) and attr and attr[0] == "commonName":
                    return str(attr[1])
    except Exception:  # pragma: no cover - defensive
        return None
    return None


class _MtlsHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    # Silence default access logging; the drill records its own probes.
    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _handle(self) -> None:
        tls_socket = self.connection
        try:
            peer_cert = tls_socket.getpeercert() or {}
        except Exception:
            peer_cert = {}
        body = json.dumps(
            {
                "node": self.server.node_id,  # type: ignore[attr-defined]
                "role": NODES[self.server.node_id]["role"],  # type: ignore[attr-defined]
                "tls_version": tls_socket.version(),
                "cipher": (tls_socket.cipher() or [None])[0],
                "client_cert_subject_cn": _rdn_cn(peer_cert.get("subject")),
                "client_cert_issuer_cn": _rdn_cn(peer_cert.get("issuer")),
            },
            ensure_ascii=False,
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _handle  # type: ignore[assignment]
    do_POST = _handle  # type: ignore[assignment]


class TlsThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler],
                 context: ssl.SSLContext, node_id: str):
        self.tls_context = context
        self.node_id = node_id
        super().__init__(address, handler)

    def get_request(self):  # type: ignore[override]
        raw_sock, addr = self.socket.accept()
        try:
            tls_sock = self.tls_context.wrap_socket(raw_sock, server_side=True)
            return tls_sock, addr
        except Exception:
            try:
                raw_sock.close()
            except OSError:
                pass
            raise

    def handle_error(self, request, client_address):  # type: ignore[override]
        # Handshake failures from rejected peer certificates are expected when
        # probing negative cases; keep the console quiet.
        return


# Type alias for the material snapshots.
MaterialSnapshot = dict[str, Any]


class NodeServer:
    """One built-in node: PEM material on disk + a reloadable mTLS server."""

    def __init__(self, node_id: str, pki: Pki, runtime_dir: str | Path):
        if node_id not in NODES:
            raise KeyError(node_id)
        self.node_id = node_id
        self.pki = pki
        self.root = Path(runtime_dir) / node_id
        self.live_dir = self.root / "live"
        self.live_dir.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()
        self._httpd: TlsThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int | None = None
        self.state: int = STATE_A
        # Last *committed* material bundle, used to roll a failed reload back.
        self._last_committed: MaterialSnapshot | None = None
        # Bundle loaded by the latest reload but not yet confirmed by probes.
        self._pending_bundle: MaterialSnapshot | None = None

        self._install_material(self.state)
        self._start_listener()
        self._last_committed = self._snapshot_live()

    # ------------------------------------------------------------------ material
    def _cert_key(self) -> tuple[bytes, bytes]:
        return self.pki.leaf(self.node_id, CERT_GENERATION[self.state])

    def _write_atomic(self, name: str, payload: bytes | str) -> None:
        """Write ``live/name`` via a temp file + os.replace (atomic swap)."""
        target = self.live_dir / name
        tmp = self.live_dir / f".{name}.tmp-{os.getpid()}-{threading.get_ident()}"
        if isinstance(payload, bytes):
            tmp.write_bytes(payload)
        else:
            tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, target)

    def _state_json(self, state: int) -> str:
        return json.dumps(
            {
                "node_id": self.node_id,
                "state": state,
                "state_key": STATE_INFO[state]["key"],
                "cert_generation": CERT_GENERATION[state],
                "trust_kind": TRUST_KIND[state],
            },
            ensure_ascii=False,
            indent=2,
        )

    def _install_material(
        self, state: int, fail_key_write: bool = False
    ) -> MaterialSnapshot:
        """Write the PEM bundle for ``state``; optionally simulate a key-write failure.

        The failure happens *after* the new certificate and trust bundle have
        been written but before the private key is replaced, reproducing the
        reported "new cert written, key cannot be written" incident.  The
        on-disk bundle is then partially updated; the caller is responsible
        for restoring the committed snapshot.
        """
        cert_pem, key_pem = self.pki.leaf(self.node_id, CERT_GENERATION[state])
        trust_pem = self.pki.trust_bundle(TRUST_KIND[state])
        # New certificate lands first (the dangerous ordering from the bug
        # report): a crash after this leaves cert/trust new and key old.
        self._write_atomic("cert.pem", cert_pem)
        self._write_atomic("trust.pem", trust_pem)
        if fail_key_write:
            raise NodeMaterialWriteError(
                f"模拟写入中断：{NODES[self.node_id]['label']}（{self.node_id}）"
                " 的新证书与信任根已落盘，但新私钥 key.pem 写入失败（磁盘/权限故障），"
                "材料不完整，编排器将恢复上一步的证书、私钥与信任根。"
            )
        self._write_atomic("key.pem", key_pem)
        self._write_atomic("state.json", self._state_json(state))
        return {
            "state": state,
            "cert.pem": cert_pem,
            "key.pem": key_pem,
            "trust.pem": trust_pem,
            "state.json": self._state_json(state).encode("utf-8"),
        }

    def _snapshot_live(self) -> MaterialSnapshot:
        """Read the current on-disk committed bundle (used before a reload)."""
        return {
            "state": self.state,
            "cert.pem": (self.live_dir / "cert.pem").read_bytes(),
            "key.pem": (self.live_dir / "key.pem").read_bytes(),
            "trust.pem": (self.live_dir / "trust.pem").read_bytes(),
            "state.json": (self.live_dir / "state.json").read_bytes(),
        }

    def _restore_snapshot(self, snapshot: MaterialSnapshot) -> None:
        """Put a previously committed bundle back on disk."""
        for name in ("cert.pem", "key.pem", "trust.pem", "state.json"):
            self._write_atomic(name, snapshot[name])
        self.state = int(snapshot["state"])

    def _build_server_context(self, state: int) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_cert_chain(
            certfile=str(self.live_dir / "cert.pem"),
            keyfile=str(self.live_dir / "key.pem"),
        )
        ctx.load_verify_locations(cafile=str(self.live_dir / "trust.pem"))
        return ctx

    # ------------------------------------------------------------------ listener
    def _start_listener(self) -> None:
        ctx = self._build_server_context(self.state)
        httpd = TlsThreadingHTTPServer(
            ("127.0.0.1", 0), _MtlsHandler, ctx, self.node_id
        )
        self._httpd = httpd
        self.port = httpd.server_address[1]
        self._thread = threading.Thread(
            target=httpd.serve_forever,
            kwargs={"poll_interval": 0.02},
            name=f"mtls-node-{self.node_id}",
            daemon=True,
        )
        self._thread.start()

    def _simulate_listener_start_failure(self) -> None:
        """Raise deterministically while 'starting the new listener'.

        Binding an invalid port fails for every user (including root), so the
        simulation behaves the same inside the Docker container.
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            # Port -1 is invalid for every user (including root), so the
            # simulation behaves the same inside the Docker container.
            sock.bind(("127.0.0.1", -1))
        except (OSError, OverflowError) as exc:
            raise NodeListenerStartError(
                f"模拟监听启动失败：{NODES[self.node_id]['label']}（{self.node_id}）"
                f" 已加载新证书/私钥/信任根，但新 TLS 监听无法启动（{type(exc).__name__}: {exc}），"
                "编排器将恢复上一步配置并重新拉起旧监听。"
            ) from exc
        finally:
            sock.close()

    def _stop_listener(self) -> None:
        httpd, thread = self._httpd, self._thread
        self._httpd = None
        self._thread = None
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5)

    def shutdown(self) -> None:
        with self._lock:
            self._stop_listener()

    # ------------------------------------------------------------------ reload
    def reload_to(
        self,
        target_state: int,
        inject_failure: bool = False,
        fault_phase: str | None = None,
        auto_commit: bool = True,
    ) -> dict[str, Any]:
        """Reload this single node to ``target_state`` as one transaction.

        ``fault_phase`` selects a deterministic simulated failure:

          * ``material_write`` (also the legacy ``inject_failure=True``
            mode): the new cert/trust are written, then the private-key write
            fails;
          * ``listener_start``: material is fully written but the new TLS
            listener cannot be brought up.

        In every failure case the previous committed cert/key/trust bundle is
        restored on disk and the previous listener is restarted before the
        error propagates.  A brief listener gap during the switch is expected.

        With ``auto_commit=True`` (the default, used by environment resets and
        direct callers) the new bundle immediately becomes the rollback point.
        The engine passes ``auto_commit=False`` so that the previous committed
        bundle remains the rollback target until every selected link passes
        its fresh mTLS verification; it then calls :meth:`commit_reload`.
        """
        with self._lock:
            previous = self.state
            if target_state == previous and not inject_failure and fault_phase is None:
                return {"changed": False, "node_id": self.node_id, "state": previous}

            # Backward-compatible boolean injection == material-write failure.
            if inject_failure and fault_phase is None:
                fault_phase = PHASE_MATERIAL_WRITE

            # Snapshot the last good configuration before touching anything.
            committed = self._last_committed or self._snapshot_live()
            self._stop_listener()  # brief disconnection window starts here
            try:
                if fault_phase == PHASE_MATERIAL_WRITE:
                    # Raises after cert/trust were rewritten; disk is now a
                    # partial new bundle and must be restored below.
                    self._install_material(target_state, fail_key_write=True)
                else:
                    new_bundle = self._install_material(target_state)
                    if fault_phase == PHASE_LISTENER_START:
                        self._simulate_listener_start_failure()
                    self.state = target_state
                    self._start_listener()
            except NodeReloadError:
                # Real rollback: restore previous material, restart old
                # listener with the previous (committed) state.
                self._pending_bundle = None
                self._restore_snapshot(committed)
                try:
                    self._start_listener()
                except OSError as rb_exc:  # pragma: no cover - defensive
                    raise NodeReloadError(
                        f"回滚后监听仍无法启动：{rb_exc}", phase=PHASE_LISTENER_START
                    ) from rb_exc
                self._last_committed = self._snapshot_live()
                raise

            # The new listener is up on the new material.  External callers
            # commit immediately; the engine keeps the bundle pending until
            # link verification confirms the step.
            self.state = target_state
            if auto_commit:
                self._last_committed = new_bundle
                self._pending_bundle = None
            else:
                self._pending_bundle = new_bundle
            return {
                "changed": True,
                "node_id": self.node_id,
                "from_state": previous,
                "to_state": target_state,
                "port": self.port,
            }

    def commit_reload(self) -> None:
        """Promote the loaded configuration to the committed rollback point.

        Called by the engine only after all selected links pass their fresh
        mTLS probes against the new configuration.
        """
        with self._lock:
            pending = getattr(self, "_pending_bundle", None)
            if pending is not None:
                self._last_committed = pending
                self._pending_bundle = None

    def rollback_to_committed(self) -> dict[str, Any]:
        """Restore the last committed bundle and restart that listener.

        Used by the engine when the post-reload link verification fails: the
        new configuration was physically loaded but the step is not confirmed,
        so the node must go back to the previous step's configuration.
        """
        with self._lock:
            self._pending_bundle = None
            committed = self._last_committed
            if committed is None:  # pragma: no cover - always set in __init__
                committed = self._snapshot_live()
            self._stop_listener()
            self._restore_snapshot(committed)
            self._start_listener()
            self._last_committed = self._snapshot_live()
            return {
                "node_id": self.node_id,
                "state": self.state,
                "port": self.port,
            }

    def health_probe(self) -> ProbeResult:
        """Connect this node to itself with its current identity (rollback check)."""
        return _self_probe(self)


def _self_probe(node: NodeServer) -> ProbeResult:
    """mTLS self-connection used to confirm a rolled-back listener is healthy."""
    return _probe(
        key=f"{node.node_id}-><self>",
        source=node.node_id,
        target=node.node_id,
        source_live=node.live_dir,
        target_port=node.port or 0,
        target_hostname=node.node_id,
    )


def _build_client_context(live_dir: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(live_dir / "trust.pem"))
    ctx.load_cert_chain(
        certfile=str(live_dir / "cert.pem"),
        keyfile=str(live_dir / "key.pem"),
    )
    return ctx


def _probe(
    *,
    key: str,
    source: str,
    target: str,
    source_live: Path,
    target_port: int,
    target_hostname: str,
    timeout: float = 6.0,
    client_cert_pem: bytes | None = None,
    client_key_pem: bytes | None = None,
    trust_pem: bytes | None = None,
    refuse: bool = False,
) -> ProbeResult:
    """Perform one fresh mTLS GET /ping and return a structured result.

    With ``refuse=True`` the TCP connection is made against a port that is
    bound but not listening, producing a real ``ConnectionRefusedError`` so
    the "link physically down" path is exercised end to end.
    """
    result = ProbeResult(key=key, source=source, target=target, ok=False)
    raw: socket.socket | None = None
    tls: ssl.SSLSocket | None = None
    try:
        ctx = _build_client_context(source_live)
        if client_cert_pem is not None and client_key_pem is not None:
            # Negative tests may override the client identity.
            import tempfile

            with tempfile.TemporaryDirectory() as td:
                cdir = Path(td)
                (cdir / "cert.pem").write_bytes(client_cert_pem)
                (cdir / "key.pem").write_bytes(client_key_pem)
                if trust_pem is not None:
                    (cdir / "trust.pem").write_bytes(trust_pem)
                    ctx = _build_client_context(cdir)
                else:
                    ctx.load_cert_chain(
                        certfile=str(cdir / "cert.pem"), keyfile=str(cdir / "key.pem")
                    )
        if trust_pem is not None and client_cert_pem is None:
            import tempfile

            with tempfile.TemporaryDirectory() as td:
                tdir = Path(td)
                (tdir / "trust.pem").write_bytes(trust_pem)
                ctx.load_verify_locations(cafile=str(tdir / "trust.pem"))

        if refuse:
            # A bound-but-unlistened socket refuses immediately on Linux,
            # producing a real ConnectionRefusedError before any TLS work.
            gate = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                gate.bind(("127.0.0.1", 0))
                dead_port = gate.getsockname()[1]
            finally:
                gate.close()
            socket.create_connection(("127.0.0.1", dead_port), timeout=timeout)
            raise ConnectionRefusedError("injected link outage: port closed")

        raw = socket.create_connection(("127.0.0.1", target_port), timeout=timeout)
        tls = ctx.wrap_socket(raw, server_hostname=target_hostname)
        result.tls_version = tls.version()
        result.cipher = (tls.cipher() or [None])[0]
        server_peer = tls.getpeercert() or {}
        result.server_issuer = _rdn_cn(server_peer.get("issuer"))
        result.server_subject = _rdn_cn(server_peer.get("subject"))

        request = (
            f"GET /ping HTTP/1.1\r\nHost: {target_hostname}\r\n"
            "Connection: close\r\nX-Drill-Probe: mtls-root-rotation\r\n\r\n"
        ).encode("ascii")
        tls.sendall(request)
        chunks: list[bytes] = []
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        tls.close()
        tls = None
        raw = None

        payload = b"".join(chunks)
        header_blob, _, body = payload.partition(b"\r\n\r\n")
        status_line = header_blob.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        if b" 200 " not in status_line.encode("latin-1", "replace"):
            result.error = f"HTTP 状态异常: {status_line}"
            return result
        info = json.loads(body.decode("utf-8"))
        result.client_issuer = info.get("client_cert_issuer_cn")
        result.ok = True
        result.detail = (
            f"TLS {result.tls_version} / {result.cipher}；"
            f"对端证书签发 CA={result.server_issuer}，"
            f"本端证书被对端识别为 {result.client_issuer}"
        )
        return result
    except Exception as exc:  # any handshake / IO failure means the link is down
        result.injected = bool(refuse)
        result.error = f"{type(exc).__name__}: {exc}"
        result.detail = "mTLS 连接建立失败" + ("（注入的链路中断）" if refuse else "")
        return result
    finally:
        if tls is not None:
            try:
                tls.close()
            except OSError:
                pass
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass


class DrillWorld:
    """Owns the PKI and the four live node servers."""

    def __init__(self, data_dir: str | Path):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.pki = Pki(self.data_dir / "pki")
        self.lock = threading.RLock()
        self.nodes: dict[str, NodeServer] = {
            nid: NodeServer(nid, self.pki, self.data_dir / "runtime") for nid in NODE_ORDER
        }
        # One-shot injection: key of the next probe that must fail with a
        # real connection refusal.  Always consumed after one probe.
        self._refusal_key: str | None = None

    def state_dict(self) -> dict[str, int]:
        return {nid: self.nodes[nid].state for nid in NODE_ORDER}

    def state_tuple(self) -> tuple[int, ...]:
        return tuple(self.nodes[nid].state for nid in NODE_ORDER)

    def reset_initial(self) -> None:
        """Put every node back to the baseline A config (used by new plans)."""
        with self.lock:
            self._refusal_key = None
            for nid in NODE_ORDER:
                self.nodes[nid].reload_to(STATE_A)

    def reload_node(
        self,
        node_id: str,
        target_state: int,
        inject_failure: bool = False,
        fault_phase: str | None = None,
        auto_commit: bool = True,
    ):
        with self.lock:
            return self.nodes[node_id].reload_to(
                target_state,
                inject_failure=inject_failure,
                fault_phase=fault_phase,
                auto_commit=auto_commit,
            )

    def rollback_node(self, node_id: str) -> dict[str, Any]:
        with self.lock:
            return self.nodes[node_id].rollback_to_committed()

    def commit_node_reload(self, node_id: str) -> None:
        """Promote the node's loaded config after all link probes passed."""
        with self.lock:
            self.nodes[node_id].commit_reload()

    def arm_probe_refusal(self, link_key: str) -> None:
        """Make the next probe of ``link_key`` fail with a real refused connect."""
        with self.lock:
            self._refusal_key = link_key

    def disarm_probe_refusal(self) -> None:
        with self.lock:
            self._refusal_key = None

    def probe_link(self, key: str) -> ProbeResult:
        source_id, target_id = key.split("->", 1)
        source = self.nodes[source_id]
        target = self.nodes[target_id]
        with self.lock:
            refuse = self._refusal_key == key
            if refuse:
                # One-shot: never let the injection leak into recovery probes.
                self._refusal_key = None
        return _probe(
            key=key,
            source=source_id,
            target=target_id,
            source_live=source.live_dir,
            target_port=target.port or 0,
            target_hostname=target_id,
            refuse=refuse,
        )

    def probe_all(self, link_keys: list[str]) -> list[ProbeResult]:
        return [self.probe_link(key) for key in link_keys]

    def probe_self(self, node_id: str) -> ProbeResult:
        return _self_probe(self.nodes[node_id])

    def negative_old_client_probe(self, target_id: str) -> ProbeResult:
        """Connect to a node presenting an OLD-CA leaf and no special trust.

        Uses an independently issued old-CA client leaf against the target's
        current listener; a node that only trusts NEW (state D) must reject it.
        """
        client_cert, client_key = self.pki.leaf("negative-old-client", "old")
        target = self.nodes[target_id]
        # The client side trusts nothing relevant here; verification of the
        # *server* cert may fail first depending on the client trust bundle, so
        # supply a dual bundle for the client context to isolate server-side
        # client-cert enforcement.
        dual_trust = self.pki.trust_bundle("dual")
        return _probe(
            key=f"negative-old-client->{target_id}",
            source="negative-old-client",
            target=target_id,
            source_live=target.live_dir,  # unused when overrides given
            target_port=target.port or 0,
            target_hostname=target_id,
            client_cert_pem=client_cert,
            client_key_pem=client_key,
            trust_pem=dual_trust,
        )

    def shutdown(self) -> None:
        with self.lock:
            for node in self.nodes.values():
                node.shutdown()
