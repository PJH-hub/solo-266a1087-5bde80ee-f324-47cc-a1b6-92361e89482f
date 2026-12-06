/* mTLS root-rotation drill console — vanilla JS, no build step. */
(function () {
  "use strict";

  const MATRIX = [
    [1, 1, 0, 0],
    [1, 1, 1, 0],
    [0, 1, 1, 1],
    [0, 0, 1, 1],
  ];
  const STATE_KEYS = ["A", "B", "C", "D"];
  const PHASE_LABELS = {
    material_write: "写入证书/私钥/信任根材料",
    listener_start: "用新配置启动监听",
    verify: "选定链路双向 TLS 实测",
  };

  const $ = (id) => document.getElementById(id);

  const state = {
    topo: null,
    liveStates: {},
    ports: {},
    selected: new Set(),
    session: null,
    probeMap: new Map(),
    busy: false,
  };

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  async function api(path, options) {
    const res = await fetch(path, Object.assign(
      { headers: { "Content-Type": "application/json" } },
      options || {}
    ));
    let data = null;
    try { data = await res.json(); } catch (_) { /* non-json */ }
    if (!res.ok || (data && data.ok === false)) {
      const err = new Error((data && data.error) || ("HTTP " + res.status));
      err.data = data;
      throw err;
    }
    return data;
  }

  function setBusy(busy) {
    state.busy = busy;
    ["btnPlan", "btnStep", "btnRetry", "btnRetryFail", "btnProbeAll", "btnReset", "btnRefresh"]
      .forEach((id) => { const el = $(id); if (el) el.disabled = busy; });
  }

  function linkLabel(key) {
    const link = state.topo && state.topo.candidate_links.find((l) => l.key === key);
    if (link) return link.source_label + " → " + link.target_label;
    const parts = key.split("->");
    return parts.length === 2 ? parts[0] + " → " + parts[1] : key;
  }

  function stateInfo(s) {
    return (state.topo && state.topo.state_info[String(s)]) || {
      key: STATE_KEYS[s] || "?", name: "状态 " + s, color: "#64748b",
      cert_label: "-", trust_label: "-",
    };
  }

  /* ------------------------------------------------------------ rendering */

  function renderNodes() {
    const grid = $("nodeGrid");
    if (!state.topo) return;
    grid.innerHTML = state.topo.nodes.map((n) => {
      const s = state.liveStates[n.id] ?? 0;
      const info = stateInfo(s);
      const port = state.ports[n.id];
      return `
        <div class="node-card" style="--st:${info.color}">
          <div class="nc-top">
            <div>
              <div class="nc-name">${escapeHtml(n.label)}</div>
              <div class="nc-id">${escapeHtml(n.id)}</div>
            </div>
            <span class="role-tag role-${n.role}">${escapeHtml(n.role_label)}</span>
          </div>
          <div>
            <span class="state-badge" style="background:${info.color}"><span class="dot"></span>${info.key} · ${escapeHtml(info.name)}</span>
          </div>
          <div class="nc-meta">
            <div>证书：<b>${escapeHtml(info.cert_label)}</b></div>
            <div>信任：<b>${escapeHtml(info.trust_label)}</b></div>
          </div>
          <div class="nc-port">listener 127.0.0.1:${port || "-"} · mTLS CERT_REQUIRED</div>
        </div>`;
    }).join("");

    const badge = $("envBadge");
    const anyPort = Object.values(state.ports).some((p) => p);
    badge.textContent = anyPort ? "环境就绪 · 4 个 mTLS 节点在线" : "环境初始化中…";
    badge.classList.toggle("down", !anyPort);
  }

  function renderLinkGroups() {
    const root = $("linkGroups");
    const groups = new Map();
    (state.topo.candidate_links || []).forEach((link) => {
      if (!groups.has(link.group)) groups.set(link.group, []);
      groups.get(link.group).push(link);
    });
    root.innerHTML = Array.from(groups.entries()).map(([group, links]) => `
      <div class="link-group">
        <h4>${escapeHtml(group)}</h4>
        ${links.map((l) => `
          <label class="link-check">
            <input type="checkbox" data-link="${l.key}" ${state.selected.has(l.key) ? "checked" : ""}>
            <span class="lk-name">${escapeHtml(l.source_label)}</span>
            <span class="lk-arrow">→</span>
            <span class="lk-name">${escapeHtml(l.target_label)}</span>
            <span class="muted" style="font-family:monospace;font-size:11px">${l.key}</span>
          </label>`).join("")}
      </div>`).join("");

    root.querySelectorAll('input[data-link]').forEach((box) => {
      box.addEventListener("change", () => {
        const key = box.dataset.link;
        if (box.checked) state.selected.add(key); else state.selected.delete(key);
        updateSelectedCount();
      });
    });
    updateSelectedCount();
  }

  function updateSelectedCount() {
    $("selectedCount").textContent = `已选 ${state.selected.size} 条`;
  }

  function renderCompat() {
    const body = $("compatBody");
    body.innerHTML = MATRIX.map((row, i) => `
      <tr>
        <th style="background:#f8fafc">${STATE_KEYS[i]}</th>
        ${row.map((v) => `<td class="${v ? "yes" : "no"}">${v ? "✓" : "✗"}</td>`).join("")}
      </tr>`).join("");
  }

  function probeRowHtml(p) {
    return `
      <div class="probe-row ${p.ok ? "pr-ok" : "pr-bad"}">
        <span class="probe-link-name">${escapeHtml(linkLabel(p.key))}</span>
        <span class="pr-icon">${p.ok ? "✓ 新连接已建立" : "✗ 连接失败"}</span>
        <span class="probe-link-detail">${p.ok ? escapeHtml(p.detail || "") : escapeHtml(p.error || "未知错误")}</span>
      </div>`;
  }

  function mergeProbesFromSession() {
    const s = state.session;
    if (!s) return;
    (s.events || []).forEach((ev) => {
      (ev.probes || []).forEach((p) => state.probeMap.set(p.key, p));
      (ev.post_failure_probes || []).forEach((p) => state.probeMap.set(p.key, p));
      if (ev.recovery && Array.isArray(ev.recovery.link_probes)) {
        ev.recovery.link_probes.forEach((p) => state.probeMap.set(p.key, p));
      }
    });
  }

  function renderProbeList() {
    const root = $("probeList");
    const keys = state.session ? state.session.links : Array.from(state.selected);
    if (!keys.length) {
      root.innerHTML = '<p class="muted">尚未勾选调用关系。</p>';
      return;
    }
    const rows = keys.map((key) => {
      const p = state.probeMap.get(key);
      if (!p) {
        return `<div class="probe-row" style="opacity:.75">
          <span class="probe-link-name">${escapeHtml(linkLabel(key))}</span>
          <span class="pr-icon muted">待实测</span>
          <span class="probe-link-detail">执行步骤或点击“立即实测”后发起全新 mTLS 连接</span>
        </div>`;
      }
      return probeRowHtml(p);
    });
    const okCount = keys.filter((k) => (state.probeMap.get(k) || {}).ok).length;
    root.innerHTML =
      `<div class="muted" style="margin-bottom:2px">最近实测：${okCount}/${keys.length} 条链路 mTLS 正常</div>` +
      rows.join("");
  }

  function stepRowHtml(step, k, status) {
    const st = stateInfo(step.to_state);
    const cls = status === "done" ? "row-done" : status === "current" ? "row-current" : status === "failed" ? "row-failed" : "";
    const icon = status === "done" ? "✓" : status === "failed" ? "✕" : (k + 1);
    const statusText = {
      done: '<span class="ss-done">已完成</span>',
      current: '<span class="ss-current">待执行</span>',
      failed: '<span class="ss-failed">失败停留</span>',
      pending: '<span class="ss-pending">排队中</span>',
    }[status];
    const changes = step.changes.map((c) => c === "cert" ? "换证书" : "换信任根").join(" + ");
    return `
      <tr class="${cls}">
        <td><span class="step-idx">${icon}</span></td>
        <td><b>${escapeHtml(step.node_label)}</b><br><span class="muted" style="font-family:monospace;font-size:11px">${step.node_id}</span></td>
        <td>${escapeHtml(step.title)}</td>
        <td>
          <span class="state-pill" style="background:${stateInfo(step.from_state).color}">${STATE_KEYS[step.from_state]}</span>
          <span class="flow-arrow">→</span>
          <span class="state-pill" style="background:${st.color}">${STATE_KEYS[step.to_state]}</span>
          <div class="muted" style="font-size:11px;margin-top:3px">${escapeHtml(changes)}</div>
        </td>
        <td><span class="dual-num ${step.dual_after >= 2 ? "hot" : ""}">${step.dual_after}</span> 台</td>
        <td class="step-status-cell">${statusText}</td>
      </tr>`;
  }

  function renderPlan() {
    const card = $("planCard");
    const s = state.session;
    if (!s || !s.plan) { card.hidden = true; return; }
    card.hidden = false;
    const p = s.plan;
    const statusEl = $("planStatus");
    const body = $("planBody");

    if (!p.feasible) {
      statusEl.textContent = "无解";
      statusEl.className = "plan-status bad";
      body.innerHTML = `
        <div class="alert alert-bad">
          <h3>⚠ 不存在满足“双根并存上限 K=${p.requested_cap}”的逐步重载计划</h3>
          <p>${escapeHtml(p.reason)}</p>
          <div class="alert-actions">
            <button class="btn btn-primary" id="btnFixCap" type="button">把上限改为 ${p.required_cap}，重新生成计划</button>
            <button class="btn btn-ghost" id="btnScrollLinks" type="button">回到调用关系勾选</button>
          </div>
        </div>`;
      $("btnFixCap").addEventListener("click", () => {
        $("capInput").value = p.required_cap;
        generatePlan();
      });
      $("btnScrollLinks").addEventListener("click", () => {
        $("linkGroups").scrollIntoView({ behavior: "smooth", block: "center" });
      });
      $("runCard").hidden = true;
      return;
    }

    statusEl.textContent = `计划可行 · 共 ${p.reload_count} 次重载`;
    statusEl.className = "plan-status ok";
    const headroom = p.requested_cap - p.peak_dual;
    const over = p.peak_dual > p.requested_cap;
    body.innerHTML = `
      <div class="stat-tiles">
        <div class="stat-tile"><div class="st-label">选定链路</div><div class="st-value">${p.link_keys.length}</div><div class="st-sub">归并依赖边 ${p.edge_count} 条</div></div>
        <div class="stat-tile accent-blue"><div class="st-label">计划重载次数</div><div class="st-value">${p.reload_count}</div><div class="st-sub">每步仅重载 1 个节点</div></div>
        <div class="stat-tile accent-amber"><div class="st-label">双根并存峰值</div><div class="st-value">${p.peak_dual}</div><div class="st-sub">全局最低理论峰值 ${p.required_cap}</div></div>
        <div class="stat-tile ${over ? "over" : "accent-green"}"><div class="st-label">上限 K / 余量</div><div class="st-value">${p.requested_cap}</div><div class="st-sub">峰值余量 ${headroom}</div></div>
      </div>
      <div class="table-wrap">
        <table class="plan-table">
          <thead><tr><th>#</th><th>节点</th><th>重载动作</th><th>状态 A→D</th><th>执行后双根数</th><th>状态</th></tr></thead>
          <tbody>
            ${p.steps.map((step, k) => {
              let st;
              if (s.status === "completed" || k < s.index) st = "done";
              else if (k === s.index) st = s.status === "failed" ? "failed" : "current";
              else st = "pending";
              return stepRowHtml(step, k, st);
            }).join("")}
          </tbody>
        </table>
      </div>
      <p class="hint">计划由状态图 BFS 求得（256 种全局状态），在“每步后全部链路兼容且双根数 ≤ K”的约束下重载次数最少；表中“执行后双根数”即该步提交后的 B/C 节点数。</p>`;
    renderRun();
  }

  function probeMiniHtml(probes) {
    if (!probes || !probes.length) return "";
    return `<div class="probe-mini">${probes.map(probeRowHtml).join("")}</div>`;
  }

  function recoveryBoxHtml(rec) {
    if (!rec) return "";
    const bad = !rec.confirmed;
    const self = rec.self_probe || {};
    const links = rec.link_probes || [];
    const okCount = links.filter((p) => p.ok).length;
    const head = bad
      ? `<span class="rec-bad-tag">✗ 恢复未确认</span>`
      : `<span class="rec-ok-tag">✓ 恢复已确认</span>`;
    return `
      <div class="recovery-box ${bad ? "rec-bad" : ""}">
        <div class="recovery-head">
          ↩ ${head}
          <span class="muted" style="font-weight:500">${escapeHtml(rec.reason || "恢复实测")}（全新双向 TLS 连接）</span>
        </div>
        <div class="rb-check">节点自身 mTLS 自检：${self.ok
          ? "通过 —— 已用上一步配置接受新连接"
          : "未通过：" + escapeHtml(self.error || "未知错误")}</div>
        <div class="rb-check">选定链路恢复复测：${okCount}/${links.length} 条通过</div>
        ${probeMiniHtml(links)}
      </div>`;
  }

  function renderEventLog() {
    const log = $("eventLog");
    const s = state.session;
    if (!s || !s.events.length) {
      log.innerHTML = '<p class="muted">尚未执行任何步骤。</p>';
      return;
    }
    log.innerHTML = s.events.map((ev) => {
      const ok = ev.ok;
      let extra = "";
      if (ev.error) {
        const phaseText = PHASE_LABELS[ev.phase] || ev.phase_label || ev.phase || "未知环节";
        extra += `<div class="rb-check">出错环节：<span class="phase-chip ${ev.phase === "verify" ? "phase-verify" : ""}">${escapeHtml(phaseText)}</span></div>`;
        extra += `<div class="event-error">${escapeHtml(ev.error)}</div>`;
      }
      if (ev.recovery) {
        extra += recoveryBoxHtml(ev.recovery);
      } else if (ev.rollback_check) {
        // Backward compatibility with older event payloads.
        const rb = ev.rollback_check;
        extra += `<div class="rb-check">↩ 回滚自检（${escapeHtml(ev.node_label)} 自身 mTLS）：${rb.ok ? "通过 —— 上一步配置已恢复并正常监听" : "未通过：" + escapeHtml(rb.error || "")}</div>`;
        if (ev.post_failure_probes && ev.post_failure_probes.length) {
          extra += `<div class="rb-check" style="font-weight:700">回滚后对全部选定链路复测（保留的上一步配置）：</div>` + probeMiniHtml(ev.post_failure_probes);
        }
      }
      if (ok) extra += probeMiniHtml(ev.probes);
      return `
        <div class="event ${ok ? "ev-ok" : "ev-fail"}">
          <div class="event-head">
            <span class="event-badge">${ok ? "成功" : "失败停留"}</span>
            <span class="event-title">第 ${ev.step_index + 1} 步 · ${escapeHtml(ev.node_label)}</span>
            <span class="event-meta">第 ${ev.attempt} 次尝试 · ${ev.inject_failure ? "故障注入" : "正常重载"} · 日志 #${ev.seq}</span>
          </div>
          <div class="event-title" style="margin-top:4px;font-weight:500;color:var(--ink-2)">${escapeHtml(ev.title)}</div>
          ${extra}
        </div>`;
    }).join("");
    log.scrollTop = log.scrollHeight;
  }

  function renderRun() {
    const card = $("runCard");
    const s = state.session;
    const p = s && s.plan;
    if (!s || !p || !p.feasible) { card.hidden = true; return; }
    card.hidden = false;

    const total = p.steps.length;
    const done = s.index;
    $("progressText").textContent = `已提交 ${done}/${total} 步`;
    $("progressBar").style.width = Math.round((done / total) * 100) + "%";

    const cur = $("currentStep");
    const alertBox = $("runAlert");
    const btnStep = $("btnStep");
    const btnRetry = $("btnRetry");
    const btnRetryFail = $("btnRetryFail");

    if (s.status === "completed") {
      cur.innerHTML = `🎉 <b>计划全部执行完成。</b> 4 台节点最终均出示 NEW CA 新证书且信任束仅含 NEW CA；最后一步后 ${p.link_keys.length} 条选定链路的全新双向 TLS 连接全部实测通过。`;
      alertBox.hidden = false;
      alertBox.className = "run-alert alert alert-ok";
      alertBox.innerHTML = `<h3>换根完成</h3><p>重载合计 ${p.reload_count} 次，双根并存峰值 ${p.peak_dual}（上限 K=${p.requested_cap}）。可点击“立即实测全部选定链路”再次验证当前线上状态，或“重置演练环境”重新演练。</p>`;
      btnStep.hidden = true;
      btnRetry.hidden = true;
      btnRetryFail.hidden = true;
    } else if (s.status === "failed") {
      const step = p.steps[s.failed_step != null ? s.failed_step : s.index];
      const phaseText = PHASE_LABELS[s.last_failure_phase] || s.last_failure_phase || "未知环节";
      const rec = s.recovery;
      const recLine = rec
        ? (rec.confirmed
          ? `<p class="hint" style="margin-top:6px;color:var(--ok)">✓ 恢复已确认：该节点正以上一步配置接受全新的双向 TLS 连接（自身自检通过，${(rec.link_probes || []).filter((x) => x.ok).length}/${(rec.link_probes || []).length} 条选定链路复测通过），可以重试本步。</p>`
          : `<p class="hint" style="margin-top:6px;color:var(--bad)">✗ 恢复尚未确认：上一步配置还未能通过全新双向 TLS 复测，重试会被后端拒绝；请先排查节点监听与证书材料。</p>`)
        : "";
      cur.innerHTML = `⏸ 停在 <b>第 ${s.index + 1} / ${total} 步</b>：${escapeHtml(step.title)}`;
      alertBox.hidden = false;
      alertBox.className = "run-alert alert alert-bad";
      alertBox.innerHTML = `<h3>本步失败，节点已恢复到上一步配置</h3>
        <p>出错环节：<span class="phase-chip ${s.last_failure_phase === "verify" ? "phase-verify" : ""}">${escapeHtml(phaseText)}</span></p>
        <p>${escapeHtml(s.last_error || "未知错误")}</p>
        ${recLine}
        <p class="hint" style="margin-top:6px">计划游标未前进（仍显示已提交 ${done}/${total} 步）；节点证书、私钥、信任根与监听均已回滚到本步执行前的配置，切换期间允许短暂断连。</p>`;
      btnStep.hidden = true;
      btnRetry.hidden = false;
      btnRetry.disabled = !!(rec && !rec.confirmed);
      btnRetryFail.hidden = false;
      btnRetryFail.disabled = !!(rec && !rec.confirmed);
    } else {
      const step = p.steps[s.index];
      cur.innerHTML = `▶ 下一步（第 ${s.index + 1} / ${total} 步）：${escapeHtml(step.title)}`;
      alertBox.hidden = true;
      alertBox.innerHTML = "";
      btnStep.hidden = false;
      btnStep.textContent = `执行第 ${s.index + 1} 步：${step.node_label} 重载`;
      btnRetry.hidden = true;
      btnRetryFail.hidden = true;
    }
    renderEventLog();
    renderProbeList();
  }

  function renderAll() {
    renderNodes();
    renderPlan();
    renderProbeList();
  }

  function updateLive(liveStates, ports) {
    if (liveStates) state.liveStates = liveStates;
    if (ports) state.ports = ports;
    renderNodes();
    renderProbeList();
  }

  function showFormError(msg) {
    $("planFormError").textContent = msg || "";
  }

  /* ------------------------------------------------------------ actions */

  async function generatePlan() {
    const links = Array.from(state.selected);
    const cap = parseInt($("capInput").value, 10);
    showFormError("");
    if (!links.length) { showFormError("请至少勾选一条调用关系。"); return; }
    if (!Number.isInteger(cap) || cap < 0 || cap > 4) {
      showFormError("双根并存上限必须是 0–4 的整数。"); return;
    }
    setBusy(true);
    try {
      const r = await api("/api/plan", { method: "POST", body: JSON.stringify({ links, cap }) });
      state.session = r.session;
      state.probeMap.clear();
      mergeProbesFromSession();
      updateLive(r.live_states, r.ports);
      renderLinkGroups();
      renderAll();
      $("planCard").scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (e) {
      showFormError("生成计划失败：" + e.message);
    } finally {
      setBusy(false);
    }
  }

  function consumeFaultMode() {
    // The fault selection is one-shot: consumed by the next execution.
    const el = $("faultMode");
    const mode = el ? el.value : "";
    if (el) el.value = "";
    return mode || null;
  }

  async function runStep(faultPhase) {
    if (state.busy) return;
    setBusy(true);
    try {
      const payload = { inject_failure: !!faultPhase };
      if (faultPhase) payload.fault_phase = faultPhase;
      const r = await api("/api/step", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      state.session = r.session;
      mergeProbesFromSession();
      updateLive(r.live_states, r.ports);
      renderAll();
    } catch (e) {
      if (e.data && e.data.code === "recovery_not_confirmed") {
        // Retry blocked by the backend gate: show the fresh failed recovery.
        if (e.data.session) state.session = e.data.session;
        if (e.data.live_states) updateLive(e.data.live_states, e.data.ports);
        mergeProbesFromSession();
        renderAll();
        alert("重试被拒绝：" + e.message);
      } else {
        alert("执行步骤失败：" + e.message);
      }
    } finally {
      setBusy(false);
    }
  }

  async function probeAllNow() {
    if (state.busy) return;
    setBusy(true);
    try {
      const links = state.session ? state.session.links : Array.from(state.selected);
      const r = await api("/api/probe", { method: "POST", body: JSON.stringify({ links }) });
      (r.probes || []).forEach((p) => state.probeMap.set(p.key, p));
      updateLive(r.live_states);
      renderProbeList();
    } catch (e) {
      alert("链路实测失败：" + e.message);
    } finally {
      setBusy(false);
    }
  }

  async function resetDrill() {
    if (!window.confirm("确定重置演练环境？\n\n当前计划与执行记录将清空，4 个节点会回到基线状态（旧证书 + 仅信任旧 CA）。")) return;
    setBusy(true);
    try {
      const r = await api("/api/reset", { method: "POST" });
      state.session = null;
      state.probeMap.clear();
      updateLive(r.live_states, r.ports);
      renderAll();
      $("runCard").hidden = true;
      $("planCard").hidden = true;
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (e) {
      alert("重置失败：" + e.message);
    } finally {
      setBusy(false);
    }
  }

  async function refreshTopology() {
    setBusy(true);
    try {
      const r = await api("/api/topology");
      state.topo = r;
      state.liveStates = r.live_states || {};
      state.ports = r.ports || {};
      renderLinkGroups();
      renderNodes();
      renderProbeList();
    } catch (e) {
      alert("刷新失败：" + e.message);
    } finally {
      setBusy(false);
    }
  }

  /* ------------------------------------------------------------ init */

  function bindStatic() {
    $("btnPlan").addEventListener("click", generatePlan);
    $("btnStep").addEventListener("click", () => {
      // The fault mode is one-shot: consumed by this attempt.
      runStep(consumeFaultMode());
    });
    $("btnRetry").addEventListener("click", () => runStep(null));
    $("btnRetryFail").addEventListener("click", () => runStep(consumeFaultMode() || "material_write"));
    $("btnProbeAll").addEventListener("click", probeAllNow);
    $("btnReset").addEventListener("click", resetDrill);
    $("btnRefresh").addEventListener("click", refreshTopology);

    document.querySelectorAll(".link-toolbar [data-select]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const mode = btn.dataset.select;
        if (mode === "all") state.selected = new Set(state.topo.candidate_links.map((l) => l.key));
        else if (mode === "none") state.selected.clear();
        else state.selected = new Set(state.topo.default_selected);
        renderLinkGroups();
      });
    });

    const cap = $("capInput");
    $("capMinus").addEventListener("click", () => {
      cap.value = Math.max(0, (parseInt(cap.value, 10) || 0) - 1);
    });
    $("capPlus").addEventListener("click", () => {
      cap.value = Math.min(4, (parseInt(cap.value, 10) || 0) + 1);
    });
    cap.addEventListener("input", () => {
      let v = parseInt(cap.value, 10);
      if (Number.isNaN(v)) return;
      cap.value = Math.max(0, Math.min(4, v));
    });
  }

  async function init() {
    bindStatic();
    renderCompat();
    try {
      const topo = await api("/api/topology");
      state.topo = topo;
      state.liveStates = topo.live_states || {};
      state.ports = topo.ports || {};
      state.selected = new Set(topo.default_selected || []);
      renderLinkGroups();
      renderNodes();
      renderProbeList();

      const st = await api("/api/state");
      if (st.session) {
        state.session = st.session;
        if (st.live_states) state.liveStates = st.live_states;
        if (st.ports) state.ports = st.ports;
        mergeProbesFromSession();
        renderAll();
      }
    } catch (e) {
      $("envBadge").textContent = "后端连接失败";
      $("envBadge").classList.add("down");
      document.body.insertAdjacentHTML(
        "beforeend",
        `<div style="position:fixed;left:50%;bottom:18px;transform:translateX(-50%);background:#b91c1c;color:#fff;padding:10px 18px;border-radius:10px;box-shadow:0 8px 24px rgba(0,0,0,.25);z-index:99">无法连接演练后端：${escapeHtml(e.message)}</div>`
      );
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
