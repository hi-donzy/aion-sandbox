import {
  getOrCreateBrowserRing,
  getWebAuthnStatus,
  requireUserPresence,
  signRingSeal,
} from "/ring_crypto.js";

const state = {
  ringHandle: null,
  repoDir: window.localStorage.getItem("aion_sandbox_repo_dir") || "",
};

const els = {
  connDot: document.getElementById("conn-dot"),
  connBadge: document.getElementById("conn-badge"),
  refreshBtn: document.getElementById("refresh-btn"),
  banner: document.getElementById("banner"),
  judgeMode: document.getElementById("judge-mode"),
  remoteURL: document.getElementById("remote-url"),
  kernelInfo: document.getElementById("kernel-info"),
  baseState: document.getElementById("base-state"),
  enrolledCount: document.getElementById("enrolled-count"),
  enrollBtn: document.getElementById("enroll-btn"),
  ringID: document.getElementById("ring-id"),
  ringPub: document.getElementById("ring-pub"),
  webAuthnStatus: document.getElementById("webauthn-status"),
  repoForm: document.getElementById("repo-form"),
  repoInput: document.getElementById("repo-input"),
  pendingRev: document.getElementById("pending-rev"),
  pendingList: document.getElementById("pending-list"),
  logCount: document.getElementById("log-count"),
  logList: document.getElementById("log-list"),
};

function showBanner(msg, kind = "ok") {
  els.banner.textContent = msg;
  els.banner.className = `banner ${kind}`;
}

function clearBanner() {
  els.banner.className = "banner hidden";
  els.banner.textContent = "";
}

async function apiFetch(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  const text = await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }
  if (!res.ok) {
    throw new Error(data?.error || `HTTP ${res.status}`);
  }
  return data;
}

function repoQuery() {
  return state.repoDir ? `?repoDir=${encodeURIComponent(state.repoDir)}` : "";
}

async function initRing() {
  try {
    state.ringHandle = await getOrCreateBrowserRing("browser-edge-ring0");
    els.ringID.textContent = state.ringHandle.identity.ring_id;
    els.ringPub.textContent = state.ringHandle.identity.public_key_hex;
    els.ringPub.title = state.ringHandle.identity.public_key_hex;
  } catch (err) {
    els.ringID.textContent = "Unavailable";
    showBanner(`Ring init failed: ${err.message}`, "err");
  }
  els.webAuthnStatus.textContent = getWebAuthnStatus();
}

async function loadStatus() {
  try {
    const data = await apiFetch("/api/status");
    els.connDot.className = "brand-dot ok";
    els.connBadge.className = "badge ok";
    els.connBadge.textContent = "Connected";
    els.remoteURL.textContent = data.remote || "--";
    const arch = data.architecture || {};
    els.kernelInfo.textContent = `${arch.os || "AionOS"} / ${arch.kernel || "Bole"} ${arch.version || ""}`.trim();
    els.judgeMode.textContent = arch.judgeMode || "--";
    els.baseState.textContent = arch.baseState || "--";

    const rings = Array.isArray(data.rings) ? data.rings : [];
    const enrolled = state.ringHandle
      ? rings.some((r) => r.ring_id === state.ringHandle.identity.ring_id)
      : false;
    els.enrolledCount.textContent = `${rings.length}${enrolled ? " (this browser enrolled)" : ""}`;
  } catch (err) {
    els.connDot.className = "brand-dot err";
    els.connBadge.className = "badge err";
    els.connBadge.textContent = "Disconnected";
    showBanner(`Status error: ${err.message}`, "err");
  }
}

function renderPending(data) {
  els.pendingRev.textContent = `rev ${data.revision || "--"} · base ${data.base || "--"}`;
  els.pendingList.replaceChildren();

  const candidates = Array.isArray(data.candidates) ? data.candidates : [];
  if (candidates.length === 0) {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = "No pending verified proposals.";
    els.pendingList.appendChild(p);
    return;
  }

  for (const cand of candidates) {
    const proof = cand.proof || {};
    const brief = proof.brief || {};

    const card = document.createElement("div");
    card.className = "proposal";

    const head = document.createElement("div");
    head.className = "proposal-head";

    const title = document.createElement("div");
    title.className = "mono";
    title.textContent = `branch=${cand.branch_id}  goal=${cand.goal_id}`;

    const actions = document.createElement("div");
    actions.className = "proposal-actions";

    const collapseBtn = document.createElement("button");
    collapseBtn.className = "btn btn-primary";
    collapseBtn.type = "button";
    collapseBtn.textContent = "Sign & Collapse";
    collapseBtn.addEventListener("click", () => handleCollapse(cand, collapseBtn));

    const discardBtn = document.createElement("button");
    discardBtn.className = "btn btn-danger";
    discardBtn.type = "button";
    discardBtn.textContent = "Discard";
    discardBtn.addEventListener("click", () => handleDiscard(cand, discardBtn));

    actions.append(collapseBtn, discardBtn);
    head.append(title, actions);

    const meta = document.createElement("dl");
    meta.className = "kv";
    const drafts = Array.isArray(brief.draft_previews) ? brief.draft_previews : [];
    const rows = [
      ["Base", brief.base || proof.base || "--"],
      ["Policy Version", brief.policy_version || "policy-v3.1"],
      ["Files Changed", (brief.files_changed || []).join(", ") || "none"],
      ["Outbox Previews", drafts.length > 0 ? drafts.join(" | ") : "0 (none)"],
      ["Rule ID", brief.rule_id || "--"],
      ["Taint / Residuals", `taint=${brief.taint_level ?? 0} · residuals=${brief.residual_count ?? 0}`],
      ["Summary Digest", brief.summary_digest || "--"],
    ];
    for (const [k, v] of rows) {
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.className = "mono";
      dd.textContent = v;
      meta.append(dt, dd);
    }

    card.append(head, meta);

    if (proof.probe_output) {
      const pre = document.createElement("pre");
      pre.className = "probe-output";
      pre.textContent = proof.probe_output;
      card.appendChild(pre);
    }

    els.pendingList.appendChild(card);
  }
}

async function loadPending() {
  try {
    const data = await apiFetch(`/api/pending${repoQuery()}`);
    renderPending(data);
  } catch (err) {
    els.pendingList.replaceChildren();
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = `Failed to load pending proposals: ${err.message}`;
    els.pendingList.appendChild(p);
  }
}

function renderLog(entries) {
  const list = Array.isArray(entries) ? entries.slice(-20).reverse() : [];
  els.logCount.textContent = `${Array.isArray(entries) ? entries.length : 0} entries`;
  els.logList.replaceChildren();

  if (list.length === 0) {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = "No ledger entries recorded yet.";
    els.logList.appendChild(p);
    return;
  }

  for (const entry of list) {
    const row = document.createElement("div");
    row.className = "log-item";

    const seq = document.createElement("span");
    seq.className = "mono muted";
    seq.textContent = `#${entry.seq ?? 0}`;

    const kind = document.createElement("span");
    const kindName = String(entry.kind || "INFO");
    kind.className = "log-kind";
    if (kindName.toLowerCase().includes("scar")) {
      kind.classList.add("scar");
    } else if (kindName.toLowerCase().includes("seal") || kindName.toLowerCase().includes("collapse")) {
      kind.classList.add("seal");
    }
    kind.textContent = kindName;

    const summary = document.createElement("span");
    summary.textContent = entry.summary || "";

    const ts = document.createElement("span");
    ts.className = "mono muted";
    ts.textContent = entry.created_at ? new Date(entry.created_at).toLocaleTimeString() : "";

    row.append(seq, kind, summary, ts);
    els.logList.appendChild(row);
  }
}

async function loadLog() {
  try {
    const entries = await apiFetch(`/api/log${repoQuery()}`);
    renderLog(entries);
  } catch (err) {
    els.logList.replaceChildren();
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = `Failed to load log: ${err.message}`;
    els.logList.appendChild(p);
  }
}

async function handleEnroll() {
  if (!state.ringHandle) {
    showBanner("Browser Ring keypair is not initialized", "err");
    return;
  }
  els.enrollBtn.disabled = true;
  try {
    await apiFetch("/api/rings", {
      method: "POST",
      body: JSON.stringify(state.ringHandle.identity),
    });
    showBanner(`Enrolled Ring ${state.ringHandle.identity.ring_id}`, "ok");
    await loadStatus();
  } catch (err) {
    showBanner(`Enroll failed: ${err.message}`, "err");
  } finally {
    els.enrollBtn.disabled = false;
  }
}

async function handleCollapse(cand, btn) {
  if (!state.ringHandle) {
    showBanner("Browser Ring keypair is not initialized", "err");
    return;
  }
  btn.disabled = true;
  try {
    await requireUserPresence(state.ringHandle.identity, cand.proof);
    els.webAuthnStatus.textContent = getWebAuthnStatus();
    const seal = await signRingSeal(
      state.ringHandle.privateKey,
      state.ringHandle.identity,
      cand.proof
    );
    const res = await apiFetch("/api/collapse", {
      method: "POST",
      body: JSON.stringify({
        repo_dir: state.repoDir,
        branch_id: cand.branch_id,
        seal,
      }),
    });
    showBanner(`Collapsed branch ${cand.branch_id} -> base ${res.new_base || "updated"}`, "ok");
    await refreshAll();
  } catch (err) {
    showBanner(`Collapse aborted: ${err.message}`, "err");
  } finally {
    btn.disabled = false;
  }
}

async function handleDiscard(cand, btn) {
  const reason = window.prompt(`Reason for discarding branch ${cand.branch_id}:`, "operator rejected");
  if (reason === null) {
    return;
  }
  btn.disabled = true;
  try {
    await apiFetch("/api/discard", {
      method: "POST",
      body: JSON.stringify({
        repo_dir: state.repoDir,
        branch_id: cand.branch_id,
        reason: reason || "operator rejected",
      }),
    });
    showBanner(`Discarded branch ${cand.branch_id}`, "ok");
    await refreshAll();
  } catch (err) {
    showBanner(`Discard failed: ${err.message}`, "err");
  } finally {
    btn.disabled = false;
  }
}

async function refreshAll() {
  await Promise.all([loadStatus(), loadPending(), loadLog()]);
}

els.refreshBtn.addEventListener("click", () => {
  clearBanner();
  refreshAll();
});

els.enrollBtn.addEventListener("click", handleEnroll);

els.repoForm.addEventListener("submit", (e) => {
  e.preventDefault();
  state.repoDir = els.repoInput.value.trim();
  window.localStorage.setItem("aion_sandbox_repo_dir", state.repoDir);
  clearBanner();
  refreshAll();
});

els.repoInput.value = state.repoDir;
await initRing();
await refreshAll();
