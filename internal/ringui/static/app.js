import {
  getOrCreateBrowserRing,
  getWebAuthnStatus,
  requireUserPresence,
  signRingSeal,
} from "/ring_crypto.js";

const state = {
  ringHandle: null,
  repoDir: window.localStorage.getItem("aion_sandbox_repo_dir") || "",
  pendingReqSeq: 0,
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
    const err = new Error(data?.error || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

function shortHex(val, n = 12) {
  const s = String(val || "");
  return s.length > n ? `${s.slice(0, n)}...` : s || "--";
}

function makeBadge(text, kind = "") {
  const el = document.createElement("span");
  el.className = kind ? `badge ${kind}` : "badge";
  el.textContent = text;
  return el;
}

function diffQuery(branchId, repoDir) {
  const params = new URLSearchParams();
  if (repoDir) {
    params.set("repoDir", repoDir);
  }
  params.set("branch", branchId);
  return `/api/diff?${params.toString()}`;
}

function isNonEmptyString(val) {
  return typeof val === "string" && val.length > 0;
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

function renderDiffFiles(diff, container) {
  container.replaceChildren();

  if (diff.truncated) {
    const truncNotice = document.createElement("div");
    truncNotice.className = "diff-note";
    truncNotice.textContent = "Diff output was truncated by maxBytes.";
    container.appendChild(truncNotice);
  }

  const files = Array.isArray(diff.files) ? diff.files : [];
  if (files.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted mono";
    empty.textContent = "No file diffs returned.";
    container.appendChild(empty);
    return;
  }

  for (const f of files) {
    const fileCard = document.createElement("div");
    fileCard.className = "diff-file-card";

    const fHead = document.createElement("div");
    fHead.className = "diff-file-head";

    const left = document.createElement("div");
    left.className = "diff-file-left";

    const op = String(f.op || "modify").toUpperCase();
    const opBadge = document.createElement("span");
    const opKind = op === "ADD" ? "add" : op === "DELETE" ? "delete" : "modify";
    opBadge.className = `op-badge ${opKind}`;
    opBadge.textContent = op;

    const pathEl = document.createElement("span");
    pathEl.textContent = f.path || "(unknown)";

    left.append(opBadge, pathEl);

    const right = document.createElement("div");
    right.className = "diff-file-right";

    const sizeEl = document.createElement("span");
    sizeEl.className = "muted";
    sizeEl.textContent = `${f.old_size ?? 0} -> ${f.new_size ?? 0} B`;

    const statEl = document.createElement("span");
    statEl.textContent = `+${f.additions ?? 0} / -${f.deletions ?? 0}`;

    right.append(sizeEl, statEl);
    if (f.binary) {
      right.appendChild(makeBadge("BINARY", "warn"));
    }
    if (f.truncated) {
      right.appendChild(makeBadge("TRUNCATED", "warn"));
    }

    fHead.append(left, right);
    fileCard.appendChild(fHead);

    if (f.note) {
      const noteEl = document.createElement("div");
      noteEl.className = "diff-note";
      noteEl.textContent = f.note;
      fileCard.appendChild(noteEl);
    }

    if (f.unified) {
      const linesWrap = document.createElement("div");
      linesWrap.className = "diff-lines";
      const lines = String(f.unified).split("\n");
      if (lines.length > 0 && lines[lines.length - 1] === "") {
        lines.pop();
      }
      for (const line of lines) {
        const lineEl = document.createElement("div");
        lineEl.className = "diff-line";
        if (
          line.startsWith("+++") ||
          line.startsWith("---") ||
          line.startsWith("diff ") ||
          line.startsWith("index ")
        ) {
          lineEl.classList.add("diff-meta");
        } else if (line.startsWith("@@")) {
          lineEl.classList.add("diff-hunk");
        } else if (line.startsWith("+")) {
          lineEl.classList.add("diff-add");
        } else if (line.startsWith("-")) {
          lineEl.classList.add("diff-del");
        }
        lineEl.textContent = line;
        linesWrap.appendChild(lineEl);
      }
      fileCard.appendChild(linesWrap);
    }

    container.appendChild(fileCard);
  }
}

async function loadCandidateDiff(cand, refs, repoDir) {
  const diffSeq = ++refs.diffReqSeq;
  const proof = cand.proof || {};
  refs.diffVerified = false;
  refs.diffBlocked = true;
  refs.collapseBtn.disabled = true;
  refs.diffBadge.className = "badge";
  refs.diffBadge.textContent = "Verifying diff...";
  refs.diffAlert.className = "diff-alert hidden";
  refs.diffAlert.textContent = "";
  refs.diffToggleBtn.disabled = true;

  try {
    const diff = await apiFetch(diffQuery(cand.branch_id, repoDir));
    if (diffSeq !== refs.diffReqSeq) {
      return;
    }
    const hasRequiredProofFields =
      isNonEmptyString(proof.diff_digest) &&
      isNonEmptyString(proof.base) &&
      isNonEmptyString(proof.proposal_digest);
    const verified =
      hasRequiredProofFields &&
      diff.branch_id === cand.branch_id &&
      diff.diff_digest === proof.diff_digest &&
      diff.base === proof.base &&
      diff.proposal_digest === proof.proposal_digest &&
      (!proof.revision || diff.revision === proof.revision);

    refs.loaded = true;
    refs.visible = true;
    refs.diffFiles.className = "diff-files";
    refs.diffToggleBtn.textContent = "Hide Diff";
    renderDiffFiles(diff, refs.diffFiles);

    if (verified) {
      refs.diffVerified = true;
      refs.diffBlocked = false;
      refs.collapseBtn.disabled = false;
      refs.diffBadge.className = "badge ok";
      refs.diffBadge.textContent = `DIGEST VERIFIED · ${shortHex(diff.diff_digest, 10)} · +${diff.total_additions ?? 0} / -${diff.total_deletions ?? 0}`;
    } else {
      refs.diffVerified = false;
      refs.diffBlocked = true;
      refs.collapseBtn.disabled = true;
      refs.diffBadge.className = "badge err";
      refs.diffBadge.textContent = "DIGEST MISMATCH";
      refs.diffAlert.className = "diff-alert";
      refs.diffAlert.textContent =
        `DIGEST MISMATCH / BASE DRIFT: /v2/diff (${shortHex(diff.diff_digest, 10)}, base ${shortHex(diff.base, 10)}) ` +
        `does not match Judge proof (${shortHex(proof.diff_digest, 10)}, base ${shortHex(proof.base, 10)}). Sign & Collapse disabled.`;
    }
  } catch (err) {
    if (diffSeq !== refs.diffReqSeq) {
      return;
    }
    refs.loaded = false;
    refs.diffVerified = false;
    refs.diffBlocked = true;
    refs.collapseBtn.disabled = true;
    refs.diffBadge.className = "badge err";
    refs.diffBadge.textContent =
      err.status === 409 ? "BASE DRIFT / 409" : "DIFF ERROR";
    refs.diffAlert.className = "diff-alert";
    refs.diffAlert.textContent =
      err.status === 409
        ? `DIGEST MISMATCH / BASE DRIFT (409): ${err.message}. Sign & Collapse disabled.`
        : `Failed to verify diff: ${err.message}. Sign & Collapse disabled.`;
    refs.diffToggleBtn.textContent = "Retry Diff";
  } finally {
    if (diffSeq === refs.diffReqSeq) {
      refs.diffToggleBtn.disabled = false;
    }
  }
}

function renderPending(data, repoDir) {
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

  candidates.forEach((cand, idx) => {
    const proof = cand.proof || {};
    const brief = proof.brief || {};
    const taintLevel = Number(brief.taint_level ?? 0);
    const residualCount = Number(brief.residual_count ?? 0);

    const card = document.createElement("div");
    card.className = "proposal";

    const head = document.createElement("div");
    head.className = "proposal-head";

    const titleBlock = document.createElement("div");
    titleBlock.className = "proposal-title-block";

    const title = document.createElement("div");
    title.className = "mono";
    title.textContent = `branch=${cand.branch_id}  goal=${cand.goal_id}  rule=${brief.rule_id || "--"}`;

    const badgeRow = document.createElement("div");
    badgeRow.className = "badge-row";

    const taintBadge = makeBadge(
      taintLevel === 0 ? "CLEAN (0)" : `TAINTED (${taintLevel})`,
      taintLevel === 0 ? "ok" : taintLevel === 1 ? "warn" : "err"
    );
    const residualBadge = makeBadge(
      `RESIDUALS: ${residualCount}`,
      residualCount === 0 ? "ok" : "err"
    );
    const policyBadge = makeBadge(brief.policy_version || "policy-v3.1");
    badgeRow.append(taintBadge, residualBadge, policyBadge);

    titleBlock.append(title, badgeRow);
    head.appendChild(titleBlock);

    const meta = document.createElement("dl");
    meta.className = "kv";
    const rows = [
      ["Revision", proof.revision || brief.revision || data.revision || "--"],
      ["Base", proof.base || brief.base || "--"],
      ["Summary Digest", brief.summary_digest || "--"],
      ["Proposal Digest", proof.proposal_digest || "--"],
      ["Files Changed", (brief.files_changed || []).join(", ") || "none"],
    ];
    for (const [k, v] of rows) {
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.className = "mono";
      dd.textContent = v;
      meta.append(dt, dd);
    }

    const drafts = Array.isArray(brief.draft_previews) ? brief.draft_previews : [];
    const outboxBox = document.createElement("div");
    if (drafts.length > 0) {
      outboxBox.className = "outbox-box alert";
      const outboxTitle = document.createElement("div");
      outboxTitle.className = "outbox-title";
      outboxTitle.textContent = `OUTBOX DRAFT PREVIEWS (POINT-A SIDE EFFECTS): ${drafts.length}`;
      const list = document.createElement("ul");
      list.className = "outbox-list";
      for (const d of drafts) {
        const li = document.createElement("li");
        li.textContent = d;
        list.appendChild(li);
      }
      outboxBox.append(outboxTitle, list);
    } else {
      outboxBox.className = "outbox-box muted mono";
      outboxBox.textContent = "Outbox draft_previews: 0 (no Point-A side effects)";
    }

    const diffSection = document.createElement("div");
    diffSection.className = "diff-section";

    const diffBar = document.createElement("div");
    diffBar.className = "diff-bar";

    const diffBadge = makeBadge("Diff not loaded");
    const diffToggleBtn = document.createElement("button");
    diffToggleBtn.className = "btn btn-secondary";
    diffToggleBtn.type = "button";
    diffToggleBtn.textContent = "Load Diff";

    diffBar.append(diffBadge, diffToggleBtn);

    const diffAlert = document.createElement("div");
    diffAlert.className = "diff-alert hidden";

    const diffFiles = document.createElement("div");
    diffFiles.className = "diff-files hidden";

    diffSection.append(diffBar, diffAlert, diffFiles);

    const footer = document.createElement("div");
    footer.className = "proposal-footer";

    const reasonInput = document.createElement("input");
    reasonInput.type = "text";
    reasonInput.className = "discard-reason";
    reasonInput.placeholder = "Optional discard reason...";
    reasonInput.setAttribute("aria-label", `Discard reason for ${cand.branch_id}`);

    const actions = document.createElement("div");
    actions.className = "proposal-actions";

    const collapseBtn = document.createElement("button");
    collapseBtn.className = "btn btn-primary";
    collapseBtn.type = "button";
    collapseBtn.textContent = "Sign & Collapse";
    collapseBtn.disabled = true;

    const discardBtn = document.createElement("button");
    discardBtn.className = "btn btn-danger";
    discardBtn.type = "button";
    discardBtn.textContent = "Discard (Record Scar)";

    const refs = {
      loaded: false,
      visible: false,
      diffVerified: false,
      diffBlocked: true,
      diffReqSeq: 0,
      diffBadge,
      diffToggleBtn,
      diffAlert,
      diffFiles,
      collapseBtn,
    };

    diffToggleBtn.addEventListener("click", () => {
      if (!refs.loaded) {
        loadCandidateDiff(cand, refs, repoDir);
        return;
      }
      refs.visible = !refs.visible;
      refs.diffFiles.className = refs.visible ? "diff-files" : "diff-files hidden";
      refs.diffToggleBtn.textContent = refs.visible ? "Hide Diff" : "Show Diff";
    });

    collapseBtn.addEventListener("click", () => {
      if (!refs.diffVerified || refs.diffBlocked) {
        return;
      }
      handleCollapse(cand, collapseBtn, refs, repoDir);
    });

    discardBtn.addEventListener("click", () =>
      handleDiscard(cand, discardBtn, reasonInput.value.trim(), repoDir)
    );

    actions.append(collapseBtn, discardBtn);
    footer.append(reasonInput, actions);

    card.append(head, meta, outboxBox, diffSection);

    if (proof.probe_output) {
      const details = document.createElement("details");
      details.className = "probe-details";
      const summary = document.createElement("summary");
      summary.textContent = "Clean-Room Judge probe_output";
      const pre = document.createElement("pre");
      pre.className = "probe-output";
      pre.textContent = proof.probe_output;
      details.append(summary, pre);
      card.appendChild(details);
    }

    card.appendChild(footer);
    els.pendingList.appendChild(card);

    if (idx === 0) {
      loadCandidateDiff(cand, refs, repoDir);
    }
  });
}

async function loadPending() {
  const seq = ++state.pendingReqSeq;
  const repoDir = state.repoDir;
  const query = repoDir ? `?repoDir=${encodeURIComponent(repoDir)}` : "";
  try {
    const data = await apiFetch(`/api/pending${query}`);
    if (seq !== state.pendingReqSeq) {
      return;
    }
    renderPending(data, repoDir);
  } catch (err) {
    if (seq !== state.pendingReqSeq) {
      return;
    }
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

async function handleCollapse(cand, btn, refs, repoDir) {
  if (!refs.diffVerified || refs.diffBlocked) {
    showBanner(`Collapse blocked: diff for ${cand.branch_id} is not verified`, "err");
    return;
  }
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
        repo_dir: repoDir,
        branch_id: cand.branch_id,
        seal,
      }),
    });
    showBanner(`Collapsed branch ${cand.branch_id} -> base ${res.new_base || "updated"}`, "ok");
    await refreshAll();
  } catch (err) {
    showBanner(`Collapse aborted: ${err.message}`, "err");
  } finally {
    btn.disabled = !(refs.diffVerified && !refs.diffBlocked);
  }
}

async function handleDiscard(cand, btn, reason, repoDir) {
  btn.disabled = true;
  try {
    await apiFetch("/api/discard", {
      method: "POST",
      body: JSON.stringify({
        repo_dir: repoDir,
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
