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
  branchesReqSeq: 0,
  schedulesReqSeq: 0,
  outboxReqSeq: 0,
  outbox: null,
  outboxRepoDir: "",
  outboxForbidden: false,
  pendingData: null,
  pendingRepoDir: "",
  raceInFlight: false,
  branchesPollTimer: null,
  enrolledRings: [],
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
  outboxStatus: document.getElementById("outbox-status"),
  outboxCounts: document.getElementById("outbox-counts"),
  outboxNotice: document.getElementById("outbox-notice"),
  outboxItems: document.getElementById("outbox-items"),
  gatePill: document.getElementById("gate-pill"),
  branchesPollingPill: document.getElementById("branches-polling-pill"),
  branchesStrip: document.getElementById("branches-strip"),
  schedulesStatus: document.getElementById("schedules-status"),
  schedulesNotice: document.getElementById("schedules-notice"),
  schedulesList: document.getElementById("schedules-list"),
  raceStatusPill: document.getElementById("race-status-pill"),
  raceForm: document.getElementById("race-form"),
  racePreset: document.getElementById("race-preset"),
  raceRingSelect: document.getElementById("race-ring-select"),
  raceCount: document.getElementById("race-count"),
  raceRule: document.getElementById("race-rule"),
  raceCmd: document.getElementById("race-cmd"),
  raceCandidates: document.getElementById("race-candidates"),
  raceKeepAll: document.getElementById("race-keep-all"),
  raceFreeze: document.getElementById("race-freeze"),
  raceSubmitBtn: document.getElementById("race-submit-btn"),
  raceOutcome: document.getElementById("race-outcome"),
  composeBar: document.getElementById("compose-bar"),
  composeB1: document.getElementById("compose-b1"),
  composeB2: document.getElementById("compose-b2"),
  composeOut: document.getElementById("compose-out"),
  composeBtn: document.getElementById("compose-btn"),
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
    state.enrolledRings = rings;
    const enrolled = state.ringHandle
      ? rings.some((r) => r.ring_id === state.ringHandle.identity.ring_id)
      : false;
    els.enrolledCount.textContent = `${rings.length}${enrolled ? " (this browser enrolled)" : ""}`;
    renderRingSelect(rings);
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

const OUTBOX_TERMINAL_STATUSES = new Set(["acked", "cancelled"]);

function outboxStatusKind(status) {
  const s = String(status || "").toLowerCase();
  if (s === "acked") {
    return "ok";
  }
  if (s === "attempted" || s === "unknown") {
    return "warn";
  }
  if (s === "cancelled") {
    return "err";
  }
  return "";
}

function matchingOutboxItems(repoDir) {
  if (!state.outbox || state.outboxRepoDir !== repoDir || repoDir !== state.repoDir) {
    return [];
  }
  return Array.isArray(state.outbox.items) ? state.outbox.items : [];
}

function previewText(preview) {
  if (typeof preview === "string") {
    return preview;
  }
  if (preview === null || preview === undefined) {
    return "";
  }
  try {
    return JSON.stringify(preview);
  } catch {
    return String(preview);
  }
}

function makeOutboxField(label, value, title) {
  const row = document.createElement("div");
  row.className = "outbox-preview-row";
  const labelEl = document.createElement("span");
  labelEl.className = "outbox-preview-label";
  labelEl.textContent = label;
  const valueEl = document.createElement("span");
  valueEl.className = "outbox-preview-value mono";
  valueEl.textContent = value;
  if (title) {
    valueEl.title = title;
  }
  row.append(labelEl, valueEl);
  return row;
}

function renderOutboxPreviewCard(item) {
  const card = document.createElement("div");
  card.className = "outbox-preview-card";

  const head = document.createElement("div");
  head.className = "outbox-preview-head";

  const action = document.createElement("span");
  action.className = "mono";
  action.textContent = `${item.connector || "--"} · ${item.operation || "--"} -> ${item.target || "--"}`;
  head.append(action, makeBadge(item.status || "unknown", outboxStatusKind(item.status)));
  card.appendChild(head);

  if (isNonEmptyString(item.slot_key)) {
    card.appendChild(makeOutboxField("slot_key", item.slot_key));
  }
  const preview = previewText(item.preview);
  if (preview) {
    const previewEl = document.createElement("div");
    previewEl.className = "outbox-preview-body mono";
    previewEl.textContent = preview;
    card.appendChild(previewEl);
  }
  if (isNonEmptyString(item.payload_sha256)) {
    card.appendChild(
      makeOutboxField("payload_sha256", shortHex(item.payload_sha256, 12), item.payload_sha256)
    );
  }
  return card;
}

function renderOutboxListRow(item) {
  const row = document.createElement("div");
  row.className = "outbox-row";

  const main = document.createElement("div");
  main.className = "outbox-row-main";

  const title = document.createElement("div");
  title.className = "mono";
  title.textContent = `${item.box_id || "--"} · ${item.connector || "--"} · ${item.operation || "--"} -> ${item.target || "--"}`;

  const meta = document.createElement("div");
  meta.className = "muted mono outbox-row-meta";
  const parts = [];
  if (isNonEmptyString(item.slot_key)) {
    parts.push(`slot=${item.slot_key}`);
  }
  if (isNonEmptyString(item.payload_sha256)) {
    parts.push(`sha=${shortHex(item.payload_sha256, 12)}`);
  }
  const preview = previewText(item.preview);
  if (preview) {
    parts.push(preview);
  }
  meta.textContent = parts.join(" · ");
  if (isNonEmptyString(item.payload_sha256)) {
    meta.title = item.payload_sha256;
  }

  main.append(title, meta);
  row.append(main, makeBadge(item.status || "unknown", outboxStatusKind(item.status)));
  return row;
}

function renderProxyStagedRow(staged) {
  const row = document.createElement("div");
  row.className = "outbox-row";

  const main = document.createElement("div");
  main.className = "outbox-row-main";

  const title = document.createElement("div");
  title.className = "mono";
  title.textContent = `PROXY STAGED · ${staged.method || "--"} ${staged.url || "--"}`;

  const meta = document.createElement("div");
  meta.className = "muted mono outbox-row-meta";
  meta.textContent = `box=${staged.box_id || "--"} · host=${staged.host || "--"} · action=${staged.action_id || "--"}`;

  main.append(title, meta);
  row.append(main, makeBadge(staged.status || "staged", "warn"));
  return row;
}

function renderOutbox(data) {
  if (!els.outboxItems) {
    return;
  }
  const items = Array.isArray(data?.items) ? data.items : [];
  const staged = Array.isArray(data?.proxy_staged) ? data.proxy_staged : [];
  const counts = data?.counts || {};

  els.outboxStatus.textContent = `${items.length} items`;
  els.outboxStatus.className = "pill";
  els.outboxNotice.className = "muted hidden";
  els.outboxNotice.textContent = "";

  els.outboxCounts.replaceChildren();
  for (const key of ["draft", "pending", "attempted", "unknown", "acked"]) {
    const count = Number(counts[key] ?? 0);
    const kind = key === "acked" ? "ok" : key === "attempted" || key === "unknown" ? "warn" : "";
    els.outboxCounts.appendChild(makeBadge(`${key}: ${count}`, kind));
  }

  els.outboxItems.replaceChildren();
  const active = items.filter(
    (item) => !OUTBOX_TERMINAL_STATUSES.has(String(item.status || "").toLowerCase())
  );
  if (active.length === 0 && staged.length === 0) {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = "No staged or pending outbox items.";
    els.outboxItems.appendChild(p);
    return;
  }
  for (const item of active) {
    els.outboxItems.appendChild(renderOutboxListRow(item));
  }
  for (const stagedItem of staged) {
    els.outboxItems.appendChild(renderProxyStagedRow(stagedItem));
  }
}

function renderOutboxForbidden() {
  if (!els.outboxItems) {
    return;
  }
  els.outboxStatus.textContent = "Admin only";
  els.outboxStatus.className = "pill";
  els.outboxCounts.replaceChildren();
  els.outboxNotice.className = "muted";
  els.outboxNotice.textContent = "Admin token required for detailed Outbox metadata";
  els.outboxItems.replaceChildren();
}

function renderOutboxError(err) {
  if (!els.outboxItems) {
    return;
  }
  els.outboxStatus.textContent = "Error";
  els.outboxStatus.className = "pill";
  els.outboxCounts.replaceChildren();
  els.outboxNotice.className = "muted hidden";
  els.outboxNotice.textContent = "";
  els.outboxItems.replaceChildren();
  const p = document.createElement("p");
  p.className = "muted";
  p.textContent = `Outbox unavailable: ${err.message}`;
  els.outboxItems.appendChild(p);
}

function rerenderPendingWithOutbox(repoDir) {
  if (!state.pendingData || state.pendingRepoDir !== repoDir || repoDir !== state.repoDir) {
    return;
  }
  renderPending(state.pendingData, repoDir);
}

function renderPending(data, repoDir) {
  els.pendingRev.textContent = `rev ${data.revision || "--"} · base ${data.base || "--"}`;
  els.pendingList.replaceChildren();

  const candidates = Array.isArray(data.candidates) ? data.candidates : [];
  renderComposeBar(candidates);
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
    const appendMetaRow = (label, value, fullTitle) => {
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.className = "mono";
      dd.textContent = value;
      if (fullTitle) {
        dd.title = fullTitle;
      }
      meta.append(dt, dd);
    };
    const rows = [
      ["Revision", proof.revision || brief.revision || data.revision || "--"],
      ["Base", proof.base || brief.base || "--"],
      ["Summary Digest", brief.summary_digest || "--"],
      ["Proposal Digest", proof.proposal_digest || "--"],
      ["Files Changed", (brief.files_changed || []).join(", ") || "none"],
    ];
    for (const [k, v] of rows) {
      appendMetaRow(k, v);
    }
    for (const [label, digest] of [
      ["Goal Digest", proof.goal_digest],
      ["Rule Suite Digest", proof.rule_suite_digest],
      ["Evidence Digest", proof.evidence_digest],
    ]) {
      if (isNonEmptyString(digest)) {
        appendMetaRow(label, shortHex(digest, 16), digest);
      }
    }

    const drafts = Array.isArray(brief.draft_previews) ? brief.draft_previews : [];
    const matchedOutbox = matchingOutboxItems(repoDir).filter(
      (item) =>
        item.box_id === cand.branch_id &&
        !OUTBOX_TERMINAL_STATUSES.has(String(item.status || "").toLowerCase())
    );
    const outboxBox = document.createElement("div");
    if (drafts.length > 0 || matchedOutbox.length > 0) {
      outboxBox.className = "outbox-box alert";
      const outboxTitle = document.createElement("div");
      outboxTitle.className = "outbox-title";
      outboxTitle.textContent = `OUTBOX DRAFT PREVIEWS (POINT-A SIDE EFFECTS): ${drafts.length + matchedOutbox.length}`;
      outboxBox.appendChild(outboxTitle);
      if (drafts.length > 0) {
        const list = document.createElement("ul");
        list.className = "outbox-list";
        for (const d of drafts) {
          const li = document.createElement("li");
          li.textContent = d;
          list.appendChild(li);
        }
        outboxBox.appendChild(list);
      }
      if (matchedOutbox.length > 0) {
        const previewList = document.createElement("div");
        previewList.className = "outbox-preview-list";
        for (const item of matchedOutbox) {
          previewList.appendChild(renderOutboxPreviewCard(item));
        }
        outboxBox.appendChild(previewList);
      }
      if (state.outboxForbidden && state.outboxRepoDir === repoDir) {
        const note = document.createElement("div");
        note.className = "muted outbox-note";
        note.textContent = "Admin token required for detailed Outbox metadata";
        outboxBox.appendChild(note);
      }
    } else if (state.outboxForbidden && state.outboxRepoDir === repoDir) {
      outboxBox.className = "outbox-box muted mono";
      outboxBox.textContent = "Admin token required for detailed Outbox metadata";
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

    const reverifyBtn = document.createElement("button");
    reverifyBtn.className = "btn btn-secondary";
    reverifyBtn.type = "button";
    reverifyBtn.textContent = "Re-verify";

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

    reverifyBtn.addEventListener("click", () =>
      handleReverify(cand, reverifyBtn, repoDir)
    );

    actions.append(collapseBtn, reverifyBtn, discardBtn);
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
    state.pendingData = data;
    state.pendingRepoDir = repoDir;
    renderPending(data, repoDir);
  } catch (err) {
    if (seq !== state.pendingReqSeq) {
      return;
    }
    state.pendingData = null;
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
    const kindLower = kindName.toLowerCase();
    kind.className = "log-kind";
    if (kindLower.includes("scar")) {
      kind.classList.add("scar");
    } else if (kindLower.includes("commit") || kindLower.includes("seal") || kindLower.includes("collapse")) {
      kind.classList.add("committed");
    }
    kind.textContent = kindName;

    const summary = document.createElement("span");
    summary.textContent = entry.summary || "";
    if (entry.diff_digest) {
      const digest = document.createElement("span");
      digest.className = "log-digest";
      digest.textContent = `[diff:${shortHex(entry.diff_digest, 10)}]`;
      summary.appendChild(digest);
    }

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

async function handleReverify(cand, btn, repoDir) {
  btn.disabled = true;
  try {
    const res = await apiFetch("/api/verify", {
      method: "POST",
      body: JSON.stringify({
        repo_dir: repoDir,
        branch_id: cand.branch_id,
      }),
    });
    if (res.status === "verified") {
      showBanner(`Re-verified branch ${cand.branch_id} against current base`, "ok");
    } else {
      const reason = res.scar?.reason || res.status || "pruned";
      showBanner(`Re-verify pruned ${cand.branch_id}: ${reason}`, "err");
    }
    await loadPending();
  } catch (err) {
    const prefix = err.status === 409 ? "STALE BASE / 409" : "Re-verify failed";
    showBanner(`${prefix}: ${err.message}`, "err");
    await loadPending();
  } finally {
    btn.disabled = false;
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

function resetOutboxForLoading() {
  state.outbox = null;
  state.outboxRepoDir = "";
  state.outboxForbidden = false;
  if (!els.outboxItems) {
    return;
  }
  els.outboxStatus.textContent = "--";
  els.outboxStatus.className = "pill";
  els.outboxCounts.replaceChildren();
  els.outboxNotice.className = "muted hidden";
  els.outboxNotice.textContent = "";
  els.outboxItems.replaceChildren();
  const p = document.createElement("p");
  p.className = "muted";
  p.textContent = "Loading outbox...";
  els.outboxItems.appendChild(p);
}

async function loadOutbox() {
  if (!els.outboxItems) {
    return;
  }
  const seq = ++state.outboxReqSeq;
  const repoDir = state.repoDir;
  if (state.outboxRepoDir !== repoDir) {
    resetOutboxForLoading();
  }
  const query = repoDir ? `?repoDir=${encodeURIComponent(repoDir)}` : "";
  try {
    const data = await apiFetch(`/api/outbox${query}`);
    if (seq !== state.outboxReqSeq || repoDir !== state.repoDir) {
      return;
    }
    state.outbox = data;
    state.outboxRepoDir = repoDir;
    state.outboxForbidden = false;
    renderOutbox(data);
    rerenderPendingWithOutbox(repoDir);
  } catch (err) {
    if (seq !== state.outboxReqSeq || repoDir !== state.repoDir) {
      return;
    }
    state.outbox = null;
    state.outboxRepoDir = repoDir;
    if (err.status === 403) {
      state.outboxForbidden = true;
      renderOutboxForbidden();
      rerenderPendingWithOutbox(repoDir);
      return;
    }
    state.outboxForbidden = false;
    renderOutboxError(err);
    rerenderPendingWithOutbox(repoDir);
  }
}

async function refreshAll() {
  await Promise.all([loadStatus(), loadBranches(), loadPending(), loadOutbox(), loadLog(), loadSchedules()]);
}

function renderSchedules(jobs, repoDir) {
  if (!els.schedulesList) {
    return;
  }
  els.schedulesStatus.textContent = `${jobs.length} jobs`;
  els.schedulesStatus.className = "pill";
  els.schedulesList.replaceChildren();
  if (jobs.length === 0) {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = "No scheduled jobs.";
    els.schedulesList.appendChild(p);
    return;
  }
  for (const job of jobs) {
    const row = document.createElement("div");
    row.className = "proposal";
    const head = document.createElement("div");
    head.className = "proposal-head";
    const info = document.createElement("div");
    const title = document.createElement("div");
    title.className = "mono";
    title.textContent = `${job.id || "(unnamed)"} · ${job.name || "schedule"}`;
    const meta = document.createElement("div");
    meta.className = "muted mono";
    const interval = job.interval_seconds ?? 0;
    meta.textContent = `every ${interval}s · runs ${job.run_count ?? 0} · ${job.last_status || "never run"} · enabled=${job.enabled ? "yes" : "no"}`;
    info.append(title, meta);

    const btn = document.createElement("button");
    btn.className = "btn btn-secondary";
    btn.type = "button";
    btn.textContent = "Run Now";
    btn.disabled = !job.id;
    btn.addEventListener("click", () => runScheduleNow(job.id, repoDir, btn));

    head.append(info, btn);
    row.appendChild(head);
    els.schedulesList.appendChild(row);
  }
}

async function loadSchedules() {
  if (!els.schedulesList) {
    return;
  }
  const seq = ++state.schedulesReqSeq;
  const repoDir = state.repoDir;
  const query = repoDir ? `?repoDir=${encodeURIComponent(repoDir)}` : "";
  try {
    const jobs = await apiFetch(`/api/schedules${query}`);
    if (seq !== state.schedulesReqSeq || repoDir !== state.repoDir) {
      return;
    }
    els.schedulesNotice.className = "muted hidden";
    els.schedulesNotice.textContent = "";
    renderSchedules(Array.isArray(jobs) ? jobs : [], repoDir);
  } catch (err) {
    if (seq !== state.schedulesReqSeq || repoDir !== state.repoDir) {
      return;
    }
    if (err.status === 403) {
      els.schedulesStatus.textContent = "Admin only";
      els.schedulesStatus.className = "pill";
      els.schedulesNotice.className = "muted";
      els.schedulesNotice.textContent = "Admin token required for schedules";
      els.schedulesList.replaceChildren();
      return;
    }
    els.schedulesStatus.textContent = "Error";
    els.schedulesStatus.className = "pill";
    els.schedulesList.replaceChildren();
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = `Schedules unavailable: ${err.message}`;
    els.schedulesList.appendChild(p);
  }
}

async function runScheduleNow(jobID, repoDir, btn) {
  if (!jobID) {
    return;
  }
  btn.disabled = true;
  try {
    const res = await apiFetch("/api/schedules/run", {
      method: "POST",
      body: JSON.stringify({
        repo_dir: repoDir,
        job_id: jobID,
      }),
    });
    if (res.last_status === "verified") {
      showBanner(`Schedule ${res.id || jobID} ran: verified`, "ok");
    } else {
      const status = res.last_status || "unknown";
      const summary = res.last_summary || "";
      showBanner(
        `Schedule ${res.id || jobID} failed: ${status}${summary ? ` — ${summary}` : ""}`,
        "err"
      );
    }
    if (repoDir === state.repoDir) {
      await loadSchedules();
    }
  } catch (err) {
    if (err.status === 403) {
      els.schedulesNotice.className = "muted";
      els.schedulesNotice.textContent = "Admin token required for schedules";
    } else {
      showBanner(`Schedule run failed: ${err.message}`, "err");
    }
  } finally {
    btn.disabled = false;
  }
}

function renderRingSelect(rings) {
  const prev = els.raceRingSelect.value;
  els.raceRingSelect.replaceChildren();
  const browserRingID = state.ringHandle?.identity?.ring_id || "";
  const seen = new Set();

  for (const r of rings) {
    if (!r.ring_id || seen.has(r.ring_id)) {
      continue;
    }
    seen.add(r.ring_id);
    const opt = document.createElement("option");
    opt.value = r.ring_id;
    opt.textContent = r.ring_id === browserRingID
      ? `${r.ring_id} (browser)`
      : `${r.ring_id} (${r.device_label || "enrolled"})`;
    els.raceRingSelect.appendChild(opt);
  }

  if (browserRingID && !seen.has(browserRingID)) {
    const opt = document.createElement("option");
    opt.value = browserRingID;
    opt.textContent = `${browserRingID} (browser · not enrolled)`;
    els.raceRingSelect.appendChild(opt);
  }

  if (prev && Array.from(els.raceRingSelect.options).some((o) => o.value === prev)) {
    els.raceRingSelect.value = prev;
  } else if (browserRingID && seen.has(browserRingID)) {
    els.raceRingSelect.value = browserRingID;
  }
}

function renderBranches(data) {
  const gateURL = String(data?.gate_url || "").trim();
  if (gateURL) {
    els.gatePill.className = "badge ok";
    els.gatePill.textContent = `Gate: ${gateURL}`;
  } else {
    els.gatePill.className = "badge";
    els.gatePill.textContent = "Gate: disabled";
  }

  els.branchesStrip.replaceChildren();
  const branches = Array.isArray(data?.branches) ? data.branches : [];
  if (branches.length === 0) {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = "No active or recent branches.";
    els.branchesStrip.appendChild(p);
    return;
  }

  for (const b of branches) {
    const pill = document.createElement("div");
    pill.className = "branch-pill";

    const idEl = document.createElement("span");
    idEl.textContent = b.branch_id || "--";

    const phase = String(b.phase || "unknown").toLowerCase();
    const phaseEl = document.createElement("span");
    phaseEl.className = `phase-badge phase-${phase}`;
    phaseEl.textContent = phase;

    const metaEl = document.createElement("span");
    metaEl.className = "muted";
    const parts = [];
    if (b.driver) parts.push(b.driver);
    if (typeof b.duration_ms === "number") parts.push(`${b.duration_ms}ms`);
    if (b.files_changed > 0) parts.push(`${b.files_changed}f`);
    metaEl.textContent = parts.join(" · ");

    pill.append(idEl, phaseEl, metaEl);
    if (b.scar_reason) {
      pill.title = b.scar_reason;
    }
    els.branchesStrip.appendChild(pill);
  }
}

async function loadBranches() {
  const seq = ++state.branchesReqSeq;
  const repoDir = state.repoDir;
  const query = repoDir ? `?repoDir=${encodeURIComponent(repoDir)}` : "";
  try {
    const data = await apiFetch(`/api/branches${query}`);
    if (seq !== state.branchesReqSeq || repoDir !== state.repoDir) {
      return;
    }
    renderBranches(data);
  } catch (err) {
    if (seq !== state.branchesReqSeq || repoDir !== state.repoDir) {
      return;
    }
    els.gatePill.className = "badge err";
    els.gatePill.textContent = "Gate: error";
    els.branchesStrip.replaceChildren();
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = `Failed to load branches: ${err.message}`;
    els.branchesStrip.appendChild(p);
  }
}

function startBranchesPolling() {
  stopBranchesPolling();
  if (!state.raceInFlight) {
    return;
  }
  els.branchesPollingPill.className = "pill";
  state.branchesPollTimer = window.setInterval(() => {
    if (!state.raceInFlight) {
      stopBranchesPolling();
      return;
    }
    loadBranches();
  }, 1500);
}

function stopBranchesPolling() {
  if (state.branchesPollTimer !== null) {
    window.clearInterval(state.branchesPollTimer);
    state.branchesPollTimer = null;
  }
  els.branchesPollingPill.className = "pill hidden";
}

function applyPreset() {
  const preset = els.racePreset.value;
  if (preset === "claude") {
    els.raceCmd.value = 'ANTHROPIC_API_KEY=sk-ant-phantom-gate claude -p "Implement the task and ensure tests pass"';
  } else if (preset === "codex") {
    els.raceCmd.value = 'OPENAI_API_KEY=sk-openai-phantom-gate codex exec "Implement the task and ensure tests pass"';
  } else if (!els.raceCmd.value.trim()) {
    els.raceCmd.value = "sh -c 'echo ok > out.txt'";
  }
}

function renderRaceOutcome(res) {
  els.raceOutcome.className = "race-outcome";
  els.raceOutcome.replaceChildren();

  const header = document.createElement("div");
  header.className = "mono";
  const winner = res.winner_branch_id || "none";
  header.textContent =
    `Race ${res.goal_id || "--"} (${res.judge_mode || "auto"}) · winner=${winner} · ` +
    `pruned=${res.pruned_count ?? 0} · ${res.duration_ms ?? 0}ms`;
  els.raceOutcome.appendChild(header);

  const outcomes = Array.isArray(res.outcomes) ? res.outcomes : [];
  if (outcomes.length > 0) {
    const row = document.createElement("div");
    row.className = "branches-strip";
    for (const o of outcomes) {
      const pill = document.createElement("div");
      pill.className = "branch-pill";
      const kind = o.status === "winner" || o.status === "survivor" ? "ok" : o.status === "pruned" || o.status === "step_error" ? "err" : "warn";
      const badge = makeBadge(o.status || "--", kind);
      const label = document.createElement("span");
      label.textContent = `${o.branch_id} (${o.duration_ms ?? 0}ms)`;
      pill.append(label, badge);
      if (o.scar_reason) {
        pill.title = o.scar_reason;
      }
      row.appendChild(pill);
    }
    els.raceOutcome.appendChild(row);
  }
}

async function handleRaceSubmit(e) {
  e.preventDefault();
  if (state.raceInFlight) {
    return;
  }
  const rule = els.raceRule.value.trim();
  if (!rule) {
    showBanner("Judge rule (--rule) is required", "err");
    return;
  }
  const ringID = els.raceRingSelect.value.trim() || state.ringHandle?.identity?.ring_id || "";
  if (!ringID) {
    showBanner("Enroll or select a Ring Identity first", "err");
    return;
  }
  const isEnrolled = state.enrolledRings.some((r) => r.ring_id === ringID);
  if (!isEnrolled) {
    showBanner("Selected Ring is not enrolled on boled — click Enroll Ring first", "err");
    return;
  }

  const lines = els.raceCandidates.value
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  let candidates = [];
  let count = 0;
  if (lines.length > 0) {
    for (const line of lines) {
      const idx = line.indexOf("=");
      if (idx <= 0 || idx === line.length - 1) {
        showBanner(`Invalid candidate line "${line}" (expected branch=command)`, "err");
        return;
      }
      const branch = line.slice(0, idx).trim();
      const cmd = line.slice(idx + 1).trim();
      if (!branch || !cmd) {
        showBanner(`Invalid candidate line "${line}" (expected branch=command)`, "err");
        return;
      }
      candidates.push({ branch_id: branch, command: cmd });
    }
  } else {
    const singleCmd = els.raceCmd.value.trim();
    if (!singleCmd) {
      showBanner("Provide a Single Command or Multi-Candidate lines", "err");
      return;
    }
    const rawCount = els.raceCount.value.trim();
    if (!/^[1-8]$/.test(rawCount)) {
      showBanner("Parallel count must be an integer between 1 and 8", "err");
      return;
    }
    count = Number(rawCount);
    candidates = [{ command: singleCmd }];
  }

  state.raceInFlight = true;
  els.raceSubmitBtn.disabled = true;
  els.raceStatusPill.textContent = "Running...";
  startBranchesPolling();

  try {
    const res = await apiFetch("/api/race", {
      method: "POST",
      body: JSON.stringify({
        repo_dir: state.repoDir,
        race: {
          goal: {
            objective: "Ring UI Race",
            rules: { id: "ui-race-rule", command: rule },
            quota: {
              max_steps: 32,
              max_tokens: 128000,
              max_cost_micros: 1000000,
              max_wall_time: 300000000000,
              max_disk_bytes: 268435456,
            },
            issued_by_ring: ringID,
            issued_at: new Date().toISOString(),
          },
          candidates,
          count,
          keep_all_survivors: els.raceKeepAll.checked,
          freeze_winner: els.raceFreeze.checked,
        },
      }),
    });
    renderRaceOutcome(res);
    const passed = Boolean(res.winner_branch_id) || (Array.isArray(res.survivors) && res.survivors.length > 0);
    showBanner(
      passed
        ? `Race finished: winner=${res.winner_branch_id || res.survivors[0]?.branch_id}`
        : `Race finished with 0 survivors (${res.pruned_count ?? 0} pruned)`,
      passed ? "ok" : "err"
    );
    await refreshAll();
  } catch (err) {
    showBanner(`Race failed: ${err.message}`, "err");
  } finally {
    state.raceInFlight = false;
    stopBranchesPolling();
    els.raceSubmitBtn.disabled = false;
    els.raceStatusPill.textContent = "Idle";
  }
}

function renderComposeBar(candidates) {
  if (!Array.isArray(candidates) || candidates.length < 2) {
    els.composeBar.className = "compose-bar hidden";
    els.composeB1.replaceChildren();
    els.composeB2.replaceChildren();
    return;
  }
  els.composeBar.className = "compose-bar";
  const prev1 = els.composeB1.value;
  const prev2 = els.composeB2.value;
  els.composeB1.replaceChildren();
  els.composeB2.replaceChildren();

  for (const c of candidates) {
    const o1 = document.createElement("option");
    o1.value = c.branch_id;
    o1.textContent = c.branch_id;
    els.composeB1.appendChild(o1);

    const o2 = document.createElement("option");
    o2.value = c.branch_id;
    o2.textContent = c.branch_id;
    els.composeB2.appendChild(o2);
  }

  const ids = candidates.map((c) => c.branch_id);
  els.composeB1.value = ids.includes(prev1) ? prev1 : ids[0];
  els.composeB2.value = ids.includes(prev2) && prev2 !== els.composeB1.value ? prev2 : ids[1];
}

async function handleCompose() {
  const b1 = els.composeB1.value;
  const b2 = els.composeB2.value;
  if (!b1 || !b2 || b1 === b2) {
    showBanner("Select two distinct verified branches to compose", "err");
    return;
  }
  els.composeBtn.disabled = true;
  try {
    const res = await apiFetch("/api/compose", {
      method: "POST",
      body: JSON.stringify({
        repo_dir: state.repoDir,
        branch_1: b1,
        branch_2: b2,
        merged_branch_id: els.composeOut.value.trim(),
      }),
    });
    if (res.status === "verified") {
      els.composeOut.value = "";
      showBanner(`Composed orthogonal branch ${res.branch_id} -> ready for 5-Second Review`, "ok");
      await refreshAll();
    } else {
      const reason = res.scar?.reason || "compose pruned by Judge";
      showBanner(`Compose pruned: ${reason}`, "err");
      await refreshAll();
    }
  } catch (err) {
    showBanner(`Compose failed: ${err.message}`, "err");
  } finally {
    els.composeBtn.disabled = false;
  }
}

els.refreshBtn.addEventListener("click", () => {
  clearBanner();
  refreshAll();
});

els.enrollBtn.addEventListener("click", handleEnroll);
els.racePreset.addEventListener("change", applyPreset);
els.raceForm.addEventListener("submit", handleRaceSubmit);
els.composeBtn.addEventListener("click", handleCompose);

els.repoForm.addEventListener("submit", (e) => {
  e.preventDefault();
  stopBranchesPolling();
  state.branchesReqSeq++;
  state.schedulesReqSeq++;
  state.outboxReqSeq++;
  state.repoDir = els.repoInput.value.trim();
  window.localStorage.setItem("aion_sandbox_repo_dir", state.repoDir);
  resetOutboxForLoading();
  clearBanner();
  refreshAll();
});

els.repoInput.value = state.repoDir;
await initRing();
await refreshAll();
