import { BENCHMARK_SERVERS, BENCHMARK_SUMMARY, PRESET_SCHEMAS } from './benchmark-data.js';

// State
let activeWreckIndex = 0;

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function safePct(value) {
  const n = Number(value);
  return Number.isFinite(n) ? Math.max(0, Math.min(100, Math.round(n))) : 0;
}

function fallbackExecCopy(text) {
  if (typeof document === "undefined" || !document.body || typeof document.execCommand !== "function") {
    return false;
  }
  const ta = document.createElement("textarea");
  ta.value = String(text || "");
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  ta.style.pointerEvents = "none";
  document.body.appendChild(ta);
  ta.select();
  let copied = false;
  try {
    copied = document.execCommand("copy") === true;
  } catch {
    copied = false;
  }
  document.body.removeChild(ta);
  return copied;
}

function safeCopyText(text, onSuccess, onError) {
  const finish = () => {
    if (typeof onSuccess === "function") onSuccess();
  };
  const fail = () => {
    if (typeof onError === "function") onError();
  };
  try {
    if (typeof navigator !== "undefined" && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(String(text || "")).then(finish).catch(() => {
        if (fallbackExecCopy(text)) finish();
        else fail();
      });
      return;
    }
  } catch {
    // Fallback below when Clipboard API is restricted in headless/sandboxed contexts
  }
  if (fallbackExecCopy(text)) finish();
  else fail();
}

// Disaster Wreck Scenarios
const WRECKS = [
  {
    id: "double-charge",
    tag: "WRECK 01",
    title: "The Retry Double-Charge",
    subtitle: "Transient network timeout triggers un-idempotent mutation replay",
    vetoClass: "VETO_IDEMP",
    checkId: "TC-IDEMP-001 / TC-IDEMP-002",
    financialLoss: "2× – 10×",
    lossLabel: "Duplicate Charges / Writes on Retry",
    affectedRate: "Any un-idempotent mutation tool",
    steps: [
      { sender: "Agent", text: "Calling create_payment_intent({ amount: 3400, customer: 'cus_9a2b' })...", status: "pending" },
      { sender: "Network", text: "Gateway timeout (504) after 4000ms. Socket drop after upstream commit.", status: "warn" },
      { sender: "Agent", text: "Timeout encountered. Retrying transaction attempt #2...", status: "pending" },
      { sender: "Server", text: "Charge 1 succeeded: ch_101. Charge 2 created: ch_102 (duplicate mutation)!", status: "error" },
      { sender: "ToolVeto", text: "CRITICAL VETO: Sequential replay executed without idempotencyKey. Merge Blocked.", status: "veto" }
    ],
    codeDiff: `// ToolVeto Fix: Enforce Idempotency via @toolveto/shield or Schema + Dedup Store
+ import { shield } from '@toolveto/shield';
+ export default shield(server, { idempotency: true, loopLimit: { count: 5, windowMs: 30_000 } });`
  },
  {
    id: "runaway-loop",
    tag: "WRECK 02",
    title: "The 47× Runaway Retry Loop",
    subtitle: "Raw 500 error string leaves LLM blind; repeating identical call until budget exhausts",
    vetoClass: "VETO_PANIC",
    checkId: "TC-FUZZ-001 / TC-ERR-001",
    financialLoss: "10× – 40×",
    lossLabel: "Wasted LLM Token & Turn Spend",
    affectedRate: "Opaque 500 / stack-trace responses",
    steps: [
      { sender: "Agent", text: "Calling schedule_meeting({ date: 'tomorrow morning', user: 'u_89' })...", status: "pending" },
      { sender: "Server", text: "500 Internal Server Error: TypeError: Cannot read property 'split' of undefined at parseDate()", status: "error" },
      { sender: "Agent", text: "Error gave no parameter context. Retrying: schedule_meeting({ date: 'tomorrow morning' })... (Attempt 2/47)", status: "warn" },
      { sender: "Server", text: "500 Internal Server Error (Identical stack trace repeated until token window exhausted)", status: "error" },
      { sender: "ToolVeto", text: "CRITICAL VETO: Error response lacks parameter citation and self-correction format. Merge Blocked.", status: "veto" }
    ],
    codeDiff: `// ToolVeto Fix: Structured Self-Correction Error
- return { error: err.stack };
+ return {
+   isError: true,
+   content: [{ type: "text", text: "Invalid parameter 'date': Value 'tomorrow morning' is not ISO-8601. Example: '2026-10-15T09:00:00Z'." }]
+ };`
  },
  {
    id: "context-bomb",
    tag: "WRECK 03",
    title: "The 57,000-Token Context Bomb",
    subtitle: "Unbounded query dumps 2,400 rows into prompt context, wiping agent memory",
    vetoClass: "VETO_DATALOSS",
    checkId: "TC-CTX-001 / TC-SCHEMA-003",
    financialLoss: "100%",
    lossLabel: "Context Window Memory Eviction",
    affectedRate: "90% of tested servers",
    steps: [
      { sender: "Agent", text: "Calling list_customers({ status: 'active' }) to find single customer email...", status: "pending" },
      { sender: "Server", text: "Streaming 2,480 customer JSON objects (412 KB payload, ~57,200 tokens)...", status: "warn" },
      { sender: "LLM", text: "Context limit exceeded! Older system instructions and tool schemas truncated.", status: "error" },
      { sender: "Agent", text: "Reasoning corrupted. Hallucinating tool names and arguments.", status: "error" },
      { sender: "ToolVeto", text: "CRITICAL VETO: Collection tool 'list_customers' lacks pagination bounds (limit/max_results). Merge Blocked.", status: "veto" }
    ],
    codeDiff: `// ToolVeto Fix: Strict Pagination Window
  inputSchema: {
    type: "object",
    properties: {
+     limit: z.number().int().min(1).max(100).default(25).describe("Max items to protect LLM context"),
+     cursor: z.string().optional().describe("Pagination cursor token")
    }
  }`
  }
];

// In-Browser Evaluation Engine (Pure Client-Side Implementation of ToolVeto Checks)
export function evaluateToolsLocally(tools) {
  if (!tools || !Array.isArray(tools) || tools.length === 0) {
    return {
      score: 0,
      tier: "REJECTED",
      vetoTriggered: true,
      vetoReason: "No tools found in schema manifest",
      dimensions: { d1: 0, d2: 0, d3: 0, d4: 0, d5: 0 },
      findings: [{ level: "CRITICAL", id: "TC-SCHEMA-002", tool: "all", message: "Empty tool collection" }],
      fixes: []
    };
  }

  const findings = [];
  const fixes = [];
  let hasCriticalVeto = false;
  let vetoReason = "";

  const mutationKeywords = ["create", "update", "delete", "post", "send", "charge", "refund", "execute", "run", "deploy", "purge", "write", "insert", "drop"];
  const collectionKeywords = ["list", "search", "find", "get_all", "query", "scan", "fetch_all"];

  const toolNames = tools.map(t => (t && typeof t.name === "string" ? t.name : ""));

  let d1Score = 100;
  let d2Score = 80;
  let d3Score = 100;
  let d4Score = 90;
  let d5Score = 100;

  for (const tool of tools) {
    if (!tool || typeof tool !== "object") continue;
    const name = typeof tool.name === "string" && tool.name.trim() ? tool.name.trim() : "unnamed_tool";
    const lowerName = name.toLowerCase();
    const isMutation = mutationKeywords.some(kw => lowerName.includes(kw));
    const isCollection = collectionKeywords.some(kw => lowerName.includes(kw));
    const schema = tool.inputSchema && typeof tool.inputSchema === "object" ? tool.inputSchema : {};
    const props = schema.properties && typeof schema.properties === "object" ? schema.properties : {};
    const propKeys = Object.keys(props);

    // D1 Checks: Idempotency
    if (isMutation) {
      const hasIdempotencyKey = propKeys.some(k => {
        const lk = k.toLowerCase();
        return lk.includes("idemp") || lk === "client_request_token" || lk === "client_msg_id" || lk === "request_id";
      });

      if (!hasIdempotencyKey) {
        hasCriticalVeto = true;
        vetoReason = `Mutation tool '${name}' lacks idempotency key parameter (TC-IDEMP-003)`;
        d1Score = Math.min(d1Score, 20);
        findings.push({
          level: "CRITICAL",
          id: "TC-IDEMP-003",
          tool: name,
          message: `Missing explicit idempotency key in schema definition for mutation tool '${name}'. Susceptible to duplicate charges/operations on agent timeout.`
        });
        fixes.push({
          tool: name,
          issue: "Missing idempotency key parameter",
          diff: `+ idempotency_key: z.string().uuid().describe("Unique token preventing duplicate mutations on retry")`
        });
      }

      // D5 Check: State Auditability & Pairing
      const companionRead = toolNames.some(other => {
        const lOther = other.toLowerCase();
        return (lOther.startsWith("get_") || lOther.startsWith("read_") || lOther.startsWith("inspect_")) &&
          (lOther.includes(lowerName.replace(/^(create_|update_|delete_)/, "")) || lowerName.includes(lOther.replace(/^(get_|read_)/, "")));
      });

      if (!companionRead) {
        d5Score = Math.min(d5Score, 30);
        findings.push({
          level: "HIGH",
          id: "TC-PAIR-001",
          tool: name,
          message: `Mutation tool '${name}' lacks companion inspection query tool. Agents cannot verify pre/post state changes.`
        });
        fixes.push({
          tool: name,
          issue: "Missing companion inspection read tool",
          diff: `+ // Register companion read tool for verification\n+ server.tool("get_${name.replace(/^(create_|update_)/, "")}", { id: z.string() }, async ({ id }) => ...);`
        });
      }
    }

    // D3 Checks: Context Hygiene & Pagination
    if (isCollection) {
      const hasPagination = propKeys.some(k => {
        const lk = k.toLowerCase();
        return lk.includes("limit") || lk.includes("pagesize") || lk.includes("max_results") || lk.includes("per_page") || lk === "count";
      });

      if (!hasPagination) {
        hasCriticalVeto = true;
        vetoReason = `Collection tool '${name}' lacks pagination bounds (TC-CTX-001 / Context Bomb)`;
        d3Score = Math.min(d3Score, 50);
        findings.push({
          level: "CRITICAL",
          id: "TC-CTX-001",
          tool: name,
          message: `Collection query tool '${name}' exposes no pagination parameters. May return thousands of rows, evicting LLM context.`
        });
        fixes.push({
          tool: name,
          issue: "Unbounded collection query (Context Bomb)",
          diff: `+ limit: z.number().int().min(1).max(100).default(25).describe("Max rows returned to protect LLM context"),\n+ cursor: z.string().optional().describe("Cursor token for forward pagination")`
        });
      }
    }

    // Schema Ergonomics (TC-SCHEMA-001)
    for (const [propName, propDef] of Object.entries(props)) {
      const desc = propDef && typeof propDef === "object" && typeof propDef.description === "string" ? propDef.description : "";
      if (desc.trim().length === 0) {
        d3Score = Math.min(d3Score, 75);
        findings.push({
          level: "MEDIUM",
          id: "TC-SCHEMA-001",
          tool: `${name}.${propName}`,
          message: `Field '${propName}' in tool '${name}' has no description. Degrades agent tool-selection precision.`
        });
      }
    }
  }

  // Calculate composite score (matching @toolveto/core weights: D1 35%, D2 20%, D3 20%, D4 15%, D5 10%)
  const baseScore = Math.round(
    d1Score * 0.35 +
    d2Score * 0.20 +
    d3Score * 0.20 +
    d4Score * 0.15 +
    d5Score * 0.10
  );

  const phi = hasCriticalVeto ? 0.4 : 1.0;
  const finalScore = Math.round(baseScore * phi);

  let tier = "REJECTED";
  if (!hasCriticalVeto) {
    if (finalScore >= 90) tier = "PLATINUM";
    else if (finalScore >= 80) tier = "GOLD";
    else if (finalScore >= 70) tier = "SILVER";
    else if (finalScore >= 60) tier = "BRONZE";
  }

  return {
    score: finalScore,
    tier,
    vetoTriggered: hasCriticalVeto,
    vetoReason,
    dimensions: {
      d1: d1Score,
      d2: d2Score,
      d3: d3Score,
      d4: d4Score,
      d5: d5Score
    },
    findings,
    fixes
  };
}

// UI Initialization
if (typeof document !== "undefined") {
  document.addEventListener("DOMContentLoaded", () => {
    initHeroCopyTabs();
    initDisasterPlayer();
    initPlayground();
    initBenchmarkGrid();
    initDiffModal();
    initStatsCounters();
    initHeroChaosCanvas();
    initHeroFlightDeck();
    initWaveformOscilloscope();
    initBentoSpotlight();
    initRoiSlider();
    initDocsSearch();
    initMobileNavMenu();
    initDocsNavActiveSync();
    initPricingPage();
    initStateOfMcpSearch();
  });
}

// 1. Hero Terminal Copy Tabs
function initHeroCopyTabs() {
  const tabs = document.querySelectorAll(".cmd-tab");
  const cmdText = document.getElementById("hero-cmd-text");
  const copyBtn = document.getElementById("hero-copy-btn");

  const commands = {
    npx: "npx toolveto@latest check",
    cbom: "npx toolveto@latest cbom https://mcp.example.com -o cbom.cdx.json",
    docker: "docker run --rm -v \"$(pwd):/work\" ghcr.io/toolveto/toolveto check",
    action: `- uses: actions/checkout@v4\n- uses: toolveto/toolveto@v1`
  };

  tabs.forEach(tab => {
    tab.addEventListener("click", () => {
      tabs.forEach(t => t.classList.remove("active"));
      tab.classList.add("active");
      const key = tab.dataset.cmd;
      if (cmdText && commands[key]) {
        cmdText.textContent = commands[key];
      }
    });
  });

  if (copyBtn && cmdText) {
    copyBtn.addEventListener("click", () => {
      safeCopyText(cmdText.textContent, () => {
        const labelSpan = copyBtn.querySelector("span");
        const prevText = labelSpan ? labelSpan.textContent : "COPY";
        if (labelSpan) labelSpan.textContent = "COPIED!";
        copyBtn.classList.add("copied");
        setTimeout(() => {
          if (labelSpan) labelSpan.textContent = prevText;
          copyBtn.classList.remove("copied");
        }, 2000);
      });
    });
  }
}

// 2. Interactive Disaster Replay Player (Beat 2)
function initDisasterPlayer() {
  const tabs = document.querySelectorAll(".disaster-nav-btn");
  const displayTitle = document.getElementById("wreck-title");
  const displaySubtitle = document.getElementById("wreck-subtitle");
  const displayTag = document.getElementById("wreck-tag");
  const displayLoss = document.getElementById("wreck-loss");
  const displayLossLabel = document.getElementById("wreck-loss-label");
  const displayVeto = document.getElementById("wreck-veto-badge");
  const displayCheck = document.getElementById("wreck-check-id");
  const chatLogs = document.getElementById("wreck-chat-logs");
  const codeDiff = document.getElementById("wreck-code-diff");
  if (!tabs.length && !chatLogs) return;

  function renderWreck(index) {
    activeWreckIndex = index;
    const w = WRECKS[index];
    if (!w) return;

    tabs.forEach((tab, i) => {
      tab.classList.toggle("active", i === index);
    });

    if (displayTitle) displayTitle.textContent = w.title;
    if (displaySubtitle) displaySubtitle.textContent = w.subtitle;
    if (displayTag) displayTag.textContent = w.tag;
    if (displayLoss) displayLoss.textContent = w.financialLoss;
    if (displayLossLabel) displayLossLabel.textContent = w.lossLabel;
    if (displayVeto) displayVeto.textContent = w.vetoClass;
    if (displayCheck) displayCheck.textContent = w.checkId;
    if (codeDiff) codeDiff.textContent = w.codeDiff;

    if (chatLogs) {
      chatLogs.textContent = "";
      w.steps.forEach((step, idx) => {
        const div = document.createElement("div");
        div.className = `wreck-step status-${step.status}`;
        div.style.animationDelay = `${idx * 120}ms`;
        const senderEl = document.createElement("div");
        senderEl.className = "step-sender";
        senderEl.textContent = step.sender;
        const bubbleEl = document.createElement("div");
        bubbleEl.className = "step-bubble";
        bubbleEl.textContent = step.text;
        div.appendChild(senderEl);
        div.appendChild(bubbleEl);
        chatLogs.appendChild(div);
      });
    }
  }

  tabs.forEach((tab, idx) => {
    tab.addEventListener("click", () => {
      renderWreck(idx);
    });
  });

  renderWreck(0);
}

// 3. Interactive Playground (Beat 3)
function initPlayground() {
  const presetBtns = document.querySelectorAll(".preset-btn");
  const schemaEditor = document.getElementById("schema-editor-textarea");
  const runBtn = document.getElementById("run-lint-btn");
  const jsonErrorBanner = document.getElementById("pg-json-error");
  if (!schemaEditor) return;

  const scoreNum = document.getElementById("pg-score-number");
  const tierBadge = document.getElementById("pg-tier-badge");
  const vetoAlert = document.getElementById("pg-veto-alert");
  const vetoReason = document.getElementById("pg-veto-reason");

  const barD1 = document.getElementById("pg-bar-d1");
  const barD2 = document.getElementById("pg-bar-d2");
  const barD3 = document.getElementById("pg-bar-d3");
  const barD4 = document.getElementById("pg-bar-d4");
  const barD5 = document.getElementById("pg-bar-d5");

  const valD1 = document.getElementById("pg-val-d1");
  const valD2 = document.getElementById("pg-val-d2");
  const valD3 = document.getElementById("pg-val-d3");
  const valD4 = document.getElementById("pg-val-d4");
  const valD5 = document.getElementById("pg-val-d5");

  const findingsContainer = document.getElementById("pg-findings-list");
  const fixDiffContainer = document.getElementById("pg-fix-diff");

  function showJsonError(msg) {
    if (!jsonErrorBanner) return;
    if (msg) {
      jsonErrorBanner.textContent = msg;
      jsonErrorBanner.classList.remove("hidden");
    } else {
      jsonErrorBanner.textContent = "";
      jsonErrorBanner.classList.add("hidden");
    }
  }

  function runAudit() {
    let parsed = null;
    try {
      parsed = JSON.parse(schemaEditor.value);
      showJsonError("");
    } catch (e) {
      showJsonError(`Invalid JSON in schema editor: ${e && e.message ? e.message : "Syntax error"}`);
      return;
    }

    const tools = Array.isArray(parsed) ? parsed : (parsed && Array.isArray(parsed.tools) ? parsed.tools : (parsed && typeof parsed === "object" ? [parsed] : []));
    const res = evaluateToolsLocally(tools);

    // Update Score & Tier
    if (scoreNum) scoreNum.textContent = String(res.score);
    if (tierBadge) {
      tierBadge.textContent = res.tier;
      tierBadge.className = `tier-badge tier-${res.tier.toLowerCase()}`;
    }

    // Update VETO Alert Banner
    if (vetoAlert && vetoReason) {
      if (res.vetoTriggered) {
        vetoAlert.classList.remove("hidden");
        vetoReason.textContent = res.vetoReason;
      } else {
        vetoAlert.classList.add("hidden");
      }
    }

    // Update Dimensional Bars
    if (barD1 && valD1) { barD1.style.width = `${res.dimensions.d1}%`; valD1.textContent = `${res.dimensions.d1}/100`; }
    if (barD2 && valD2) { barD2.style.width = `${res.dimensions.d2}%`; valD2.textContent = `${res.dimensions.d2}/100`; }
    if (barD3 && valD3) { barD3.style.width = `${res.dimensions.d3}%`; valD3.textContent = `${res.dimensions.d3}/100`; }
    if (barD4 && valD4) { barD4.style.width = `${res.dimensions.d4}%`; valD4.textContent = `${res.dimensions.d4}/100`; }
    if (barD5 && valD5) { barD5.style.width = `${res.dimensions.d5}%`; valD5.textContent = `${res.dimensions.d5}/100`; }

    // Update Findings List (strictly XSS-safe DOM creation via textContent)
    if (findingsContainer) {
      findingsContainer.textContent = "";
      if (res.findings.length === 0) {
        const passNote = document.createElement("div");
        passNote.className = "pass-note";
        passNote.textContent = "All client-side Crash Lab schema checks passed! Run `npx toolveto@latest check` locally for the full 50-check deterministic suite.";
        findingsContainer.appendChild(passNote);
      } else {
        res.findings.forEach(f => {
          const item = document.createElement("div");
          item.className = `finding-item level-${f.level.toLowerCase()}`;

          const badge = document.createElement("span");
          badge.className = "finding-badge";
          badge.textContent = f.level;

          const fid = document.createElement("span");
          fid.className = "finding-id";
          fid.textContent = f.id;

          const ftool = document.createElement("span");
          ftool.className = "finding-tool";
          ftool.textContent = f.tool;

          const fmsg = document.createElement("div");
          fmsg.className = "finding-msg";
          fmsg.textContent = f.message;

          item.appendChild(badge);
          item.appendChild(fid);
          item.appendChild(ftool);
          item.appendChild(fmsg);
          findingsContainer.appendChild(item);
        });
      }
    }

    // Update Actionable Fix Diff
    if (fixDiffContainer) {
      if (res.fixes.length > 0) {
        fixDiffContainer.textContent = res.fixes.map(f => `// Fix for ${f.tool} (${f.issue}):\n${f.diff}`).join("\n\n");
      } else if (tools.length === 0) {
        fixDiffContainer.textContent = "// Add at least one MCP tool definition to generate automated Zod / FastMCP remediation diffs.";
      } else {
        fixDiffContainer.textContent = "// No client-side Crash Lab schema issues detected. Run `npx toolveto@latest check` locally for the full 50-check deterministic suite.";
      }
    }
  }

  presetBtns.forEach(btn => {
    btn.addEventListener("click", () => {
      presetBtns.forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      const key = btn.dataset.preset;
      if (key === "empty") {
        schemaEditor.value = "[]";
        runAudit();
      } else if (PRESET_SCHEMAS[key]) {
        schemaEditor.value = JSON.stringify(PRESET_SCHEMAS[key].tools, null, 2);
        runAudit();
      }
    });
  });

  if (runBtn) {
    runBtn.addEventListener("click", runAudit);
  }

  // Initial load (respect ?preset=empty or ?tools=[] query parameters)
  const params = new URLSearchParams(window.location.search);
  const presetParam = params.get("preset");
  const toolsParam = params.get("tools");
  if (presetParam === "empty" || toolsParam === "[]") {
    presetBtns.forEach(b => b.classList.remove("active"));
    schemaEditor.value = "[]";
  } else if (presetParam && PRESET_SCHEMAS[presetParam]) {
    presetBtns.forEach(b => b.classList.toggle("active", b.dataset.preset === presetParam));
    schemaEditor.value = JSON.stringify(PRESET_SCHEMAS[presetParam].tools, null, 2);
  } else {
    schemaEditor.value = JSON.stringify(PRESET_SCHEMAS.stripe_payment.tools, null, 2);
  }
  runAudit();
}

// 4. Benchmark Grid (Beat 4: The 10-Server Wall)
function initBenchmarkGrid() {
  const grid = document.getElementById("benchmark-cards-grid");
  const filterInput = document.getElementById("benchmark-search-input");
  const emptyBox = document.getElementById("benchmark-empty-state");
  const clearBtn = document.getElementById("benchmark-clear-btn");
  if (!grid) return;

  function renderCards(filterText = "") {
    grid.textContent = "";
    const normalized = String(filterText || "").trim().toLowerCase();
    const filtered = BENCHMARK_SERVERS.filter(s =>
      s.name.toLowerCase().includes(normalized) ||
      s.repo.toLowerCase().includes(normalized) ||
      s.category.toLowerCase().includes(normalized)
    );

    if (emptyBox) {
      const msgEl = emptyBox.querySelector("p");
      if (filtered.length === 0) {
        if (msgEl) {
          msgEl.textContent = `No audited MCP repositories matched "${String(filterText || "").slice(0, 80)}". Try searching for Stripe, GitHub, Cloudflare, or SQLite.`;
        }
        emptyBox.classList.remove("hidden");
      } else {
        emptyBox.classList.add("hidden");
      }
    }

    filtered.forEach(s => {
      const card = document.createElement("div");
      card.className = "benchmark-card";
      const safeTierClass = String(s.tier || "").toLowerCase().replace(/[^a-z0-9_-]/g, "");
      const safeRepoPath = String(s.repo || "")
        .split("/")
        .map((seg) => encodeURIComponent(seg))
        .join("/");
      const d1 = safePct(s.dimensions?.d1);
      const d2 = safePct(s.dimensions?.d2);
      const d3 = safePct(s.dimensions?.d3);
      const d4 = safePct(s.dimensions?.d4);
      const d5 = safePct(s.dimensions?.d5);
      card.innerHTML = `
        <div class="card-header">
          <div class="repo-meta">
            <span class="repo-category">${escapeHtml(s.category)}</span>
            <h4 class="repo-name">${escapeHtml(s.name)}</h4>
            <a href="https://github.com/${safeRepoPath}" target="_blank" rel="noreferrer" class="repo-link">${escapeHtml(s.repo)}</a>
          </div>
          <div class="stars-badge">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"></polygon></svg>
            ${escapeHtml(s.stars)}
          </div>
        </div>
        
        <div class="score-row">
          <div class="score-pill">
            <span class="score-val">${escapeHtml(s.score)}</span>
            <span class="score-denom">/100</span>
          </div>
          <span class="tier-pill tier-${safeTierClass}">${escapeHtml(s.tier)}</span>
          <span class="gate-pill">CI: ${escapeHtml(s.ciGate)} (${escapeHtml(s.criticalFailures)} Crit)</span>
        </div>

        <div class="dim-micro-bars">
          <div class="micro-bar-col" title="D1 Idempotency: ${d1}%">
            <span class="dim-label">D1</span>
            <div class="micro-track"><div class="micro-fill" style="height: ${d1}%"></div></div>
          </div>
          <div class="micro-bar-col" title="D2 Errors: ${d2}%">
            <span class="dim-label">D2</span>
            <div class="micro-track"><div class="micro-fill" style="height: ${d2}%"></div></div>
          </div>
          <div class="micro-bar-col" title="D3 Context: ${d3}%">
            <span class="dim-label">D3</span>
            <div class="micro-track"><div class="micro-fill" style="height: ${d3}%"></div></div>
          </div>
          <div class="micro-bar-col" title="D4 Bounds: ${d4}%">
            <span class="dim-label">D4</span>
            <div class="micro-track"><div class="micro-fill" style="height: ${d4}%"></div></div>
          </div>
          <div class="micro-bar-col" title="D5 Audit: ${d5}%">
            <span class="dim-label">D5</span>
            <div class="micro-track"><div class="micro-fill" style="height: ${d5}%"></div></div>
          </div>
        </div>

        <div class="issue-box">
          <strong>Primary Vulnerability:</strong>
          <p>${escapeHtml(s.keyIssue)}</p>
        </div>

        <div class="card-footer">
          <button type="button" class="open-pr-btn" data-action="open-pr-diff" data-server-id="${escapeHtml(s.id)}">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="18" cy="18" r="3"></circle><circle cx="6" cy="6" r="3"></circle><path d="M13 6h3a2 2 0 0 1 2 2v7"></path><line x1="6" y1="9" x2="6" y2="21"></line></svg>
            Inspect PR Diff
          </button>
        </div>
      `;
      grid.appendChild(card);
    });

    grid.querySelectorAll(".open-pr-btn").forEach(btn => {
      btn.addEventListener("click", () => {
        const serverId = btn.dataset.serverId;
        const target = BENCHMARK_SERVERS.find(s => s.id === serverId);
        if (target) openDiffModal(target);
      });
    });
  }

  if (filterInput) {
    filterInput.addEventListener("input", (e) => {
      renderCards(e.target.value);
    });
  }

  if (clearBtn && filterInput) {
    clearBtn.addEventListener("click", () => {
      filterInput.value = "";
      renderCards("");
      filterInput.focus();
    });
  }

  const params = new URLSearchParams(window.location.search);
  const initialQuery = params.get("search") || "";
  if (filterInput && initialQuery) {
    filterInput.value = initialQuery;
  }
  renderCards(initialQuery);
}

// 5. PR Diff Modal Viewer
let activeModalServer = null;

let lastDiffModalOpener = null;

function openDiffModal(server) {
  activeModalServer = server;
  const modal = document.getElementById("diff-modal");
  const modalTitle = document.getElementById("modal-repo-name");
  const modalPrTitle = document.getElementById("modal-pr-title");
  const modalDiffText = document.getElementById("modal-diff-content");
  const modalSummary = document.getElementById("modal-summary-text");

  if (!modal) return;
  lastDiffModalOpener = document.activeElement instanceof HTMLElement ? document.activeElement : null;

  if (modalTitle) modalTitle.textContent = `${server.name} (${server.repo})`;
  if (modalPrTitle) modalPrTitle.textContent = server.prTitle;
  if (modalDiffText) modalDiffText.textContent = server.diffSnippet;
  if (modalSummary) {
    modalSummary.innerHTML = `
      <p><strong>Evaluated Score:</strong> <span class="score-highlight">${escapeHtml(server.score)}/100</span> [Tier: ${escapeHtml(server.tier)}]</p>
      <p><strong>CI Merge Gate:</strong> <strong style="color: #ff8095;"><span aria-hidden="true">🔴 </span>${escapeHtml(server.ciGate)} (${escapeHtml(server.criticalFailures)} Critical Failures)</strong></p>
      <p><strong>Fatal Veto Code:</strong> <code>${escapeHtml(server.criticalVeto)}</code></p>
      <p><strong>Root Cause:</strong> ${escapeHtml(server.keyIssue)}</p>
      <p><strong>Prepared Patch Manifest:</strong> <code>${escapeHtml(server.prArtifact)}</code></p>
    `;
  }

  modal.classList.add("open");
  document.body.style.overflow = "hidden";
  const mainEl = document.querySelector("main");
  if (mainEl) mainEl.setAttribute("inert", "");
  const closeBtn = document.getElementById("modal-close-btn");
  if (closeBtn) closeBtn.focus();
}

function initDiffModal() {
  const modal = document.getElementById("diff-modal");
  const closeBtn = document.getElementById("modal-close-btn");
  const copyDiffBtn = document.getElementById("modal-copy-diff-btn");

  function closeModal() {
    if (modal) modal.classList.remove("open");
    document.body.style.overflow = "";
    const mainEl = document.querySelector("main");
    if (mainEl) mainEl.removeAttribute("inert");
    if (lastDiffModalOpener && lastDiffModalOpener.isConnected && typeof lastDiffModalOpener.focus === "function") {
      lastDiffModalOpener.focus();
    }
    lastDiffModalOpener = null;
  }

  if (closeBtn) closeBtn.addEventListener("click", closeModal);
  if (modal) {
    modal.addEventListener("click", (e) => {
      if (e.target === modal) closeModal();
    });
  }

  document.addEventListener("keydown", (e) => {
    if (!modal || !modal.classList.contains("open")) return;
    if (e.key === "Escape") {
      e.preventDefault();
      closeModal();
      return;
    }
    if (e.key === "Tab") {
      const focusables = Array.from(
        modal.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')
      );
      if (focusables.length === 0) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (!modal.contains(document.activeElement)) {
        e.preventDefault();
        first.focus();
        return;
      }
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  });

  if (copyDiffBtn) {
    copyDiffBtn.addEventListener("click", () => {
      if (activeModalServer) {
        safeCopyText(activeModalServer.diffSnippet, () => {
          const span = copyDiffBtn.querySelector("span");
          const originalText = span ? span.textContent : copyDiffBtn.textContent;
          if (span) span.textContent = "COPIED TO CLIPBOARD!";
          else copyDiffBtn.textContent = "COPIED TO CLIPBOARD!";
          setTimeout(() => {
            if (span) span.textContent = originalText;
            else copyDiffBtn.textContent = originalText;
          }, 2000);
        });
      }
    });
  }
}

// 6. Animated Metric Counters
function initStatsCounters() {
  const statNumbers = document.querySelectorAll(".stat-counter");
  statNumbers.forEach(stat => {
    const target = parseFloat(stat.dataset.target || 0);
    const isCurrency = stat.dataset.prefix === "$";
    const isPercent = stat.dataset.suffix === "%";
    let current = 0;
    const increment = target / 30;

    const timer = setInterval(() => {
      current += increment;
      if (current >= target) {
        current = target;
        clearInterval(timer);
      }
      let formatted = Math.round(current);
      if (isCurrency) formatted = `$${formatted}`;
      if (isPercent) formatted = `${formatted}%`;
      stat.textContent = formatted;
    }, 40);
  });
}

// 7. Hero Interactive Chaos Particle Canvas
let chaosCanvasBurst = null;

function initHeroChaosCanvas() {
  const canvas = document.getElementById("chaos-particle-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const parent = canvas.parentElement;
  let width = (canvas.width = window.innerWidth);
  let height = (canvas.height = (parent && parent.offsetHeight) ? parent.offsetHeight : 750);

  function onResize() {
    width = canvas.width = window.innerWidth;
    height = canvas.height = (parent && parent.offsetHeight) ? parent.offsetHeight : 750;
  }
  window.addEventListener("resize", onResize);

  let mouse = { x: -9999, y: -9999, radius: 130 };
  window.addEventListener("mousemove", (e) => {
    const rect = canvas.getBoundingClientRect();
    mouse.x = e.clientX - rect.left;
    mouse.y = e.clientY - rect.top;
  });
  window.addEventListener("mouseleave", () => {
    mouse.x = -9999;
    mouse.y = -9999;
  });

  const particles = [];
  const PARTICLE_COUNT = 45;

  class Packet {
    constructor() {
      this.reset();
    }
    reset() {
      this.x = Math.random() * (width * 0.45);
      this.y = Math.random() * height;
      this.vx = 1.2 + Math.random() * 2.2;
      this.vy = (Math.random() - 0.5) * 0.8;
      this.radius = 2.5 + Math.random() * 2.5;
      this.isChaos = Math.random() > 0.45;
      this.color = this.isChaos ? "#ff6b81" : "#00f5a0";
      this.glowColor = this.isChaos ? "rgba(255, 107, 129, 0.4)" : "rgba(0, 245, 160, 0.4)";
      this.alpha = 0.4 + Math.random() * 0.6;
      this.history = [];
    }
    update() {
      const dx = mouse.x - this.x;
      const dy = mouse.y - this.y;
      const dist = Math.sqrt(dx * dx + dy * dy);
      if (dist < mouse.radius && dist > 0) {
        const force = (mouse.radius - dist) / mouse.radius;
        this.x -= (dx / dist) * force * 5;
        this.y -= (dy / dist) * force * 5;
      }

      this.x += this.vx;
      this.y += this.vy;

      this.history.push({ x: this.x, y: this.y });
      if (this.history.length > 5) this.history.shift();

      const barrierX = width * 0.58;
      if (this.isChaos && this.x >= barrierX - 25 && this.x <= barrierX + 15) {
        this.vx = -Math.abs(this.vx) * 0.8;
        this.alpha *= 0.6;
        triggerSpark(this.x, this.y, this.color);
      }

      if (this.x > width + 40 || this.x < -40 || this.y < -40 || this.y > height + 40 || this.alpha < 0.1) {
        this.reset();
      }
    }
    draw() {
      if (this.history.length > 1) {
        ctx.beginPath();
        ctx.moveTo(this.history[0].x, this.history[0].y);
        for (let i = 1; i < this.history.length; i++) {
          ctx.lineTo(this.history[i].x, this.history[i].y);
        }
        ctx.strokeStyle = this.glowColor;
        ctx.lineWidth = this.radius * 0.7;
        ctx.stroke();
      }

      ctx.beginPath();
      ctx.arc(this.x, this.y, this.radius, 0, Math.PI * 2);
      ctx.fillStyle = this.color;
      ctx.shadowBlur = 10;
      ctx.shadowColor = this.color;
      ctx.fill();
      ctx.shadowBlur = 0;
    }
  }

  for (let i = 0; i < PARTICLE_COUNT; i++) {
    particles.push(new Packet());
  }

  const sparks = [];
  function triggerSpark(x, y, color) {
    for (let i = 0; i < 6; i++) {
      const angle = Math.random() * Math.PI * 2;
      const speed = 1.2 + Math.random() * 3.2;
      sparks.push({
        x,
        y,
        vx: Math.cos(angle) * speed,
        vy: Math.sin(angle) * speed,
        radius: 1.5,
        color,
        life: 1.0
      });
    }
  }

  chaosCanvasBurst = function() {
    const burstX = width * 0.58;
    const burstY = height * 0.45;
    for (let i = 0; i < 35; i++) {
      triggerSpark(burstX + (Math.random() - 0.5) * 50, burstY + (Math.random() - 0.5) * 100, "#ff6b81");
    }
  };

  let isVisible = true;
  if ("IntersectionObserver" in window) {
    const observer = new IntersectionObserver(([entry]) => {
      isVisible = entry.isIntersecting;
    }, { threshold: 0.1 });
    observer.observe(canvas);
  }

  const prefersReducedMotion =
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function animate() {
    if (isVisible) {
      ctx.clearRect(0, 0, width, height);

      const barrierX = width * 0.58;
      const grad = ctx.createLinearGradient(0, 0, 0, height);
      grad.addColorStop(0, "rgba(10, 215, 230, 0)");
      grad.addColorStop(0.3, "rgba(10, 215, 230, 0.2)");
      grad.addColorStop(0.5, "rgba(255, 107, 129, 0.35)");
      grad.addColorStop(0.7, "rgba(10, 215, 230, 0.2)");
      grad.addColorStop(1, "rgba(10, 215, 230, 0)");

      ctx.beginPath();
      ctx.moveTo(barrierX, 60);
      ctx.quadraticCurveTo(barrierX + 35, height * 0.5, barrierX, height - 60);
      ctx.strokeStyle = grad;
      ctx.lineWidth = 2.5;
      ctx.setLineDash([6, 6]);
      ctx.stroke();
      ctx.setLineDash([]);

      for (const p of particles) {
        if (!prefersReducedMotion) p.update();
        p.draw();
      }

      for (let i = sparks.length - 1; i >= 0; i--) {
        const s = sparks[i];
        s.x += s.vx;
        s.y += s.vy;
        s.life -= 0.04;
        if (s.life <= 0) {
          sparks.splice(i, 1);
          continue;
        }
        ctx.beginPath();
        ctx.arc(s.x, s.y, s.radius * s.life, 0, Math.PI * 2);
        ctx.fillStyle = s.color;
        ctx.globalAlpha = s.life;
        ctx.fill();
        ctx.globalAlpha = 1.0;
      }
    }
    if (!prefersReducedMotion) {
      requestAnimationFrame(animate);
    }
  }
  if (prefersReducedMotion) {
    animate();
  } else {
    requestAnimationFrame(animate);
  }
}

// 8. Interactive Flight Deck & Collision Simulator
function initHeroFlightDeck() {
  const needle = document.getElementById("hud-gauge-needle");
  const hub = document.getElementById("hud-gauge-hub");
  const threatScore = document.getElementById("hud-threat-score");
  const gaugeLabel = document.getElementById("hud-gauge-label");
  const gaugeSub = document.getElementById("hud-gauge-sub");
  const beacon = document.getElementById("hud-beacon");
  const deckTitle = document.getElementById("hud-deck-title");
  const terminal = document.getElementById("hud-stream-terminal");

  const btnReplay = document.getElementById("btn-fault-replay");
  const btnContext = document.getElementById("btn-fault-context");
  const btnLoop = document.getElementById("btn-fault-loop");
  const btnAirbag = document.getElementById("btn-fault-airbag");

  const buttons = [btnReplay, btnContext, btnLoop, btnAirbag];

  function setActive(btn) {
    buttons.forEach(b => b && b.classList.remove("active"));
    if (btn) btn.classList.add("active");
  }

  function setDialColor(color) {
    if (needle) needle.setAttribute("stroke", color);
    if (hub) hub.setAttribute("stroke", color);
  }

  function appendStreamLines(lines) {
    if (!terminal) return;
    terminal.textContent = "";
    lines.forEach((l, idx) => {
      const el = document.createElement("div");
      el.className = `terminal-stream-line ${l.type || ""}`;
      el.textContent = l.text;
      el.style.opacity = "0";
      terminal.appendChild(el);
      setTimeout(() => {
        el.style.transition = "opacity 0.2s ease";
        el.style.opacity = "1";
        terminal.scrollTop = terminal.scrollHeight;
      }, idx * 60);
    });
  }

  if (btnReplay) {
    btnReplay.addEventListener("click", () => {
      setActive(btnReplay);
      if (chaosCanvasBurst) chaosCanvasBurst();
      if (needle) needle.style.transform = "rotate(50deg)";
      setDialColor("#ff6b81");
      if (window.setHudWaveformState) window.setHudWaveformState("danger");
      if (threatScore) {
        threatScore.textContent = "94";
        threatScore.className = "gauge-val danger";
      }
      if (gaugeLabel) {
        gaugeLabel.textContent = "🔴 CRITICAL VETO ENGAGED";
        gaugeLabel.style.color = "#ff8095";
      }
      if (gaugeSub) gaugeSub.textContent = "Missing idempotency key: $340 double charge risk";
      if (beacon) beacon.className = "beacon-pulse red";
      if (deckTitle) deckTitle.textContent = "INJECT: 10× CONCURRENT REPLAY";

      appendStreamLines([
        { text: "// Fault Injected: 10× Simultaneous Replays on 504 Timeout", type: "dim" },
        { text: "[0.00s] > tools/call: stripe.create_payment_intent({ amount: 3400 })", type: "" },
        { text: "[1.20s] ! 504 Gateway Timeout from socket", type: "warn" },
        { text: "[1.22s] > Replay storm: 10 concurrent requests fired in Δt < 15ms", type: "warn" },
        { text: "[1.25s] ❌ FATAL VETO (TC-IDEMP-001): Zero deduplication key found", type: "err" },
        { text: "[1.26s] 💥 Merge Gate Blocked: Direct overcharge vulnerability", type: "err" }
      ]);
    });
  }

  if (btnContext) {
    btnContext.addEventListener("click", () => {
      setActive(btnContext);
      if (chaosCanvasBurst) chaosCanvasBurst();
      if (needle) needle.style.transform = "rotate(62deg)";
      setDialColor("#ff6b81");
      if (window.setHudWaveformState) window.setHudWaveformState("danger");
      if (threatScore) {
        threatScore.textContent = "98";
        threatScore.className = "gauge-val danger";
      }
      if (gaugeLabel) {
        gaugeLabel.textContent = "💣 VETO_DATALOSS (CONTEXT BOMB)";
        gaugeLabel.style.color = "#ff8095";
      }
      if (gaugeSub) gaugeSub.textContent = "57,200 tokens dumped; prompt window eviction";
      if (beacon) beacon.className = "beacon-pulse red";
      if (deckTitle) deckTitle.textContent = "INJECT: 57k CONTEXT BOMB";

      appendStreamLines([
        { text: "// Fault Injected: Unbounded list_customers query", type: "dim" },
        { text: "[0.00s] > tools/call: stripe.list_customers({ status: 'active' })", type: "" },
        { text: "[0.45s] ! Streaming 2,480 JSON objects (412 KB unpaginated)", type: "warn" },
        { text: "[0.48s] ⚠️ Token window overflow: 57,200 tokens consumed (44% of context)", type: "warn" },
        { text: "[0.50s] ❌ FATAL VETO (TC-CTX-001): Query exceeds 8,000 token limit", type: "err" },
        { text: "[0.52s] 💥 Older system reasoning evicted from LLM memory", type: "err" }
      ]);
    });
  }

  if (btnLoop) {
    btnLoop.addEventListener("click", () => {
      setActive(btnLoop);
      if (chaosCanvasBurst) chaosCanvasBurst();
      if (needle) needle.style.transform = "rotate(40deg)";
      setDialColor("#0ad7e6");
      if (window.setHudWaveformState) window.setHudWaveformState("warning");
      if (threatScore) {
        threatScore.textContent = "88";
        threatScore.className = "gauge-val danger";
      }
      if (gaugeLabel) {
        gaugeLabel.textContent = "🔄 VETO_PANIC (47× RETRY SPIRAL)";
        gaugeLabel.style.color = "#0ad7e6";
      }
      if (gaugeSub) gaugeSub.textContent = "Raw 500 error causes recursive agent retry spiral";
      if (beacon) beacon.className = "beacon-pulse red";
      if (deckTitle) deckTitle.textContent = "INJECT: 47× RETRY SPIRAL";

      appendStreamLines([
        { text: "// Fault Injected: Cryptic 500 stack trace returned to LLM", type: "dim" },
        { text: "[0.00s] > tools/call: schedule_meeting({ date: 'tomorrow morning' })", type: "" },
        { text: "[0.12s] ! 500 Internal Server Error: TypeError at parseDate()", type: "err" },
        { text: "[0.15s] > Agent has no citation for failing field; retrying #2...", type: "warn" },
        { text: "[1.85s] ! Recursion detected: Identical call repeated 47 times", type: "warn" },
        { text: "[1.88s] ❌ FATAL VETO (TC-ERR-001): Missing structured self-correction format", type: "err" }
      ]);
    });
  }

  if (btnAirbag) {
    btnAirbag.addEventListener("click", () => {
      setActive(btnAirbag);
      if (needle) needle.style.transform = "rotate(-45deg)";
      setDialColor("#00f5a0");
      if (window.setHudWaveformState) window.setHudWaveformState("safe");
      if (threatScore) {
        threatScore.textContent = "04";
        threatScore.className = "gauge-val safe";
      }
      if (gaugeLabel) {
        gaugeLabel.textContent = "🛡️ TOOLVETO AIRBAG DEPLOYED";
        gaugeLabel.style.color = "#00f5a0";
      }
      if (gaugeSub) gaugeSub.textContent = "Atomic deduplication + circuit breaker active (Platinum)";
      if (beacon) beacon.className = "beacon-pulse green";
      if (deckTitle) deckTitle.textContent = "TOOLVETO SHIELD: ACTIVE DEFENSE";

      appendStreamLines([
        { text: "// Engaging @toolveto/shield Runtime Airbag Middleware...", type: "dim" },
        { text: "[0.00s] 🛡️ Synthesizing atomic IdempotencyKey token on mutation", type: "pass" },
        { text: "[0.02s] 🛡️ Memory deduplication lock acquired for customer cus_9a2b", type: "pass" },
        { text: "[0.04s] 🛡️ Sequential replayed calls intercepted & returned cached ch_101", type: "pass" },
        { text: "[0.05s] 🛡️ Pagination bounds injected: limit=25, cursor forward token", type: "pass" },
        { text: "✅ EVALUATION PASSED: 100/100 PLATINUM (Φ = 1.0). Zero Overcharges.", type: "pass" }
      ]);
    });
  }
}

// 9. Live Waveform Oscilloscope
function initWaveformOscilloscope() {
  const canvas = document.getElementById("hud-waveform-canvas");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const prefersReducedMotion =
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  let step = 0;
  let waveMode = "danger";

  window.setHudWaveformState = function(mode) {
    waveMode = mode;
    if (prefersReducedMotion) {
      drawWaveform();
    }
  };

  function updateResolution() {
    const w = canvas.offsetWidth || 220;
    const h = canvas.offsetHeight || 44;
    if (canvas.width !== w || canvas.height !== h) {
      canvas.width = w;
      canvas.height = h;
    }
  }

  function drawWaveform() {
    updateResolution();
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    const midY = h / 2;

    ctx.strokeStyle = "rgba(255, 255, 255, 0.05)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(0, midY);
    ctx.lineTo(w, midY);
    ctx.stroke();

    ctx.beginPath();
    ctx.moveTo(0, midY);

    for (let x = 0; x < w; x++) {
      let y;
      if (waveMode === "danger") {
        const wave1 = Math.sin((x * 0.1) + step) * 12;
        const wave2 = Math.cos((x * 0.04) - (step * 1.6)) * 6;
        const jitter = (Math.sin(x * 1.3 + step * 3) > 0.6) ? ((Math.random() - 0.5) * 8) : 0;
        y = midY + wave1 + wave2 + jitter;
      } else if (waveMode === "warning") {
        const wave1 = Math.sin((x * 0.07) + step) * 10;
        const wave2 = Math.sin((x * 0.2) + (step * 2)) * 4;
        y = midY + wave1 + wave2;
      } else {
        y = midY + Math.sin((x * 0.05) + step) * 8;
      }
      ctx.lineTo(x, y);
    }

    if (waveMode === "danger") {
      ctx.strokeStyle = "#ff6b81";
      ctx.shadowColor = "rgba(255, 107, 129, 0.65)";
    } else if (waveMode === "warning") {
      ctx.strokeStyle = "#0ad7e6";
      ctx.shadowColor = "rgba(10, 215, 230, 0.65)";
    } else {
      ctx.strokeStyle = "#00f5a0";
      ctx.shadowColor = "rgba(0, 245, 160, 0.65)";
    }

    ctx.lineWidth = 2;
    ctx.shadowBlur = 8;
    ctx.stroke();
    ctx.shadowBlur = 0;

    if (!prefersReducedMotion) {
      step += (waveMode === "danger" ? 0.12 : (waveMode === "warning" ? 0.09 : 0.06));
      requestAnimationFrame(drawWaveform);
    }
  }

  if (prefersReducedMotion) {
    drawWaveform();
  } else {
    requestAnimationFrame(drawWaveform);
  }
}

// 10. Bento Mouse-Tracking Spotlight Effect
function initBentoSpotlight() {
  const cards = document.querySelectorAll(".spotlight-card, .wrecks-card, .flight-deck-wrapper");
  cards.forEach(card => {
    card.addEventListener("mousemove", (e) => {
      const rect = card.getBoundingClientRect();
      const x = e.clientX - rect.left;
      const y = e.clientY - rect.top;
      card.style.setProperty("--mouse-x", `${x}px`);
      card.style.setProperty("--mouse-y", `${y}px`);
    });
  });
}

// 11. Interactive Incident & ROI Dynamic Calculator (index.html)
function initRoiSlider() {
  const invocationsSlider = document.getElementById("roi-invocations-slider");
  const toolsSlider = document.getElementById("roi-tools-slider");
  if (!invocationsSlider && !toolsSlider) return;

  const invocationsVal = document.getElementById("roi-invocations-val");
  const toolsVal = document.getElementById("roi-tools-val");

  const chargesEl = document.getElementById("roi-charges-prevented");
  const tokensEl = document.getElementById("roi-tokens-saved");
  const dollarsEl = document.getElementById("roi-dollars-saved");
  const multipleEl = document.getElementById("roi-multiple-val");
  const planLabelEl = document.getElementById("roi-plan-label");

  function calculate() {
    const rawInv = parseInt(invocationsSlider ? invocationsSlider.value : "250000", 10);
    const rawTools = parseInt(toolsSlider ? toolsSlider.value : "8", 10);
    const invocations = Number.isFinite(rawInv) ? Math.max(0, rawInv) : 250000;
    const tools = Number.isFinite(rawTools) ? Math.max(0, rawTools) : 8;

    if (invocationsVal) invocationsVal.textContent = `${invocations.toLocaleString()} / mo`;
    if (toolsVal) toolsVal.textContent = `${tools} ${tools === 1 ? "Tool" : "Tools"}`;

    const doubleCharges = invocations > 0 && tools > 0
      ? Math.max(1, Math.round((invocations * 0.000064) * (tools / 8)))
      : 0;
    const tokenWaste = ((invocations * 16.8) / 1000000).toFixed(1);
    const driftTriageSaved = tools * 55;
    const dollarsSaved = (doubleCharges * 340) + driftTriageSaved;

    if (chargesEl) chargesEl.textContent = String(doubleCharges);
    if (tokensEl) tokensEl.textContent = `${tokenWaste}M`;
    if (dollarsEl) dollarsEl.textContent = `$${dollarsSaved.toLocaleString()}`;

    if (dollarsSaved <= 249) {
      if (multipleEl) multipleEl.textContent = "$0 CLI";
      if (planLabelEl) planLabelEl.textContent = "RECOMMENDED: FREE OSS ($0/MO)";
    } else if (dollarsSaved <= 1200) {
      const netRoi = ((dollarsSaved - 249) / 249).toFixed(1);
      if (multipleEl) multipleEl.textContent = `${netRoi}×`;
      if (planLabelEl) planLabelEl.textContent = "NET ROI (ON TEAM TIER $249)";
    } else {
      const netRoi = ((dollarsSaved - 499) / 499).toFixed(1);
      if (multipleEl) multipleEl.textContent = `${netRoi}×`;
      if (planLabelEl) planLabelEl.textContent = "NET ROI (ON RUNTIME SHIELD $499)";
    }

    updateSliderTrack(invocationsSlider);
    updateSliderTrack(toolsSlider);
  }

  function updateSliderTrack(slider) {
    if (!slider) return;
    const min = parseFloat(slider.min) || 0;
    const max = parseFloat(slider.max) || 100;
    const val = Math.min(max, Math.max(min, parseFloat(slider.value) || 0));
    const pct = max > min ? ((val - min) / (max - min)) * 100 : 0;
    slider.style.background = `linear-gradient(to right, #0ad7e6 0%, #0284c7 ${pct}%, rgba(255,255,255,0.12) ${pct}%, rgba(255,255,255,0.12) 100%)`;
  }

  if (invocationsSlider) invocationsSlider.addEventListener("input", calculate);
  if (toolsSlider) toolsSlider.addEventListener("input", calculate);
  calculate();
}

// 12. Docs Search & Empty State Filter (docs.html)
function initDocsSearch() {
  const input = document.getElementById("docs-search-input");
  const emptyState = document.getElementById("docs-empty-state");
  const clearBtn = document.getElementById("docs-clear-search-btn");
  if (!input) return;

  const sections = Array.from(document.querySelectorAll("[data-doc-section]"));

  function applyFilter(rawQuery) {
    const query = String(rawQuery || "").trim().toLowerCase();
    let visibleCount = 0;
    sections.forEach(sec => {
      const hay = (sec.textContent || "").toLowerCase();
      const match = !query || hay.includes(query);
      sec.style.display = match ? "" : "none";
      if (match) visibleCount++;
    });

    if (emptyState) {
      const p = emptyState.querySelector("p");
      if (visibleCount === 0) {
        if (p) {
          p.textContent = `No documentation sections matched "${String(rawQuery || "").slice(0, 80)}". Try searching for idempotency, shield, GitHub Actions, or AIUC-1.`;
        }
        emptyState.classList.remove("hidden");
      } else {
        emptyState.classList.add("hidden");
      }
    }
  }

  input.addEventListener("input", (e) => applyFilter(e.target.value));
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      input.value = "";
      applyFilter("");
      input.focus();
    });
  }

  const params = new URLSearchParams(window.location.search);
  const initialSearch = params.get("search") || "";
  if (initialSearch) {
    input.value = initialSearch;
  }
  applyFilter(initialSearch);
}

// 13. Pricing Page Server-Aware Positive-Net-ROI Calculator (pricing.html)
function initPricingPage() {
  const callsSlider = document.getElementById("calls-slider");
  const valSlider = document.getElementById("val-slider");
  const rateSlider = document.getElementById("rate-slider");
  const serversSlider = document.getElementById("servers-slider");
  if (!callsSlider || !valSlider || !rateSlider) return;

  const callsDisplay = document.getElementById("calls-display");
  const valDisplay = document.getElementById("val-display");
  const rateDisplay = document.getElementById("rate-display");
  const serversDisplay = document.getElementById("servers-display");

  const statPrevented = document.getElementById("stat-prevented");
  const statCapital = document.getElementById("stat-capital");
  const statTokens = document.getElementById("stat-tokens");
  const statRoi = document.getElementById("stat-roi");
  const planRec = document.getElementById("pricing-plan-rec");

  const params = new URLSearchParams(window.location.search);
  if (params.has("invocations")) {
    const v = Math.max(0, Math.min(250000, parseInt(params.get("invocations") || "0", 10) || 0));
    callsSlider.value = String(v);
  }
  if (params.has("txn")) {
    const v = Math.max(0, Math.min(2000, parseInt(params.get("txn") || "0", 10) || 0));
    valSlider.value = String(v);
  }
  if (params.has("servers") && serversSlider) {
    const v = Math.max(0, Math.min(50, parseInt(params.get("servers") || "0", 10) || 0));
    serversSlider.value = String(v);
  }

  function updateRoi() {
    const rawCalls = parseInt(callsSlider.value, 10);
    const rawVal = parseInt(valSlider.value, 10);
    const rawRate = parseFloat(rateSlider.value);
    const rawServers = serversSlider ? parseInt(serversSlider.value, 10) : 8;

    const calls = Number.isFinite(rawCalls) ? Math.max(0, rawCalls) : 0;
    const val = Number.isFinite(rawVal) ? Math.max(0, rawVal) : 0;
    const rate = Number.isFinite(rawRate) ? Math.max(0, rawRate) : 0;
    const servers = Number.isFinite(rawServers) ? Math.max(0, rawServers) : 0;

    if (callsDisplay) callsDisplay.textContent = calls.toLocaleString();
    if (valDisplay) valDisplay.textContent = `$${val.toLocaleString()} USD`;
    if (rateDisplay) rateDisplay.textContent = `${rate.toFixed(1)}%`;
    if (serversDisplay) serversDisplay.textContent = `${servers} ${servers === 1 ? "Server" : "Servers"}`;

    const prevented = Math.round(calls * (rate / 100));
    const driftTriageSaved = servers * 65;
    const capital = (prevented * val) + driftTriageSaved;
    const tokens = Math.round(calls * 56);

    if (statPrevented) statPrevented.textContent = prevented.toLocaleString();
    if (statCapital) statCapital.textContent = `$${capital.toLocaleString()}`;
    if (statTokens) {
      statTokens.textContent = tokens >= 1000000
        ? `${(tokens / 1000000).toFixed(1)}M tok`
        : `${Math.round(tokens / 1000)}k tok`;
    }

    if (capital <= 249) {
      if (statRoi) statRoi.textContent = "Free ($0/mo)";
      if (planRec) {
        planRec.textContent = "Recommended Tier: Free OSS ($0 / forever) — Positive Net Value";
      }
    } else if (capital <= 1500) {
      const netMult = ((capital - 249) / 249).toFixed(1);
      if (statRoi) statRoi.textContent = `${netMult}×`;
      if (planRec) {
        planRec.textContent = `Recommended Tier: Team ($249 / mo) — +$${(capital - 249).toLocaleString()}/mo Net Savings`;
      }
    } else {
      const netMult = ((capital - 499) / 499).toFixed(1);
      if (statRoi) statRoi.textContent = `${netMult}×`;
      if (planRec) {
        planRec.textContent = `Recommended Tier: Runtime Shield ($499 / mo) — +$${(capital - 499).toLocaleString()}/mo Net Savings`;
      }
    }
  }

  callsSlider.addEventListener("input", updateRoi);
  valSlider.addEventListener("input", updateRoi);
  rateSlider.addEventListener("input", updateRoi);
  if (serversSlider) serversSlider.addEventListener("input", updateRoi);
  updateRoi();
}

// 14. State of MCP 2026 Search & Empty State Filter (state-of-mcp.html)
function initStateOfMcpSearch() {
  const input = document.getElementById("state-mcp-search-input");
  const emptyState = document.getElementById("state-mcp-empty-state");
  const clearBtn = document.getElementById("state-mcp-clear-btn");
  if (!input) return;

  const rows = Array.from(document.querySelectorAll("[data-server-row]"));
  const cards = Array.from(document.querySelectorAll(".server-deepdive-card"));

  function applyFilter(rawQuery) {
    const query = String(rawQuery || "").trim().toLowerCase();
    let visibleRows = 0;

    rows.forEach(row => {
      const match = !query || (row.textContent || "").toLowerCase().includes(query);
      row.style.display = match ? "" : "none";
      if (match) visibleRows++;
    });

    cards.forEach(card => {
      const match = !query || (card.textContent || "").toLowerCase().includes(query);
      card.style.display = match ? "" : "none";
    });

    if (emptyState) {
      const p = emptyState.querySelector("p");
      if (visibleRows === 0) {
        if (p) {
          p.textContent = `No benchmarked MCP servers matched "${String(rawQuery || "").slice(0, 80)}". Reset the filter to inspect all 10 audited repositories.`;
        }
        emptyState.classList.remove("hidden");
      } else {
        emptyState.classList.add("hidden");
      }
    }
  }

  input.addEventListener("input", (e) => applyFilter(e.target.value));
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      input.value = "";
      applyFilter("");
      input.focus();
    });
  }

  const params = new URLSearchParams(window.location.search);
  const initialSearch = params.get("search") || "";
  if (initialSearch) {
    input.value = initialSearch;
  }
  applyFilter(initialSearch);
}

// 15. Mobile & Tablet Header Navigation Drawer
function initMobileNavMenu() {
  const toggleBtn = document.getElementById("mobile-nav-toggle") || document.querySelector(".mobile-nav-toggle");
  const nav = document.getElementById("primary-nav") || document.querySelector(".nav-links");
  if (!toggleBtn || !nav) return;

  function setOpen(open) {
    nav.classList.toggle("is-open", open);
    toggleBtn.setAttribute("aria-expanded", open ? "true" : "false");
  }

  toggleBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    setOpen(!nav.classList.contains("is-open"));
  });

  nav.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => setOpen(false));
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && nav.classList.contains("is-open")) {
      setOpen(false);
      toggleBtn.focus();
    }
  });

  document.addEventListener("click", (e) => {
    if (nav.classList.contains("is-open") && !nav.contains(e.target) && !toggleBtn.contains(e.target)) {
      setOpen(false);
    }
  });
}

// 16. Docs Sidebar Active Link Sync (docs.html)
function initDocsNavActiveSync() {
  const links = Array.from(document.querySelectorAll(".docs-nav-link"));
  if (!links.length) return;

  function setActiveHref(targetHref) {
    if (!targetHref) return;
    let matched = false;
    links.forEach((link) => {
      const isMatch = link.getAttribute("href") === targetHref;
      link.classList.toggle("active", isMatch);
      if (isMatch) matched = true;
    });
    if (!matched && links[0]) {
      links[0].classList.add("active");
    }
  }

  let clickLockUntil = 0;

  links.forEach((link) => {
    link.addEventListener("click", () => {
      const href = link.getAttribute("href");
      if (href && href.startsWith("#")) {
        clickLockUntil = Date.now() + 800;
        setActiveHref(href);
      }
    });
  });

  window.addEventListener("hashchange", () => {
    if (window.location.hash) {
      clickLockUntil = Date.now() + 800;
      setActiveHref(window.location.hash);
    }
  });

  const sections = links
    .map((link) => {
      const href = link.getAttribute("href") || "";
      if (!href.startsWith("#")) return null;
      const el = document.getElementById(href.slice(1));
      return el ? { href, el } : null;
    })
    .filter(Boolean);

  if (sections.length) {
    let ticking = false;
    window.addEventListener(
      "scroll",
      () => {
        if (ticking || Date.now() < clickLockUntil) return;
        ticking = true;
        window.requestAnimationFrame(() => {
          ticking = false;
          if (Date.now() < clickLockUntil) return;
          const offset = 120;
          let current = sections[0].href;
          for (const item of sections) {
            if (item.el.getBoundingClientRect().top <= offset) {
              current = item.href;
            }
          }
          setActiveHref(current);
        });
      },
      { passive: true }
    );
  }

  if (window.location.hash) {
    setActiveHref(window.location.hash);
  }
}
