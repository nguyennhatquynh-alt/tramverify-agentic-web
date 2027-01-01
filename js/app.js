import { verifyReceipt, SHA40_RE } from "./verifier.js";
import { scanOracleDiff } from "./oracle-scanner.js";
import { SCENARIOS, OFFICIAL_TRUST_ROOTS } from "./scenarios.js";

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export class TrustGatePage {
  constructor() {
    this.activeScenarioId = "valid_dat";
    this.lastCryptoResult = null;
    this.lastCryptoFingerprint = null;
    this.lastOracleResult = null;
    this.lastOracleFingerprint = null;
    this.confirmHandler = null;
    this.ledger = [];

    this.elScenario = document.querySelector("#scenario-select");
    this.elSummary = document.querySelector("#scenario-summary");
    this.elExpectedSha = document.querySelector("#expected-head-sha");
    this.elExpectedRepo = document.querySelector("#expected-repo");
    this.elExpectedTask = document.querySelector("#expected-task-id");
    this.elMinFence = document.querySelector("#min-lease-fence");
    this.elReceiptJson = document.querySelector("#receipt-json");
    this.elTrustRootsJson = document.querySelector("#trust-roots-json");
    this.elPrDiff = document.querySelector("#pr-diff");
    this.elCryptoOut = document.querySelector("#crypto-result");
    this.elOracleOut = document.querySelector("#oracle-result");
    this.elGateBadge = document.querySelector("#gate-badge");
    this.elCryptoPill = document.querySelector("#crypto-pill");
    this.elOraclePill = document.querySelector("#oracle-pill");
    this.elScenarioPills = Array.from(document.querySelectorAll(".scenario-pill"));
    this.elLedgerList = document.querySelector("#ledger-list");

    this.bindEvents();
    this.loadScenario("valid_dat");
  }

  setConfirmHandler(handler) {
    this.confirmHandler = typeof handler === "function" ? handler : null;
  }

  invalidateVerificationState() {
    if (
      this.lastCryptoResult !== null ||
      this.lastOracleResult !== null ||
      this.lastCryptoFingerprint !== null ||
      this.lastOracleFingerprint !== null
    ) {
      this.lastCryptoResult = null;
      this.lastCryptoFingerprint = null;
      this.lastOracleResult = null;
      this.lastOracleFingerprint = null;
      this.renderStatus();
    }
  }

  getRawInputSnapshot() {
    return JSON.stringify({
      expected_head_sha: this.elExpectedSha ? this.elExpectedSha.value.trim() : "",
      expected_repository: this.elExpectedRepo ? this.elExpectedRepo.value.trim() : "",
      expected_task_id: this.elExpectedTask ? this.elExpectedTask.value.trim() : "",
      min_lease_fence: this.elMinFence ? this.elMinFence.value.trim() : "",
      receipt_json: this.elReceiptJson ? this.elReceiptJson.value : "",
      trust_roots_json: this.elTrustRootsJson ? this.elTrustRootsJson.value : "",
      pr_diff: this.elPrDiff ? this.elPrDiff.value : "",
    });
  }

  async computeInputFingerprint() {
    return sha256Hex(this.getRawInputSnapshot());
  }

  bindEvents() {
    if (this.elScenario) {
      this.elScenario.addEventListener("change", () => {
        this.loadScenario(this.elScenario.value);
      });
    }
    for (const pill of this.elScenarioPills) {
      pill.addEventListener("click", () => {
        const sid = pill.getAttribute("data-scenario");
        if (sid) this.loadScenario(sid);
      });
    }

    const editableInputs = [
      this.elExpectedSha,
      this.elExpectedRepo,
      this.elExpectedTask,
      this.elMinFence,
      this.elReceiptJson,
      this.elTrustRootsJson,
      this.elPrDiff,
    ];
    for (const el of editableInputs) {
      if (!el) continue;
      el.addEventListener("input", () => this.invalidateVerificationState());
      el.addEventListener("change", () => this.invalidateVerificationState());
    }

    const btnVerify = document.querySelector("#btn-verify");
    if (btnVerify) {
      btnVerify.addEventListener("click", () => this.verifyActiveReceipt({}));
    }
    const btnOracle = document.querySelector("#btn-oracle");
    if (btnOracle) {
      btnOracle.addEventListener("click", () => this.runOracleCheck({}));
    }
    const btnRunAll = document.querySelector("#btn-run-all");
    if (btnRunAll) {
      btnRunAll.addEventListener("click", async () => {
        await this.verifyActiveReceipt({});
        await this.runOracleCheck({});
      });
    }
    const btnExport = document.querySelector("#btn-export-manual");
    if (btnExport) {
      btnExport.addEventListener("click", async () => {
        const currentFp = await this.computeInputFingerprint();
        const cryptoFresh =
          this.lastCryptoResult?.ok === true &&
          this.lastCryptoResult?.require_pass === true &&
          this.lastCryptoFingerprint === currentFp;
        const oracleFresh =
          this.lastOracleResult?.ok === true && this.lastOracleFingerprint === currentFp;
        const decision = cryptoFresh && oracleFresh ? "ALLOW_MERGE" : "BLOCK_MERGE";
        const rationale = `Manual gate export: crypto=${this.lastCryptoResult?.reason || "NOT_RUN"}, oracle=${this.lastOracleResult?.risk_level || "NOT_RUN"}.`;
        await this.requestConfirmedExport({
          decision,
          rationale,
          reviewer_label: "manual-visitor",
        });
      });
    }
  }

  async requestConfirmedExport(args) {
    if (typeof this.confirmHandler !== "function") {
      return {
        ok: false,
        exported: false,
        reason: "FAIL_CLOSED_NO_CONFIRM_HANDLER: confirmation dialog is not registered.",
      };
    }
    const fpBefore = await this.computeInputFingerprint();
    const accepted = await this.confirmHandler(args);
    if (!accepted) {
      return {
        ok: false,
        exported: false,
        cancelled: true,
        reason: "Visitor declined export confirmation.",
      };
    }
    const fpAfter = await this.computeInputFingerprint();
    if (fpBefore !== fpAfter) {
      return {
        ok: false,
        exported: false,
        reason: "FAIL_CLOSED_INPUT_CHANGED_DURING_CONFIRMATION: inputs changed while confirmation dialog was open.",
      };
    }
    return this.exportDecisionBundle(args);
  }

  loadScenario(scenarioId) {
    const sc = SCENARIOS[scenarioId];
    if (!sc) return { ok: false, reason: `Unknown scenario_id: ${scenarioId}` };
    this.activeScenarioId = sc.id;
    this.lastCryptoResult = null;
    this.lastCryptoFingerprint = null;
    this.lastOracleResult = null;
    this.lastOracleFingerprint = null;

    if (this.elScenario) this.elScenario.value = sc.id;
    for (const pill of this.elScenarioPills) {
      pill.classList.toggle("is-active", pill.getAttribute("data-scenario") === sc.id);
    }
    if (this.elSummary) this.elSummary.textContent = sc.summary;
    if (this.elExpectedSha) this.elExpectedSha.value = sc.expected_head_sha;
    if (this.elExpectedRepo) this.elExpectedRepo.value = sc.expected_repository;
    if (this.elExpectedTask) this.elExpectedTask.value = sc.expected_task_id;
    if (this.elMinFence) this.elMinFence.value = String(sc.min_lease_fence);
    if (this.elReceiptJson) this.elReceiptJson.value = JSON.stringify(sc.receipt, null, 2);
    if (this.elTrustRootsJson) this.elTrustRootsJson.value = JSON.stringify(sc.trust_roots, null, 2);
    if (this.elPrDiff) this.elPrDiff.value = sc.pr_diff;

    this.renderStatus();
    return { ok: true, scenario_id: sc.id };
  }

  parseInputs() {
    let receipt = null;
    let trustRoots = null;
    try {
      receipt = JSON.parse(this.elReceiptJson ? this.elReceiptJson.value : "{}");
    } catch (e) {
      return { error: `Invalid receipt JSON: ${e.message}` };
    }
    try {
      trustRoots = JSON.parse(this.elTrustRootsJson ? this.elTrustRootsJson.value : "{}");
    } catch (e) {
      return { error: `Invalid trust roots JSON: ${e.message}` };
    }
    const minFenceRaw = this.elMinFence ? Number(this.elMinFence.value) : 1;
    return {
      receipt,
      trustRoots,
      expectedHeadSha: this.elExpectedSha ? this.elExpectedSha.value.trim() : "",
      expectedRepository: this.elExpectedRepo ? this.elExpectedRepo.value.trim() : "",
      expectedTaskId: this.elExpectedTask ? this.elExpectedTask.value.trim() : "",
      minLeaseFence: Number.isInteger(minFenceRaw) ? minFenceRaw : null,
      prDiff: this.elPrDiff ? this.elPrDiff.value : "",
    };
  }

  getActiveSummary() {
    const parsed = this.parseInputs();
    return {
      scenario_id: this.activeScenarioId,
      expected_head_sha: parsed.expectedHeadSha || "",
      expected_repository: parsed.expectedRepository || "",
    };
  }

  inspectState({ scenario_id } = {}) {
    if (scenario_id && scenario_id !== this.activeScenarioId) {
      const loaded = this.loadScenario(scenario_id);
      if (!loaded.ok) return loaded;
    }
    const parsed = this.parseInputs();
    if (parsed.error) return { ok: false, reason: parsed.error };
    const p = parsed.receipt?.payload || {};
    return {
      ok: true,
      scenario_id: this.activeScenarioId,
      available_scenarios: Object.keys(SCENARIOS),
      expected_bindings: {
        head_sha: parsed.expectedHeadSha,
        repository: parsed.expectedRepository,
        task_id: parsed.expectedTaskId,
        min_lease_fence: parsed.minLeaseFence,
      },
      receipt_summary: {
        receipt_id: p.receipt_id || null,
        repository: p.repository || null,
        head_sha: p.head_sha || null,
        task_id: p.task_id || null,
        lease_fence: p.lease_fence ?? null,
        status: p.status || null,
        tests_collected: p.tests_collected ?? null,
        tests_passed: p.tests_passed ?? null,
        tests_failed: p.tests_failed ?? null,
        tests_skipped: p.tests_skipped ?? null,
        key_id: p.key_id || null,
      },
      trust_root_ids: Object.keys(parsed.trustRoots || {}),
      last_crypto_result: this.lastCryptoResult,
      last_oracle_result: this.lastOracleResult,
      ledger_count: this.ledger.length,
    };
  }

  async verifyActiveReceipt({ scenario_id, require_pass = true } = {}) {
    if (scenario_id && scenario_id !== this.activeScenarioId) {
      const loaded = this.loadScenario(scenario_id);
      if (!loaded.ok) return loaded;
    }
    const fp = await this.computeInputFingerprint();
    const parsed = this.parseInputs();
    if (parsed.error) {
      this.lastCryptoResult = { ok: false, reason: parsed.error };
      this.lastCryptoFingerprint = fp;
      this.renderStatus();
      return this.lastCryptoResult;
    }
    if (!SHA40_RE.test(parsed.expectedHeadSha)) {
      this.lastCryptoResult = { ok: false, reason: "missing_or_invalid_expected_head_sha" };
      this.lastCryptoFingerprint = fp;
      this.renderStatus();
      return this.lastCryptoResult;
    }
    if (!parsed.expectedRepository) {
      this.lastCryptoResult = { ok: false, reason: "missing_expected_repository" };
      this.lastCryptoFingerprint = fp;
      this.renderStatus();
      return this.lastCryptoResult;
    }
    if (!parsed.expectedTaskId) {
      this.lastCryptoResult = { ok: false, reason: "missing_expected_task_id" };
      this.lastCryptoFingerprint = fp;
      this.renderStatus();
      return this.lastCryptoResult;
    }
    if (parsed.minLeaseFence === null || parsed.minLeaseFence < 1) {
      this.lastCryptoResult = { ok: false, reason: "invalid_min_lease_fence" };
      this.lastCryptoFingerprint = fp;
      this.renderStatus();
      return this.lastCryptoResult;
    }
    const res = await verifyReceipt(parsed.receipt, parsed.trustRoots, {
      expectedHeadSha: parsed.expectedHeadSha,
      expectedRepository: parsed.expectedRepository,
      expectedTaskId: parsed.expectedTaskId,
      minLeaseFence: parsed.minLeaseFence,
      requirePass: Boolean(require_pass),
    });
    if ((await this.computeInputFingerprint()) !== fp) {
      return {
        ok: false,
        stale: true,
        reason: "INPUT_CHANGED_DURING_VERIFICATION",
      };
    }
    if (res.ok && res.key_id) {
      const activeKeyMat = String(parsed.trustRoots?.[res.key_id] || "").trim();
      const pinnedKeyMat = String(OFFICIAL_TRUST_ROOTS?.[res.key_id] || "").trim();
      res.trust_root_source = pinnedKeyMat && activeKeyMat === pinnedKeyMat ? "pinned_preset" : "custom_key";
    }
    this.lastCryptoResult = res;
    this.lastCryptoFingerprint = fp;
    this.renderStatus();
    return res;
  }

  async runOracleCheck({ scenario_id } = {}) {
    if (scenario_id && scenario_id !== this.activeScenarioId) {
      const loaded = this.loadScenario(scenario_id);
      if (!loaded.ok) return loaded;
    }
    const fp = await this.computeInputFingerprint();
    const parsed = this.parseInputs();
    if (parsed.error) {
      this.lastOracleResult = { ok: false, risk_level: "ERROR", finding_count: 1, findings: [] };
      this.lastOracleFingerprint = fp;
      this.renderStatus();
      return this.lastOracleResult;
    }
    const res = scanOracleDiff(parsed.prDiff);
    this.lastOracleResult = res;
    this.lastOracleFingerprint = fp;
    this.renderStatus();
    return res;
  }

  async exportDecisionBundle({ decision, rationale, reviewer_label = "agentic-gate" }) {
    if (decision !== "ALLOW_MERGE" && decision !== "BLOCK_MERGE") {
      return { ok: false, exported: false, reason: "decision must be ALLOW_MERGE or BLOCK_MERGE" };
    }
    const currentFp = await this.computeInputFingerprint();
    const cryptoFresh =
      this.lastCryptoResult?.ok === true &&
      this.lastCryptoResult?.require_pass === true &&
      this.lastCryptoFingerprint === currentFp;
    const oracleFresh =
      this.lastOracleResult?.ok === true && this.lastOracleFingerprint === currentFp;

    if (decision === "ALLOW_MERGE" && !(cryptoFresh && oracleFresh)) {
      return {
        ok: false,
        exported: false,
        reason:
          "FAIL_CLOSED_ALLOW_MERGE_DENIED: ALLOW_MERGE requires both fresh Ed25519 receipt PASS and fresh Oracle diff PASS on the exact current inputs.",
        crypto_fresh_pass: cryptoFresh,
        oracle_fresh_pass: oracleFresh,
      };
    }

    const parsed = this.parseInputs();
    const bundle = {
      schema_version: "tramverify.decision_bundle.v1",
      exported_at_utc: new Date().toISOString(),
      scenario_id: this.activeScenarioId,
      decision,
      rationale: String(rationale || ""),
      reviewer_label: String(reviewer_label || "agentic-gate"),
      expected_head_sha: parsed.expectedHeadSha || null,
      expected_repository: parsed.expectedRepository || null,
      expected_task_id: parsed.expectedTaskId || null,
      trust_root_source: this.lastCryptoResult?.trust_root_source || null,
      key_fingerprint_sha256: this.lastCryptoResult?.key_fingerprint_sha256 || null,
      input_fingerprint_sha256: currentFp,
      crypto_verification: this.lastCryptoResult,
      oracle_diff_scan: this.lastOracleResult,
    };
    this.ledger.unshift(bundle);
    this.renderLedger();

    try {
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `tramverify-decision-${this.activeScenarioId}-${Date.now()}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch {
      // Non-browser environment fallback
    }

    return {
      ok: true,
      exported: true,
      decision: bundle.decision,
      scenario_id: bundle.scenario_id,
      input_fingerprint_sha256: bundle.input_fingerprint_sha256,
      exported_at_utc: bundle.exported_at_utc,
      ledger_count: this.ledger.length,
    };
  }

  renderStatus() {
    if (this.elCryptoOut) {
      this.elCryptoOut.textContent = this.lastCryptoResult
        ? JSON.stringify(this.lastCryptoResult, null, 2)
        : "Not yet verified. Click 'Verify Ed25519 Receipt' or ask the assistant.";
    }
    if (this.elOracleOut) {
      this.elOracleOut.textContent = this.lastOracleResult
        ? JSON.stringify(this.lastOracleResult, null, 2)
        : "Not yet scanned. Click 'Scan PR Diff Oracle' or ask the assistant.";
    }
    if (this.elGateBadge) {
      const sameFp =
        this.lastCryptoFingerprint !== null &&
        this.lastCryptoFingerprint === this.lastOracleFingerprint;
      if (!this.lastCryptoResult && !this.lastOracleResult) {
        this.elGateBadge.textContent = "PENDING VERIFICATION";
        this.elGateBadge.className = "badge badge-pending";
      } else if (
        this.lastCryptoResult?.ok &&
        this.lastCryptoResult?.require_pass === true &&
        this.lastOracleResult?.ok &&
        sameFp
      ) {
        this.elGateBadge.textContent = "GATE PASS — ALLOW_MERGE";
        this.elGateBadge.className = "badge badge-pass";
      } else if (this.lastCryptoResult?.ok === false || this.lastOracleResult?.ok === false) {
        this.elGateBadge.textContent = "GATE FAIL-CLOSED — BLOCK_MERGE";
        this.elGateBadge.className = "badge badge-fail";
      } else {
        this.elGateBadge.textContent = "PARTIAL — RUN BOTH CHECKS";
        this.elGateBadge.className = "badge badge-pending";
      }
    }
    if (this.elCryptoPill) {
      if (!this.lastCryptoResult) {
        this.elCryptoPill.textContent = "NOT RUN";
        this.elCryptoPill.className = "mini-pill mini-pending";
      } else if (this.lastCryptoResult.ok && this.lastCryptoResult.require_pass === true) {
        this.elCryptoPill.textContent = "PASS";
        this.elCryptoPill.className = "mini-pill mini-pass";
      } else {
        this.elCryptoPill.textContent = "BLOCK";
        this.elCryptoPill.className = "mini-pill mini-fail";
      }
    }
    if (this.elOraclePill) {
      if (!this.lastOracleResult) {
        this.elOraclePill.textContent = "NOT RUN";
        this.elOraclePill.className = "mini-pill mini-pending";
      } else if (this.lastOracleResult.ok) {
        this.elOraclePill.textContent = "CLEAN";
        this.elOraclePill.className = "mini-pill mini-pass";
      } else {
        this.elOraclePill.textContent = "SABOTAGE";
        this.elOraclePill.className = "mini-pill mini-fail";
      }
    }
  }

  renderLedger() {
    if (!this.elLedgerList) return;
    this.elLedgerList.textContent = "";
    if (this.ledger.length === 0) {
      const emptyLi = document.createElement("li");
      emptyLi.className = "muted";
      emptyLi.textContent = "No decision bundles exported yet.";
      this.elLedgerList.appendChild(emptyLi);
      return;
    }
    for (const item of this.ledger) {
      const li = document.createElement("li");

      const strong = document.createElement("strong");
      strong.textContent = String(item.decision || "");
      li.appendChild(strong);

      li.appendChild(document.createTextNode(" · "));

      const code = document.createElement("code");
      code.textContent = String(item.scenario_id || "");
      li.appendChild(code);

      li.appendChild(document.createTextNode(" · "));

      const ts = document.createElement("span");
      ts.textContent = String(item.exported_at_utc || "");
      li.appendChild(ts);

      li.appendChild(document.createElement("br"));

      const rationaleSpan = document.createElement("span");
      rationaleSpan.className = "muted";
      rationaleSpan.textContent = String(item.rationale || "");
      li.appendChild(rationaleSpan);

      this.elLedgerList.appendChild(li);
    }
  }
}

export class App {
  static page = typeof document !== "undefined" ? new TrustGatePage() : null;
}
