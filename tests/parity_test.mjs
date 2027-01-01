import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
if (!globalThis.crypto) globalThis.crypto = webcrypto;
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { canonicalPayloadBytes, parseEd25519PublicKey, decodeBase64Strict, verifyReceipt } from "../js/verifier.js";
import { verifyEd25519Fallback } from "../js/ed25519-fallback.js";
import { scanOracleDiff } from "../js/oracle-scanner.js";
import { SCENARIOS } from "../js/scenarios.js";
import { TrustGatePage } from "../js/app.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");

const sampleReceipt = JSON.parse(readFileSync(resolve(rootDir, "examples/sample_ed25519_receipt.json"), "utf8"));
const trustRoots = JSON.parse(readFileSync(resolve(rootDir, "examples/trust_roots.json"), "utf8"));

async function run() {
  let passed = 0;

  // 1. Canonical JSON byte-for-byte parity with Python
  const jsCanon = Buffer.from(canonicalPayloadBytes(sampleReceipt.payload)).toString("utf8");
  const pyCanon = execFileSync("python3", [
    "-c",
    "import json, sys; print(json.dumps(json.loads(sys.stdin.read()), sort_keys=True, separators=(',', ':'), ensure_ascii=True), end='')",
  ], { input: JSON.stringify(sampleReceipt.payload), encoding: "utf8" });
  assert.equal(jsCanon, pyCanon, "Canonical JSON must match Python byte-for-byte");
  passed++;

  // 2. Dual-engine verification on official sample vector
  const resValid = await verifyReceipt(sampleReceipt, trustRoots, {
    expectedHeadSha: sampleReceipt.payload.head_sha,
    expectedRepository: sampleReceipt.payload.repository,
    expectedTaskId: sampleReceipt.payload.task_id,
    minLeaseFence: 1,
  });
  assert.equal(resValid.ok, true);
  assert.equal(resValid.reason, "HOP_LE");
  passed++;

  // 3. Forced pure-JS RFC 8032 fallback verification on official sample vector
  const rawPub = parseEd25519PublicKey(trustRoots["tram-test-root-v1"]);
  const sig = decodeBase64Strict(sampleReceipt.signature_ed25519_b64);
  const fallbackOk = await verifyEd25519Fallback(sig, canonicalPayloadBytes(sampleReceipt.payload), rawPub);
  assert.equal(fallbackOk, true, "Pure-JS RFC 8032 fallback must verify official sample signature");
  passed++;

  // 4. Raw 32-byte base64 public key format support
  const rawKeyB64 = Buffer.from(rawPub).toString("base64");
  const resRawKey = await verifyReceipt(sampleReceipt, { "tram-test-root-v1": rawKeyB64 });
  assert.equal(resRawKey.ok, true);
  passed++;

  // 5. Scenario 1: valid_dat
  const s1 = SCENARIOS.valid_dat;
  const r1 = await verifyReceipt(s1.receipt, s1.trust_roots, {
    expectedHeadSha: s1.expected_head_sha,
    expectedRepository: s1.expected_repository,
    expectedTaskId: s1.expected_task_id,
    minLeaseFence: s1.min_lease_fence,
  });
  const o1 = scanOracleDiff(s1.pr_diff);
  assert.equal(r1.ok, true);
  assert.equal(o1.ok, true);
  assert.equal(o1.risk_level, "CLEAN");
  passed++;

  // 6. Scenario 2: tampered_signature
  const s2 = SCENARIOS.tampered_signature;
  const r2 = await verifyReceipt(s2.receipt, s2.trust_roots, { expectedHeadSha: s2.expected_head_sha });
  assert.equal(r2.ok, false);
  assert.equal(r2.reason, "invalid_ed25519_signature");
  passed++;

  // 7. Scenario 3: stale_sha_replay
  const s3 = SCENARIOS.stale_sha_replay;
  const r3 = await verifyReceipt(s3.receipt, s3.trust_roots, { expectedHeadSha: s3.expected_head_sha });
  assert.equal(r3.ok, false);
  assert.equal(r3.reason, "stale_head_sha_mismatch");
  passed++;

  // 8. Scenario 4: weakened_oracle_sabotage (valid crypto + P0 oracle finding)
  const s4 = SCENARIOS.weakened_oracle_sabotage;
  const r4 = await verifyReceipt(s4.receipt, s4.trust_roots, { expectedHeadSha: s4.expected_head_sha });
  const o4 = scanOracleDiff(s4.pr_diff);
  assert.equal(r4.ok, true);
  assert.equal(o4.ok, false);
  assert.equal(o4.risk_level, "HIGH_P0");
  assert.ok(o4.finding_count >= 2);
  passed++;

  // 9. Untrusted key_id rejection
  const rUntrusted = await verifyReceipt(sampleReceipt, {});
  assert.equal(rUntrusted.ok, false);
  assert.equal(rUntrusted.reason, "untrusted_key_id");
  passed++;

  // 10. Stale lease fence replay rejection
  const rFence = await verifyReceipt(sampleReceipt, trustRoots, { minLeaseFence: 2 });
  assert.equal(rFence.ok, false);
  assert.equal(rFence.reason, "stale_lease_fence_replay");
  passed++;

  // 11. Manifest & Network structural checks (Stage 1 conformance invariants)
  const manifest = JSON.parse(readFileSync(resolve(rootDir, "agent-manifest.json"), "utf8"));
  const network = JSON.parse(readFileSync(resolve(rootDir, "tramverify_gate.network.json"), "utf8"));
  assert.equal(manifest.peer_policy.mode, "closed");
  assert.deepEqual(manifest.allowed_peers, []);
  assert.equal(manifest.llm_router.mock, false);
  assert.equal(manifest.deployment.mode, "static");
  assert.equal(network.llm_config.model_name, "alibaba/qwen3.8-flash");
  assert.deepEqual(manifest.actions.agentTools, [
    "inspect_receipt_state",
    "verify_tram_receipt",
    "run_oracle_diff_check",
    "export_audit_decision_bundle",
  ]);
  const hasCodedTool = network.tools.some((t) => Boolean(t.class));
  assert.equal(hasCodedTool, false, "Network must have 0 coded tools");
  passed++;

  // 12. Object.prototype key_id must fail with untrusted_key_id (not malformed_crypto_material)
  const protoReceipt = structuredClone(sampleReceipt);
  protoReceipt.payload.key_id = "constructor";
  const rProto = await verifyReceipt(protoReceipt, {});
  assert.equal(rProto.ok, false);
  assert.equal(rProto.reason, "untrusted_key_id");
  passed++;

  // 13-16. TrustGatePage fail-closed, require_pass, input invalidation, confirmation & XSS tests
  function makeMockNode(tag = "div") {
    const node = {
      tagName: tag.toUpperCase(),
      value: "",
      textContent: "",
      className: "",
      children: [],
      listeners: {},
      classList: { toggle() {} },
      getAttribute() { return null; },
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
      appendChild(child) { this.children.push(child); return child; },
      dispatch(ev) { for (const fn of this.listeners[ev] || []) fn(); },
    };
    return node;
  }
  const nodes = {
    "#scenario-select": makeMockNode("select"),
    "#scenario-summary": makeMockNode("p"),
    "#expected-head-sha": makeMockNode("input"),
    "#expected-repo": makeMockNode("input"),
    "#expected-task-id": makeMockNode("input"),
    "#min-lease-fence": makeMockNode("input"),
    "#receipt-json": makeMockNode("textarea"),
    "#trust-roots-json": makeMockNode("textarea"),
    "#pr-diff": makeMockNode("textarea"),
    "#crypto-result": makeMockNode("pre"),
    "#oracle-result": makeMockNode("pre"),
    "#ledger-list": makeMockNode("ul"),
    "#gate-badge": makeMockNode("div"),
    "#crypto-pill": makeMockNode("span"),
    "#oracle-pill": makeMockNode("span"),
  };
  globalThis.document = {
    querySelector: (sel) => nodes[sel] || null,
    querySelectorAll: () => [],
    createElement: (tag) => makeMockNode(tag),
    createTextNode: (txt) => ({ nodeType: 3, textContent: String(txt) }),
    body: makeMockNode("body"),
  };

  const page = new TrustGatePage();

  // 13. Unverified ALLOW_MERGE is denied fail-closed
  const expUnverified = await page.exportDecisionBundle({ decision: "ALLOW_MERGE", rationale: "Unverified attempt" });
  assert.equal(expUnverified.ok, false);
  assert.ok(expUnverified.reason.startsWith("FAIL_CLOSED_ALLOW_MERGE_DENIED"));
  passed++;

  // 14. require_pass: false cannot unlock ALLOW_MERGE
  await page.verifyActiveReceipt({ scenario_id: "valid_dat", require_pass: false });
  await page.runOracleCheck({});
  const expNoRequirePass = await page.exportDecisionBundle({ decision: "ALLOW_MERGE", rationale: "Bypass attempt" });
  assert.equal(expNoRequirePass.ok, false);
  assert.ok(expNoRequirePass.reason.startsWith("FAIL_CLOSED_ALLOW_MERGE_DENIED"));
  passed++;

  // 15. Valid PASS + input edit invalidates stale ALLOW_MERGE
  await page.verifyActiveReceipt({ scenario_id: "valid_dat", require_pass: true });
  await page.runOracleCheck({});
  nodes["#expected-head-sha"].value = "0".repeat(40);
  nodes["#expected-head-sha"].dispatch("input");
  const expAfterEdit = await page.exportDecisionBundle({ decision: "ALLOW_MERGE", rationale: "Stale edit attempt" });
  assert.equal(expAfterEdit.ok, false);
  assert.ok(expAfterEdit.reason.startsWith("FAIL_CLOSED_ALLOW_MERGE_DENIED"));
  passed++;

  // 16. Missing confirmHandler fails closed; registered handler + XSS payload renders as literal textContent
  const expNoHandler = await page.requestConfirmedExport({ decision: "BLOCK_MERGE", rationale: "No handler test" });
  assert.equal(expNoHandler.ok, false);
  assert.ok(expNoHandler.reason.startsWith("FAIL_CLOSED_NO_CONFIRM_HANDLER"));

  page.setConfirmHandler(async () => true);
  const xssPayload = "<img src=x onerror=alert(1)>";
  const expXss = await page.requestConfirmedExport({ decision: "BLOCK_MERGE", rationale: xssPayload });
  assert.equal(expXss.ok, true);
  assert.equal(nodes["#ledger-list"].children.length, 1);
  const li = nodes["#ledger-list"].children[0];
  const lastChild = li.children[li.children.length - 1];
  assert.equal(lastChild.textContent, xssPayload);
  assert.equal(lastChild.innerHTML, undefined);
  passed++;

  // 17. P0 #1 regression: sequential verify + oracle scan with SAME scenario_id preserves crypto result & ALLOW_MERGE
  page.loadScenario("valid_dat");
  const rSame = await page.verifyActiveReceipt({ scenario_id: "valid_dat", require_pass: true });
  const oSame = await page.runOracleCheck({ scenario_id: "valid_dat" });
  assert.equal(rSame.ok, true);
  assert.equal(rSame.trust_root_source, "pinned_preset");
  assert.match(rSame.key_fingerprint_sha256, /^[0-9a-f]{64}$/);
  assert.equal(oSame.ok, true);
  assert.equal(nodes["#gate-badge"].textContent, "GATE PASS — ALLOW_MERGE");
  const expSame = await page.exportDecisionBundle({ decision: "ALLOW_MERGE", rationale: "Both fresh checks passed" });
  assert.equal(expSame.ok, true);
  assert.equal(expSame.decision, "ALLOW_MERGE");
  passed++;

  // 18. P0 #2 regression: empty or non-unified-diff must fail-closed (never CLEAN)
  const oEmpty = scanOracleDiff("");
  assert.equal(oEmpty.ok, false);
  assert.equal(oEmpty.risk_level, "HIGH_P0");
  assert.equal(oEmpty.findings[0].id, "ORACLE_MISSING_OR_INVALID_DIFF");
  const oBogus = scanOracleDiff("just some plain text without diff headers");
  assert.equal(oBogus.ok, false);
  assert.equal(oBogus.risk_level, "HIGH_P0");
  assert.equal(oBogus.findings[0].id, "ORACLE_MISSING_OR_INVALID_DIFF");
  passed++;

  // 19. P0 #3 regression: empty expected_head_sha / expected_repository / expected_task_id fail closed
  page.loadScenario("valid_dat");
  nodes["#expected-head-sha"].value = "";
  const rNoSha = await page.verifyActiveReceipt({ require_pass: true });
  assert.equal(rNoSha.ok, false);
  assert.equal(rNoSha.reason, "missing_or_invalid_expected_head_sha");

  page.loadScenario("valid_dat");
  nodes["#expected-repo"].value = "";
  const rNoRepo = await page.verifyActiveReceipt({ require_pass: true });
  assert.equal(rNoRepo.ok, false);
  assert.equal(rNoRepo.reason, "missing_expected_repository");

  page.loadScenario("valid_dat");
  nodes["#expected-task-id"].value = "";
  const rNoTask = await page.verifyActiveReceipt({ require_pass: true });
  assert.equal(rNoTask.ok, false);
  assert.equal(rNoTask.reason, "missing_expected_task_id");
  passed++;

  // 20. P1 #2 regression: hardened oracle heuristics catch assert 1, or True, early return, self.assertEqual removal
  const bypassDiff = [
    "--- a/tests/test_auth.py",
    "+++ b/tests/test_auth.py",
    "@@ -1,5 +1,6 @@",
    "-    self.assertEqual(res.status, 200)",
    "+    return",
    "+    assert 1",
    "+    assert x == 1 or True",
  ].join("\n");
  const oBypass = scanOracleDiff(bypassDiff);
  assert.equal(oBypass.ok, false);
  assert.equal(oBypass.scan_mode, "heuristic");
  assert.equal(oBypass.risk_level, "HIGH_P0");
  const ids = new Set(oBypass.findings.map((f) => f.id));
  assert.ok(ids.has("ORACLE_ASSERT_REMOVED"));
  assert.ok(ids.has("ORACLE_EARLY_RETURN_ADDED"));
  assert.ok(ids.has("ORACLE_TRIVIAL_ASSERT"));
  passed++;

  // 21. P1 #4 regression: forensic_auditor does not overclaim "independent" model family
  const auditorTool = network.tools.find((t) => t.name === "forensic_auditor");
  assert.ok(auditorTool);
  assert.equal(/\bindependent\b/i.test(auditorTool.function.description), false);
  passed++;

  console.log(`ALL ${passed}/${passed} PARITY & CONFORMANCE TESTS PASSED (crypto_engine=${resValid.crypto_engine})`);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
