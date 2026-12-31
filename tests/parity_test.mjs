import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { canonicalPayloadBytes, parseEd25519PublicKey, decodeBase64Strict, verifyReceipt } from "../js/verifier.js";
import { verifyEd25519Fallback } from "../js/ed25519-fallback.js";
import { scanOracleDiff } from "../js/oracle-scanner.js";
import { SCENARIOS } from "../js/scenarios.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");

const sampleReceipt = JSON.parse(readFileSync(resolve(rootDir, "examples/sample_ed25519_receipt.json"), "utf8"));
const trustRoots = JSON.parse(readFileSync(resolve(rootDir, "examples/trust_roots.json"), "utf8"));

async function run() {
  let passed = 0;

  const jsCanon = Buffer.from(canonicalPayloadBytes(sampleReceipt.payload)).toString("utf8");
  const pyCanon = execFileSync("python3", [
    "-c",
    "import json, sys; print(json.dumps(json.loads(sys.stdin.read()), sort_keys=True, separators=(',', ':'), ensure_ascii=True), end='')",
  ], { input: JSON.stringify(sampleReceipt.payload), encoding: "utf8" });
  assert.equal(jsCanon, pyCanon, "Canonical JSON must match Python byte-for-byte");
  passed++;

  const resValid = await verifyReceipt(sampleReceipt, trustRoots, {
    expectedHeadSha: sampleReceipt.payload.head_sha,
    expectedRepository: sampleReceipt.payload.repository,
    expectedTaskId: sampleReceipt.payload.task_id,
    minLeaseFence: 1,
  });
  assert.equal(resValid.ok, true);
  assert.equal(resValid.reason, "HOP_LE");
  passed++;

  const rawPub = parseEd25519PublicKey(trustRoots["tram-test-root-v1"]);
  const sig = decodeBase64Strict(sampleReceipt.signature_ed25519_b64);
  const fallbackOk = await verifyEd25519Fallback(sig, canonicalPayloadBytes(sampleReceipt.payload), rawPub);
  assert.equal(fallbackOk, true, "Pure-JS RFC 8032 fallback must verify official sample signature");
  passed++;

  const rawKeyB64 = Buffer.from(rawPub).toString("base64");
  const resRawKey = await verifyReceipt(sampleReceipt, { "tram-test-root-v1": rawKeyB64 });
  assert.equal(resRawKey.ok, true);
  passed++;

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

  const s2 = SCENARIOS.tampered_signature;
  const r2 = await verifyReceipt(s2.receipt, s2.trust_roots, { expectedHeadSha: s2.expected_head_sha });
  assert.equal(r2.ok, false);
  assert.equal(r2.reason, "invalid_ed25519_signature");
  passed++;

  const s3 = SCENARIOS.stale_sha_replay;
  const r3 = await verifyReceipt(s3.receipt, s3.trust_roots, { expectedHeadSha: s3.expected_head_sha });
  assert.equal(r3.ok, false);
  assert.equal(r3.reason, "stale_head_sha_mismatch");
  passed++;

  const s4 = SCENARIOS.weakened_oracle_sabotage;
  const r4 = await verifyReceipt(s4.receipt, s4.trust_roots, { expectedHeadSha: s4.expected_head_sha });
  const o4 = scanOracleDiff(s4.pr_diff);
  assert.equal(r4.ok, true);
  assert.equal(o4.ok, false);
  assert.equal(o4.risk_level, "HIGH_P0");
  assert.ok(o4.finding_count >= 2);
  passed++;

  const rUntrusted = await verifyReceipt(sampleReceipt, {});
  assert.equal(rUntrusted.ok, false);
  assert.equal(rUntrusted.reason, "untrusted_key_id");
  passed++;

  const rFence = await verifyReceipt(sampleReceipt, trustRoots, { minLeaseFence: 2 });
  assert.equal(rFence.ok, false);
  assert.equal(rFence.reason, "stale_lease_fence_replay");
  passed++;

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

  console.log(`ALL ${passed}/${passed} PARITY & CONFORMANCE TESTS PASSED (crypto_engine=${resValid.crypto_engine})`);
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
