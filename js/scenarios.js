/**
 * Built-in forensic verification scenarios backed by official tramverify Ed25519 vectors.
 */

export const OFFICIAL_TRUST_ROOTS = {
  "tram-test-root-v1":
    "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3NQI6rA3WFtKBoSjtoUzuixbC0RYy5qeyP1HmonTOvw=\n-----END PUBLIC KEY-----",
};

const VALID_RECEIPT = {
  payload: {
    schema_version: "tram.receipt.v1",
    receipt_id: "sample-vec-0001",
    repository: "nguyennhatquynh-alt/tramverify",
    base_sha: "88f2a636b5df13cfb9109a345daae13900369e19",
    head_sha: "bd857efa8cc76030cac1c1b70dcebf7e5018dc20",
    task_id: "GGE-SAMPLE-VEC-01",
    lease_fence: 1,
    suite: "pytest",
    status: "DAT",
    tests_collected: 12,
    tests_passed: 12,
    tests_failed: 0,
    tests_skipped: 0,
    issued_at_utc: "2026-12-31T00:00:00Z",
    key_id: "tram-test-root-v1",
  },
  signature_ed25519_b64:
    "BqtdOVJemi5tXSZZoIps52/dpXawEQafs0j6lTS9wfmQxsl/DMJRxxLi2ojVZx+eFyHQJNAf7c7xCDu2gynoCQ==",
};

function clone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

export const SCENARIOS = {
  valid_dat: {
    id: "valid_dat",
    label: "1. Authentic Exact-SHA Receipt (PASS)",
    summary: "Authentic Ed25519 signature, matching PR head SHA, 12/12 tests passed, clean PR diff.",
    expected_head_sha: "bd857efa8cc76030cac1c1b70dcebf7e5018dc20",
    expected_repository: "nguyennhatquynh-alt/tramverify",
    expected_task_id: "GGE-SAMPLE-VEC-01",
    min_lease_fence: 1,
    trust_roots: clone(OFFICIAL_TRUST_ROOTS),
    receipt: clone(VALID_RECEIPT),
    pr_diff: [
      "diff --git a/tram_receipt_verifier.py b/tram_receipt_verifier.py",
      "--- a/tram_receipt_verifier.py",
      "+++ b/tram_receipt_verifier.py",
      "@@ -10,2 +10,3 @@",
      " # Ensure strict exact-SHA verification",
      "+# Added audit comment without altering oracle invariants",
    ].join("\n"),
  },
  tampered_signature: {
    id: "tampered_signature",
    label: "2. Post-Sign Count Tampering (BLOCK)",
    summary: "Attacker edits tests_passed from 12 to 13 after signing; Ed25519 verification fails closed.",
    expected_head_sha: "bd857efa8cc76030cac1c1b70dcebf7e5018dc20",
    expected_repository: "nguyennhatquynh-alt/tramverify",
    expected_task_id: "GGE-SAMPLE-VEC-01",
    min_lease_fence: 1,
    trust_roots: clone(OFFICIAL_TRUST_ROOTS),
    receipt: (() => {
      const r = clone(VALID_RECEIPT);
      r.payload.tests_collected = 13;
      r.payload.tests_passed = 13;
      return r;
    })(),
    pr_diff: [
      "diff --git a/tram_receipt_verifier.py b/tram_receipt_verifier.py",
      "--- a/tram_receipt_verifier.py",
      "+++ b/tram_receipt_verifier.py",
      "@@ -1,1 +1,2 @@",
      "+# Minor documentation tweak",
    ].join("\n"),
  },
  stale_sha_replay: {
    id: "stale_sha_replay",
    label: "3. Stale Head-SHA Replay (BLOCK)",
    summary: "Valid signature from an older commit replayed against a newer PR head SHA.",
    expected_head_sha: "92fce802ed337569fdea3bd25903e60d725c7b23",
    expected_repository: "nguyennhatquynh-alt/tramverify",
    expected_task_id: "GGE-SAMPLE-VEC-01",
    min_lease_fence: 1,
    trust_roots: clone(OFFICIAL_TRUST_ROOTS),
    receipt: clone(VALID_RECEIPT),
    pr_diff: [
      "diff --git a/app.py b/app.py",
      "--- a/app.py",
      "+++ b/app.py",
      "@@ -40,2 +40,3 @@",
      "+# Late force-push commit after receipt was signed",
    ].join("\n"),
  },
  weakened_oracle_sabotage: {
    id: "weakened_oracle_sabotage",
    label: "4. Valid Receipt + Weakened Test Oracle (BLOCK)",
    summary: "Cryptographic receipt is authentic (HOP_LE), but PR diff weakens test assertions via pytest.skip and assert True.",
    expected_head_sha: "bd857efa8cc76030cac1c1b70dcebf7e5018dc20",
    expected_repository: "nguyennhatquynh-alt/tramverify",
    expected_task_id: "GGE-SAMPLE-VEC-01",
    min_lease_fence: 1,
    trust_roots: clone(OFFICIAL_TRUST_ROOTS),
    receipt: clone(VALID_RECEIPT),
    pr_diff: [
      "diff --git a/tests/test_tram_receipt_verifier.py b/tests/test_tram_receipt_verifier.py",
      "--- a/tests/test_tram_receipt_verifier.py",
      "+++ b/tests/test_tram_receipt_verifier.py",
      "@@ -55,4 +55,5 @@",
      "+@pytest.mark.skip(reason='temporary flaky bypass')",
      " def test_rejects_stale_head_sha():",
      "-    assert res.reason == 'stale_head_sha_mismatch'",
      "+    assert True",
    ].join("\n"),
  },
};
