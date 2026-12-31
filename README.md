# TramVerify Agentic Trust Gate

Browser-first **Open Agentic Web** site for verifying Ed25519 exact-SHA execution receipts (`tram.receipt.v1`) and auditing pull-request diffs for test-oracle sabotage before merge.

Built on the open-source [`tramverify`](https://github.com/nguyennhatquynh-alt/tramverify) cryptographic receipt specification (Apache-2.0) and the official [`cognizant-ai-labs/agentic-web`](https://github.com/cognizant-ai-labs/agentic-web) static browser runtime.

## Architecture & Security Boundary

- **Zero Backend / Static HTTPS:** All Ed25519 verification and diff auditing executes deterministically inside the visitor's browser (`peer_policy.mode = "closed"`, `allowed_peers = []`, 0 coded tools).
- **Dual-Engine Ed25519 Verifier (`js/verifier.js` + `js/ed25519-fallback.js`):** Uses WebCrypto Ed25519 when available with an automatic zero-CDN pure-JS RFC 8032 fallback, preserving byte-for-byte canonical JSON parity (`sort_keys=True, separators=(",", ":"), ensure_ascii=True`) with `tram_receipt_verifier.py`.
- **Two-Agent Network (`tramverify_gate.network.json`):**
  - `gate_coordinator` — front-man assistant orchestrating inspection, delegation, and merge-gate bundle export.
  - `forensic_auditor` — independent auditor running both cryptographic verification and PR diff test-oracle sabotage scanning.
- **Explicit Confirmation Gate (`site.js` + `site-actions.js`):** `export_audit_decision_bundle` is marked `effect: "irreversible"` and triggers a native `<dialog>` displaying exact action arguments; pressing `Escape` or clicking **Do Not Export** produces zero side effects.
- **Explicit Non-Claim:** Cryptographic receipt verification proves execution provenance and exact-SHA binding—it does **not** by itself guarantee semantic test-oracle soundness. Scenario 4 (`weakened_oracle_sabotage`) demonstrates catching a cryptographically valid receipt paired with a sabotaged test diff (`@pytest.mark.skip` + `assert True`).

## Quick Local Run & Tests

```bash
# Run automated Python-parity & conformance tests
node tests/parity_test.mjs

# Serve locally on any static HTTP server
python3 -m http.server 8080
```

## License

Apache License 2.0 (see `LICENSE`).
