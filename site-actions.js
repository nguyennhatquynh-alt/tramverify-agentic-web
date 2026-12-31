import { App } from "./js/app.js";

const SCENARIO_IDS = [
  "valid_dat",
  "tampered_signature",
  "stale_sha_replay",
  "weakened_oracle_sabotage",
];

class SiteActions {
  static registerActions(actions) {
    actions.register({
      name: "inspect_receipt_state",
      description:
        "Inspect the currently loaded TramVerify scenario, receipt metadata, expected exact-SHA bindings, trust root IDs, and latest verification results. Optionally switch to a built-in scenario first.",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          scenario_id: {
            type: "string",
            enum: SCENARIO_IDS,
            description: "Optional built-in scenario ID to load before inspecting.",
          },
        },
      },
      execute: (args) => App.page.inspectState(args || {}),
    });

    actions.register({
      name: "verify_tram_receipt",
      description:
        "Run fail-closed Ed25519 cryptographic signature, exact-SHA binding, lease_fence, and test-count invariant verification on the current (or specified) scenario receipt.",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          scenario_id: {
            type: "string",
            enum: SCENARIO_IDS,
            description: "Optional built-in scenario ID to load before verifying.",
          },
          require_pass: {
            type: "boolean",
            description: "Fail closed unless status == DAT, tests_failed == 0, and tests_passed > 0 (default true).",
          },
        },
      },
      execute: (args) => App.page.verifyActiveReceipt(args || {}),
    });

    actions.register({
      name: "run_oracle_diff_check",
      description:
        "Scan the current (or specified) scenario's unified PR diff for test-oracle sabotage patterns such as pytest.skip, assert True, deleted test functions, or trust-root mutation.",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          scenario_id: {
            type: "string",
            enum: SCENARIO_IDS,
            description: "Optional built-in scenario ID to load before scanning.",
          },
        },
      },
      execute: (args) => App.page.runOracleCheck(args || {}),
    });

    actions.register({
      name: "export_audit_decision_bundle",
      description:
        "Record and export a signed-evidence audit decision bundle (ALLOW_MERGE or BLOCK_MERGE) to the page's audit ledger and trigger a local JSON bundle download. The browser asks the visitor to confirm before executing.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["decision", "rationale"],
        properties: {
          decision: {
            type: "string",
            enum: ["ALLOW_MERGE", "BLOCK_MERGE"],
            description: "Final merge gate decision grounded in cryptographic receipt + oracle diff evidence.",
          },
          rationale: {
            type: "string",
            minLength: 8,
            maxLength: 500,
            description: "Concise evidence-backed rationale citing receipt reason and oracle risk level.",
          },
          reviewer_label: {
            type: "string",
            minLength: 1,
            maxLength: 80,
            description: "Optional reviewer label recorded in the exported bundle (default: 'agentic-gate').",
          },
        },
      },
      execute: (args) => App.page.exportDecisionBundle(args),
    });
  }
}

export const registerActions = SiteActions.registerActions;
