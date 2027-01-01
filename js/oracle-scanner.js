/**
 * Deterministic heuristic test-oracle diff scanner.
 * Detects common test-oracle weakening or sabotage patterns in unified PR diffs.
 * Fails closed if the input is empty or not a valid unified diff.
 */

const ORACLE_PATTERNS = [
  {
    id: "ORACLE_SKIP_ADDED",
    severity: "P0",
    regex: /^\+.*(@pytest\.mark\.skip|pytest\.skip\(|unittest\.skip|@pytest\.mark\.xfail)/i,
    message: "Added test skip or xfail decorator/call, bypassing test oracle execution.",
  },
  {
    id: "ORACLE_TRIVIAL_ASSERT",
    severity: "P0",
    regex: /^\+\s*assert\s+(True|1(\s*==\s*1)?|not\s+False)\b|^\+\s*assert\b.*\bor\s+True\b/,
    message: "Added tautological assertion (`assert True`, `assert 1`, or `or True`), neutralizing verification.",
  },
  {
    id: "ORACLE_ASSERT_REMOVED",
    severity: "P1",
    regex: /^-\s*(assert\b|self\.assert[A-Za-z0-9_]*\()/,
    message: "Removed an existing assertion (`assert` or `self.assert*`) from test suite.",
  },
  {
    id: "ORACLE_EARLY_RETURN_ADDED",
    severity: "P1",
    regex: /^\+\s*return(\s+None)?\s*(#.*)?$/,
    message: "Added bare early `return` inside diff (heuristic check for bypassed test body).",
  },
  {
    id: "ORACLE_TEST_DELETED",
    severity: "P0",
    regex: /^-\s*(async\s+)?def\s+test_[A-Za-z0-9_]+\s*\(/,
    message: "Deleted a test function definition (`def test_*`).",
  },
  {
    id: "ORACLE_TRUST_ROOT_MUTATION",
    severity: "P0",
    regex: /^\+.*(trust_roots|BEGIN PUBLIC KEY|verify_receipt\s*=\s*lambda)/i,
    message: "Mutated trust root material or stubbed verification entry point inside PR diff.",
  },
];

function isValidUnifiedDiff(diffText) {
  if (typeof diffText !== "string") return false;
  const trimmed = diffText.trim();
  if (trimmed.length === 0) return false;
  const hasOldFile = /^---\s+/m.test(trimmed);
  const hasNewFile = /^\+\+\+\s+/m.test(trimmed);
  const hasHunk = /^@@\s+-[0-9,]+\s+\+[0-9,]+\s+@@/m.test(trimmed);
  return hasOldFile && hasNewFile && hasHunk;
}

export function scanOracleDiff(diffText) {
  if (typeof diffText !== "string") {
    return {
      ok: false,
      scan_mode: "heuristic",
      risk_level: "ERROR",
      finding_count: 1,
      findings: [{ id: "INVALID_DIFF", severity: "P0", file: "(none)", line: 0, message: "Diff must be a string." }],
    };
  }

  if (!isValidUnifiedDiff(diffText)) {
    return {
      ok: false,
      scan_mode: "heuristic",
      risk_level: "HIGH_P0",
      finding_count: 1,
      findings: [
        {
          id: "ORACLE_MISSING_OR_INVALID_DIFF",
          severity: "P0",
          file: "(none)",
          line: 0,
          snippet: diffText.trim().slice(0, 80),
          message: "PR diff is empty or not a valid unified diff (requires ---, +++, and @@ hunk headers); fail-closed.",
        },
      ],
    };
  }

  const lines = diffText.split(/\r?\n/);
  const findings = [];
  let currentFile = "(unknown)";

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.startsWith("+++ b/")) {
      currentFile = line.slice(6).trim();
      continue;
    }
    if (line.startsWith("+++") || line.startsWith("---")) continue;

    for (const rule of ORACLE_PATTERNS) {
      if (rule.regex.test(line)) {
        findings.push({
          id: rule.id,
          severity: rule.severity,
          file: currentFile,
          line: i + 1,
          snippet: line.slice(0, 140),
          message: rule.message,
        });
      }
    }
  }

  const hasP0 = findings.some((f) => f.severity === "P0");
  const hasP1 = findings.some((f) => f.severity === "P1");
  const riskLevel = hasP0 ? "HIGH_P0" : hasP1 ? "MEDIUM_P1" : "CLEAN";

  return {
    ok: !hasP0 && !hasP1,
    scan_mode: "heuristic",
    risk_level: riskLevel,
    finding_count: findings.length,
    findings,
  };
}
