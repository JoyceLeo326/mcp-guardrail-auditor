/**
 * MCP Guardrail Auditor — Multi-Format Report Formatters
 * Pure ES Module (zero Node-only imports; works in Node.js CLI and Browser).
 *
 * Exports:
 *  - toMarkdownReport(result, options)
 *  - toSarif(result)
 *  - toTerminalSummary(result, options)
 *  - toJsonReport(result)
 */

import {
  CATEGORIES,
  CATEGORY_META,
  ENGINE_VERSION,
  RULE_CATALOG,
} from "./engine.js";

const SARIF_LEVEL = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

const SARIF_SECURITY_SCORE = {
  critical: "9.5",
  high: "8.0",
  medium: "5.5",
  low: "3.0",
};

/**
 * Convert an audit result into a valid SARIF 2.1.0 object.
 */
export function buildSarifObject(result) {
  const rules = RULE_CATALOG.map((rule) => ({
    id: rule.ruleId,
    name: rule.title.replace(/[^A-Za-z0-9]+/g, ""),
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.rationale },
    help: {
      text: `${rule.rationale}\n\nRemediation: ${rule.remediation}`,
      markdown: `**Rationale:** ${rule.rationale}\n\n**Remediation:** ${rule.remediation}\n\n- **CWE:** \`${rule.cwe}\`\n- **OWASP Agentic:** \`${rule.owaspAgentic}\``,
    },
    defaultConfiguration: {
      level: SARIF_LEVEL[rule.severity] || "warning",
    },
    properties: {
      category: rule.category,
      severity: rule.severity,
      cwe: rule.cwe,
      owaspAgentic: rule.owaspAgentic,
      "security-severity": SARIF_SECURITY_SCORE[rule.severity] || "5.0",
      tags: ["security", "mcp", "ai-agent", rule.category.toLowerCase(), rule.cwe],
    },
  }));

  const sarifResults = (result.findings || []).map((f) => ({
    ruleId: f.ruleId,
    level: SARIF_LEVEL[f.severity] || "warning",
    message: {
      text: `${f.title} — ${f.rationale} Remediation: ${f.remediation}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: String(f.file || "unknown").replace(/\\/g, "/"),
          },
          region: {
            startLine: Math.max(1, Number(f.line) || 1),
            snippet: {
              text: f.snippet || "",
            },
          },
        },
      },
    ],
    properties: {
      severity: f.severity,
      category: f.category,
      cwe: f.cwe,
      owaspAgentic: f.owaspAgentic,
    },
  }));

  return {
    $schema:
      "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "mcp-guardrail-auditor",
            version: result.engineVersion || ENGINE_VERSION,
            informationUri: "https://github.com/JoyceLeo326/mcp-guardrail-auditor",
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              score: result.score,
              grade: result.grade,
              passed: result.passed,
              failOn: result.failOn,
            },
          },
        ],
        results: sarifResults,
      },
    ],
  };
}

/**
 * Format audit result as SARIF 2.1.0 JSON string.
 */
export function toSarif(result) {
  return JSON.stringify(buildSarifObject(result), null, 2);
}

/**
 * Format audit result as pretty JSON string.
 */
export function toJsonReport(result) {
  return JSON.stringify(result, null, 2);
}

function escapeMdCell(str) {
  return String(str || "")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ")
    .replace(/`/g, "'");
}

/**
 * Format audit result as a GitHub-Flavored Markdown security report.
 *
 * @param {object} result
 * @param {{ fixPreviews?: Array<{ filename: string, unifiedDiff: string, stats: object }> }} [options={}]
 */
export function toMarkdownReport(result, options = {}) {
  const statusIcon = result.passed ? "PASS" : "FAIL";
  const sev = result.summary.bySeverity;
  const lines = [];

  lines.push("# MCP Guardrail Auditor — Security Report");
  lines.push("");
  lines.push(
    `> **Status:** \`${statusIcon}\` | **Score:** \`${result.score}/100\` (**Grade ${result.grade}**) | **Fail Gate:** \`>= ${result.failOn}\` | **Files Scanned:** \`${result.filesScanned.length}\``
  );
  lines.push("");

  lines.push("## Executive Summary");
  lines.push("");
  lines.push("| Metric | Value |");
  lines.push("| :--- | :--- |");
  lines.push(`| Security Score | **${result.score} / 100** (Grade **${result.grade}**) |`);
  lines.push(`| Policy Gate (\`--fail-on ${result.failOn}\`) | ${result.passed ? "PASSED" : `FAILED (${result.summary.failingCount} blocking findings)`} |`);
  lines.push(`| Total Findings | ${result.summary.total} (Critical: ${sev.critical}, High: ${sev.high}, Medium: ${sev.medium}, Low: ${sev.low}) |`);
  lines.push(`| Engine Version | \`mcp-guardrail-auditor v${result.engineVersion || ENGINE_VERSION}\` |`);
  lines.push("");

  lines.push("## Category Risk Breakdown");
  lines.push("");
  lines.push("| Category | Findings | Critical | High | Medium | Low |");
  lines.push("| :--- | ---: | ---: | ---: | ---: | ---: |");
  for (const cat of CATEGORIES) {
    const bucket = result.summary.byCategory[cat] || {
      count: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    };
    const meta = CATEGORY_META[cat];
    lines.push(
      `| **${meta.label}** (\`${cat}\`) | ${bucket.count} | ${bucket.critical} | ${bucket.high} | ${bucket.medium} | ${bucket.low} |`
    );
  }
  lines.push("");

  if (result.findings.length === 0) {
    lines.push("## Findings");
    lines.push("");
    lines.push("No guardrail violations detected. Configuration meets hardened baseline criteria.");
    lines.push("");
  } else {
    lines.push(`## Detailed Findings (${result.findings.length})`);
    lines.push("");
    lines.push("| Severity | Rule | Location | Title | CWE / OWASP |");
    lines.push("| :--- | :--- | :--- | :--- | :--- |");
    for (const f of result.findings) {
      lines.push(
        `| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${escapeMdCell(f.file)}:${f.line}\` | ${escapeMdCell(f.title)} | \`${f.cwe}\` · ${escapeMdCell(f.owaspAgentic)} |`
      );
    }
    lines.push("");

    lines.push("## Remediation Details");
    lines.push("");
    for (const f of result.findings) {
      lines.push(`### [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.title}`);
      lines.push(`- **Location:** \`${f.file}:${f.line}\``);
      lines.push(`- **References:** \`${f.cwe}\` | \`${f.owaspAgentic}\``);
      lines.push(`- **Evidence:** \`${escapeMdCell(f.snippet)}\``);
      lines.push(`- **Rationale:** ${f.rationale}`);
      lines.push(`- **Remediation:** ${f.remediation}`);
      lines.push("");
    }
  }

  if (Array.isArray(options.fixPreviews) && options.fixPreviews.length > 0) {
    const changed = options.fixPreviews.filter((p) => p && p.unifiedDiff);
    if (changed.length > 0) {
      lines.push("## Auto-Hardening Diff Preview");
      lines.push("");
      for (const preview of changed) {
        lines.push(`### \`${preview.filename}\` (${preview.stats.changesApplied} transformations)`);
        lines.push("");
        lines.push("```diff");
        lines.push(preview.unifiedDiff);
        lines.push("```");
        lines.push("");
      }
    }
  }

  return lines.join("\n");
}

/**
 * Format audit result for terminal output (with optional ANSI color).
 *
 * @param {object} result
 * @param {{ color?: boolean, fixPreviews?: Array<{ filename: string, unifiedDiff: string, stats: object }> }} [options={}]
 */
export function toTerminalSummary(result, options = {}) {
  const useColor = options.color !== false;
  const c = (code, txt) => (useColor ? `\x1b[${code}m${txt}\x1b[0m` : txt);

  const bold = (t) => c("1", t);
  const dim = (t) => c("2", t);
  const red = (t) => c("31", t);
  const yellow = (t) => c("33", t);
  const cyan = (t) => c("36", t);
  const green = (t) => c("32", t);
  const magenta = (t) => c("35", t);

  const sevTag = (sev) => {
    switch (sev) {
      case "critical":
        return bold(red("[CRITICAL]"));
      case "high":
        return bold(magenta("[HIGH]    "));
      case "medium":
        return bold(yellow("[MEDIUM]  "));
      default:
        return bold(cyan("[LOW]     "));
    }
  };

  const gradeColor = (grade) => {
    if (grade === "A") return bold(green(grade));
    if (grade === "B") return bold(cyan(grade));
    if (grade === "C") return bold(yellow(grade));
    return bold(red(grade));
  };

  const out = [];
  const ruleLine = "─".repeat(74);
  out.push(bold(cyan("MCP Guardrail Auditor")) + dim(` v${result.engineVersion || ENGINE_VERSION}`));
  out.push(dim(ruleLine));
  out.push(
    `  Score: ${bold(`${result.score}/100`)}   Grade: ${gradeColor(result.grade)}   Status: ${
      result.passed ? bold(green("PASS")) : bold(red("FAIL"))
    } ${dim(`(gate: --fail-on ${result.failOn})`)}`
  );

  const s = result.summary.bySeverity;
  out.push(
    `  Files: ${bold(String(result.filesScanned.length))}   Findings: ${bold(String(result.summary.total))}  ` +
      `${red(`critical:${s.critical}`)}  ${magenta(`high:${s.high}`)}  ${yellow(`medium:${s.medium}`)}  ${cyan(`low:${s.low}`)}`
  );
  out.push(dim(ruleLine));

  if (result.findings.length === 0) {
    out.push("");
    out.push(green("  ✓ All 22 MCP & Skill guardrail checks passed with zero findings."));
  } else {
    out.push("");
    for (const f of result.findings) {
      out.push(
        `  ${sevTag(f.severity)} ${bold(f.ruleId)}  ${bold(f.title)}  ${dim(`(${f.cwe})`)}`
      );
      out.push(`     ${dim("at")} ${cyan(`${f.file}:${f.line}`)}`);
      out.push(`     ${dim("evidence:")} ${f.snippet}`);
      out.push(`     ${dim("fix:")} ${f.remediation}`);
      out.push("");
    }
  }

  if (Array.isArray(options.fixPreviews) && options.fixPreviews.length > 0) {
    const withDiff = options.fixPreviews.filter((p) => p && p.unifiedDiff);
    if (withDiff.length > 0) {
      out.push(dim(ruleLine));
      out.push(bold(cyan("Auto-Hardening Diff Preview")));
      out.push(dim(ruleLine));
      for (const preview of withDiff) {
        out.push(
          bold(`  File: ${preview.filename}`) +
            dim(` (${preview.stats.changesApplied} auto-hardening change(s))`)
        );
        for (const diffLine of preview.unifiedDiff.split("\n")) {
          if (diffLine.startsWith("+++") || diffLine.startsWith("---")) {
            out.push(`  ${bold(diffLine)}`);
          } else if (diffLine.startsWith("@@")) {
            out.push(`  ${cyan(diffLine)}`);
          } else if (diffLine.startsWith("+")) {
            out.push(`  ${green(diffLine)}`);
          } else if (diffLine.startsWith("-")) {
            out.push(`  ${red(diffLine)}`);
          } else {
            out.push(`  ${dim(diffLine)}`);
          }
        }
        out.push("");
      }
    }
  }

  out.push(dim(ruleLine));
  out.push(
    result.passed
      ? green(`  Result: PASSED — No findings at or above "${result.failOn}" severity.`)
      : red(
          `  Result: FAILED — ${result.summary.failingCount} finding(s) meet or exceed "${result.failOn}" severity.`
        )
  );

  return out.join("\n");
}
