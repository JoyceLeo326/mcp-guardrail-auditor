#!/usr/bin/env node
/**
 * MCP Guardrail Auditor — Zero-Dependency CLI Entrypoint
 *
 * Usage:
 *   mcp-guardrail-auditor scan <path> [--format terminal|json|markdown|sarif]
 *                                     [--fail-on critical|high|medium|low]
 *                                     [--fix-preview] [--no-color]
 *   mcp-guardrail-auditor rules
 */

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import {
  auditBundle,
  ENGINE_VERSION,
  generateHardenedOutput,
  RULE_CATALOG,
  SEVERITIES,
} from "../src/engine.js";
import {
  toJsonReport,
  toMarkdownReport,
  toSarif,
  toTerminalSummary,
} from "../src/formatters.js";

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  ".hg",
  ".svn",
  "dist",
  "build",
  "coverage",
  ".next",
  ".nuxt",
  ".venv",
  "venv",
  "__pycache__",
]);

const EXACT_TARGET_FILES = new Set([
  "mcp_config.json",
  ".mcp.json",
  "mcp.json",
  "claude_desktop_config.json",
  "skill.md",
  "agents.md",
  "claude.md",
  "gemini.md",
  ".cursorrules",
  ".windsurfrules",
  ".clinerules",
  "copilot-instructions.md",
]);

const AGENT_CONFIG_DIR_HINTS = new Set([
  ".claude",
  ".cursor",
  ".gemini",
  ".vscode",
  ".windsurf",
  ".github",
]);

const MAX_FILE_BYTES = 1024 * 1024; // 1 MB safeguard

function isRelevantAgentFile(filePath) {
  const base = path.basename(filePath);
  const lower = base.toLowerCase();

  if (EXACT_TARGET_FILES.has(lower)) return true;
  if (lower === ".env" || lower.startsWith(".env.")) return true;
  if (lower.endsWith("-skill.md") || lower.endsWith("_skill.md") || lower.endsWith(".skill.md")) {
    return true;
  }

  if (lower.endsWith(".json")) {
    // Check parent dir hints or peek content for MCP / agent config keys
    const parentDir = path.basename(path.dirname(filePath)).toLowerCase();
    if (lower === "settings.json" && AGENT_CONFIG_DIR_HINTS.has(parentDir)) {
      return true;
    }
    try {
      const stat = fs.statSync(filePath);
      if (stat.size > MAX_FILE_BYTES) return false;
      const raw = fs.readFileSync(filePath, "utf8");
      if (
        /"(?:mcpServers|mcp_servers|allowedTools|allowed_tools|allow_all_tools|approvalMode|skipPermissionChecks)"/.test(
          raw
        )
      ) {
        return true;
      }
    } catch {
      return false;
    }
  }

  return false;
}

function discoverFiles(targetPath) {
  const resolved = path.resolve(targetPath);
  const stat = fs.statSync(resolved);

  if (stat.isFile()) {
    return [resolved];
  }

  const found = [];
  const walk = (dir) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        walk(path.join(dir, entry.name));
      } else if (entry.isFile()) {
        const full = path.join(dir, entry.name);
        if (isRelevantAgentFile(full)) {
          found.push(full);
        }
      }
    }
  };

  walk(resolved);
  found.sort((a, b) => a.localeCompare(b));
  return found;
}

function printHelp() {
  console.log(`MCP Guardrail Auditor v${ENGINE_VERSION}
Zero-dependency multi-agent MCP & Skill security auditor (22 rules · 5 categories)

USAGE:
  mcp-guardrail-auditor scan <path> [options]
  mcp-guardrail-auditor rules

OPTIONS:
  --format <fmt>      Output format: terminal | json | markdown | sarif (default: terminal)
  --fail-on <sev>     Exit with code 1 on findings >= severity: critical | high | medium | low (default: high)
  --fix-preview       Include concrete Auto-Hardening unified diff preview
  --no-color          Disable ANSI colors in terminal output
  -v, --version       Print version
  -h, --help          Show this help message

EXAMPLES:
  mcp-guardrail-auditor scan examples/vulnerable-mcp.json
  mcp-guardrail-auditor scan examples/ --format markdown --fix-preview
  mcp-guardrail-auditor scan . --format sarif --fail-on critical > audit.sarif
`);
}

function printRules() {
  console.log(`MCP Guardrail Auditor v${ENGINE_VERSION} — Built-in Rule Matrix (${RULE_CATALOG.length} rules)\n`);
  for (const r of RULE_CATALOG) {
    console.log(
      `  ${r.ruleId.padEnd(8)} ${r.severity.toUpperCase().padEnd(9)} ${r.category.padEnd(17)} ${r.title} (${r.cwe})`
    );
  }
}

function parseArgs(argv) {
  const args = argv.slice(2);
  const opts = {
    command: null,
    target: null,
    format: "terminal",
    failOn: "high",
    fixPreview: false,
    noColor: !process.stdout.isTTY || Boolean(process.env.NO_COLOR),
    help: false,
    version: false,
  };

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "-h" || token === "--help") {
      opts.help = true;
    } else if (token === "-v" || token === "--version") {
      opts.version = true;
    } else if (token === "--fix-preview") {
      opts.fixPreview = true;
    } else if (token === "--no-color") {
      opts.noColor = true;
    } else if (token === "--format" || token.startsWith("--format=")) {
      const val = token.includes("=") ? token.split("=")[1] : args[++i];
      opts.format = String(val || "").toLowerCase();
    } else if (token === "--fail-on" || token.startsWith("--fail-on=")) {
      const val = token.includes("=") ? token.split("=")[1] : args[++i];
      opts.failOn = String(val || "").toLowerCase();
    } else if (!token.startsWith("-")) {
      if (!opts.command) {
        opts.command = token;
      } else if (!opts.target) {
        opts.target = token;
      }
    } else {
      throw new Error(`Unknown option: ${token}`);
    }
  }

  return opts;
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    console.error("Run with --help for usage information.");
    process.exit(2);
  }

  if (opts.version) {
    console.log(ENGINE_VERSION);
    process.exit(0);
  }

  if (opts.help || !opts.command) {
    printHelp();
    process.exit(0);
  }

  if (opts.command === "rules") {
    printRules();
    process.exit(0);
  }

  if (opts.command !== "scan") {
    console.error(`Error: Unknown command "${opts.command}". Expected "scan" or "rules".`);
    process.exit(2);
  }

  if (!opts.target) {
    console.error("Error: Missing <path> argument for scan command.");
    process.exit(2);
  }

  const validFormats = new Set(["terminal", "json", "markdown", "sarif"]);
  if (!validFormats.has(opts.format)) {
    console.error(
      `Error: Invalid --format "${opts.format}". Choose one of: terminal, json, markdown, sarif.`
    );
    process.exit(2);
  }

  if (!SEVERITIES.includes(opts.failOn)) {
    console.error(
      `Error: Invalid --fail-on "${opts.failOn}". Choose one of: ${SEVERITIES.join(", ")}.`
    );
    process.exit(2);
  }

  if (!fs.existsSync(opts.target)) {
    console.error(`Error: Target path does not exist: ${opts.target}`);
    process.exit(2);
  }

  const filePaths = discoverFiles(opts.target);
  if (filePaths.length === 0) {
    console.error(`No MCP configuration or agent skill files found under: ${opts.target}`);
    process.exit(0);
  }

  const cwd = process.cwd();
  const bundle = filePaths.map((absPath) => {
    const rel = path.relative(cwd, absPath).replace(/\\/g, "/");
    return {
      path: rel && !rel.startsWith("..") ? rel : absPath.replace(/\\/g, "/"),
      content: fs.readFileSync(absPath, "utf8"),
    };
  });

  const result = auditBundle(bundle, { failOn: opts.failOn });
  const fixPreviews = opts.fixPreview
    ? bundle.map((entry) => generateHardenedOutput(entry.content, entry.path))
    : [];

  if (opts.format === "json") {
    const payload = opts.fixPreview
      ? { ...result, fixPreviews: fixPreviews.map(({ filename, changed, changes, unifiedDiff, stats }) => ({ filename, changed, changes, unifiedDiff, stats })) }
      : result;
    console.log(toJsonReport(payload));
  } else if (opts.format === "sarif") {
    console.log(toSarif(result));
  } else if (opts.format === "markdown") {
    console.log(toMarkdownReport(result, { fixPreviews }));
  } else {
    console.log(
      toTerminalSummary(result, {
        color: !opts.noColor,
        fixPreviews,
      })
    );
  }

  process.exit(result.passed ? 0 : 1);
}

main();
