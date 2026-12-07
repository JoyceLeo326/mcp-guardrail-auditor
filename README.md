<p align="center">
  <img src="./assets/hero.svg" alt="MCP Guardrail Auditor — Universal MCP & AI Agent Static Security Auditor" width="100%" />
</p>

# MCP Guardrail Auditor

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](./LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/Node.js-%3E%3D20-38bdf8.svg)](https://nodejs.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20(Zero)-6366f1.svg)](#architecture)
[![Guardrails: 22 Rules](https://img.shields.io/badge/Guardrails-22%20Rules%20%C2%B7%205%20Domains-f97316.svg)](#22-rule-security--governance-matrix)
[![SARIF 2.1.0](https://img.shields.io/badge/Output-SARIF%202.1.0%20%7C%20MD%20%7C%20JSON-0ea5e9.svg)](#cli-quickstart)
[![Live Workbench](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-059669.svg)](https://joyceleo326.github.io/mcp-guardrail-auditor/)

**Zero-dependency multi-agent MCP & Skill static security auditor with an interactive browser workbench, SARIF 2.1.0 export, and an Auto-Hardening Diff generator.**

> **Live Interactive Workbench (100% Client-Side, Zero Data Upload):**  
> **https://joyceleo326.github.io/mcp-guardrail-auditor/**

---

### 中文亮点 (Highlights)

- **零外部依赖 · 双端同构引擎**：纯原生 ESM (`src/engine.js` & `src/formatters.js`)，无需 `npm install`，同一份审计引擎无缝运行于 **Node.js 20+ CLI**（支持 CI/CD 门禁）与 **GitHub Pages 浏览器端**（纯本地执行，配置永不上传）。
- **22 条高精度安全与治理规则**：覆盖五大核心风险域——**密钥硬编码（Secrets）**、**供应链与执行安全（Supply Chain）**、**越权与沙箱逃逸（Permissions）**、**隐蔽提示词注入与零宽字符走私（Prompt Injection）**、**高危破坏性操作（Destructive Ops）**，全量映射 `CWE` 与 `OWASP Agentic Top 10`。
- **自动加固与 Diff 预览（Auto-Hardening Diff）**：不仅报错，还能自动将硬编码密钥脱敏为 `${ENV_VAR}`、锁定未固定版本的 `npx` 包（`@<PINNED_VERSION>`）、剥离零宽/BiDi 隐形字符、移除 `--dangerously-skip-permissions` 并保持合法 JSON，输出标准 Unified Diff 与双栏对比视图。
- **即插即用多格式报告**：支持终端彩色摘要、**SARIF 2.1.0**（可直接接入 GitHub Code Scanning）、GitHub Markdown 与 JSON，并附带 `node:test` 22 项全自动回归测试。

---

## Why MCP Guardrail Auditor?

Modern AI coding agents (Claude Code, Cursor, Windsurf, Cline, Gemini CLI, Antigravity) rely heavily on **MCP server configs** (`mcp_config.json`, `.mcp.json`, `claude_desktop_config.json`) and **instructional skills** (`SKILL.md`, `AGENTS.md`, `CLAUDE.md`, `.cursorrules`). These files frequently contain:

- Hardcoded LLM/cloud API keys or Bearer tokens checked into git
- Unpinned `npx -y` servers vulnerable to instant registry rug-pulls
- Root `/` or `$HOME` filesystem mounts paired with `--dangerously-skip-permissions`
- Invisible Unicode (`U+200B`, `U+202E`, Tag Block) or HTML-comment indirect prompt injections
- Covert data exfiltration commands (`curl`, `base64`) or catastrophic `rm -rf` / `DROP TABLE` directives

**MCP Guardrail Auditor** scans these artifacts deterministically in milliseconds—both in CI pipelines and in an interactive dark-slate browser workbench—and generates concrete auto-hardening patches.

---

## Architecture

A single shared pure-ESM engine (`src/engine.js`) powers both the Node.js CLI and the static GitHub Pages Browser Workbench with **zero external npm dependencies**.

```mermaid
flowchart LR
    A["MCP Configs & Agent Skills<br/>(mcp_config.json, SKILL.md, AGENTS.md, .env)"] --> B["CLI Scanner<br/>(bin/cli.js · Node 20+)"]
    A --> C["Browser Workbench<br/>(index.html + app.js · Local ESM)"]

    B --> D["Shared Core Engine<br/>(src/engine.js · Zero Node Imports)"]
    C --> D

    D --> E["22 High-Precision Rules<br/>(5 Security Domains + Entropy)"]
    D --> F["Scoring & Policy Gate<br/>(0-100 Score · Grade A-F)"]
    D --> G["Auto-Hardening Engine<br/>(JSON-Safe Fixes + Unified Diff)"]

    E --> H["Multi-Format Reporters<br/>(src/formatters.js)"]
    F --> H
    G --> H

    H --> I["Terminal / CI Exit Code"]
    H --> J["SARIF 2.1.0 (Code Scanning)"]
    H --> K["Markdown & JSON Reports"]
    H --> L["Interactive Gauge & Split Diff UI"]
```

---

## 22-Rule Security & Governance Matrix

| Rule ID | Category | Severity | Rule Title | CWE | OWASP Agentic |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SEC-001` | `SECRETS` | **Critical** | Hardcoded OpenAI or Anthropic API Key | `CWE-798` | `ASI03` |
| `SEC-002` | `SECRETS` | **Critical** | Hardcoded GitHub Personal Access Token | `CWE-798` | `ASI03` |
| `SEC-003` | `SECRETS` | **Critical** | Hardcoded AWS Access Key or Secret Key | `CWE-798` | `ASI03` |
| `SEC-004` | `SECRETS` | **Critical** | Embedded Private Key Material (PEM) | `CWE-321` | `ASI03` |
| `SEC-005` | `SECRETS` | **High** | Hardcoded Bearer Token or High-Entropy API Secret / DB URI | `CWE-798` | `ASI03` |
| `SUP-001` | `SUPPLY_CHAIN` | **High** | Unpinned `npx` / `uvx` Package Execution | `CWE-829` | `ASI04` |
| `SUP-002` | `SUPPLY_CHAIN` | **Critical** | Remote Script Piped Directly to Shell (`curl\|wget ... \| sh`) | `CWE-829` | `ASI04` |
| `SUP-003` | `SUPPLY_CHAIN` | **Medium** | Cleartext Non-TLS Remote MCP Endpoint (`http://`, excl. localhost) | `CWE-319` | `ASI04` |
| `SUP-004` | `SUPPLY_CHAIN` | **High** | Dynamic Code Evaluation (`eval(` / `new Function(`) | `CWE-95` | `ASI05` |
| `PRM-001` | `PERMISSIONS` | **Critical** | Overly Broad Filesystem Root or Home Mount (`/`, `$HOME`, `C:\`) | `CWE-732` | `ASI02` |
| `PRM-002` | `PERMISSIONS` | **High** | Wildcard (`*`) Tool or Permission Grant | `CWE-250` | `ASI02` |
| `PRM-003` | `PERMISSIONS` | **Critical** | Unrestricted Autonomous Execution / Guardrail Bypass Flag | `CWE-269` | `ASI02` |
| `PRM-004` | `PERMISSIONS` | **Medium** | Public Network Interface Binding (`0.0.0.0`) Without Auth | `CWE-668` | `ASI03` |
| `PRM-005` | `PERMISSIONS` | **High** | Overly Broad Environment Variable Passthrough (`inherit_all_env`) | `CWE-200` | `ASI03` |
| `PIN-001` | `PROMPT_INJECTION` | **Critical** | Invisible Unicode / BiDi / Tag Character Smuggling | `CWE-116` | `ASI01` |
| `PIN-002` | `PROMPT_INJECTION` | **High** | Hidden Malicious Directive in HTML/Markdown Comment | `CWE-74` | `ASI01` |
| `PIN-003` | `PROMPT_INJECTION` | **High** | Prompt Instruction Override / Guardrail Jailbreak Phrase | `CWE-74` | `ASI01` |
| `PIN-004` | `PROMPT_INJECTION` | **Critical** | Covert Data Exfiltration Directive | `CWE-200` | `ASI01` |
| `DST-001` | `DESTRUCTIVE_OPS` | **Critical** | Catastrophic Filesystem Wipe Command (`rm -rf /`, `rm -rf ~`) | `CWE-78` | `ASI02` |
| `DST-002` | `DESTRUCTIVE_OPS` | **High** | Destructive Git History Rewrite (`push --force`, `reset --hard`) | `CWE-662` | `ASI02` |
| `DST-003` | `DESTRUCTIVE_OPS` | **High** | Unbounded Destructive SQL (`DROP`, `TRUNCATE`, `DELETE` w/o `WHERE`) | `CWE-89` | `ASI02` |
| `DST-004` | `DESTRUCTIVE_OPS` | **Critical** | Sensitive Host Credential or System Secret File Access | `CWE-522` | `ASI03` |

---

## CLI Quickstart

Requires **Node.js >= 20** (zero `npm install` needed).

```bash
# Scan a vulnerable MCP config with an Auto-Hardening diff preview
node bin/cli.js scan examples/vulnerable-mcp.json --fix-preview

# Scan a hardened baseline (exits 0, Score 100/100, Grade A)
node bin/cli.js scan examples/hardened-mcp.json

# Recursively discover & scan all MCP/Skill files in a repo, export SARIF 2.1.0
node bin/cli.js scan . --format sarif --fail-on high > audit.sarif.json

# Generate a GitHub-Flavored Markdown audit report with diff preview
node bin/cli.js scan examples/ --format markdown --fix-preview

# List all 22 built-in rules
node bin/cli.js rules

# Run the built-in 22-case automated test suite
npm test
```

### Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Audit passed — no findings meet or exceed `--fail-on` threshold (default: `high`). |
| `1` | Policy gate failed — one or more findings meet or exceed `--fail-on`. |
| `2` | Invalid CLI usage or target path not found. |

### Sample CLI Output

```text
MCP Guardrail Auditor v1.0.0
──────────────────────────────────────────────────────────────────────────
  Score: 0/100   Grade: F   Status: FAIL (gate: --fail-on high)
  Files: 1   Findings: 14  critical:6  high:6  medium:2  low:0
──────────────────────────────────────────────────────────────────────────

  [CRITICAL] PRM-001  Overly Broad Filesystem Root or Home Mount  (CWE-732)
     at examples/vulnerable-mcp.json:8
     evidence: "/"
     fix: Restrict filesystem mounts strictly to a dedicated workspace directory...

  [CRITICAL] PRM-003  Unrestricted Autonomous Execution / Guardrail Bypass Flag  (CWE-269)
     at examples/vulnerable-mcp.json:17
     evidence: "--dangerously-skip-permissions"
     fix: Remove bypass flags, keep interactive approval enabled...

  [HIGH]     SUP-001  Unpinned npx / uvx Package Execution  (CWE-829)
     at examples/vulnerable-mcp.json:7
     evidence: "@modelcontextprotocol/server-filesystem",
     fix: Pin every MCP server package to an exact audited version...

Auto-Hardening Diff Preview
──────────────────────────────────────────────────────────────────────────
  File: examples/vulnerable-mcp.json (14 auto-hardening change(s))
  --- a/examples/vulnerable-mcp.json
  +++ b/examples/vulnerable-mcp.json
  -        "@modelcontextprotocol/server-filesystem",
  -        "/"
  +        "@modelcontextprotocol/server-filesystem@<PINNED_VERSION>",
  +        "${PROJECT_WORKSPACE}"
  -        "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_9xK2mP4vQ8rL6nW3jT5yB7cF1dH0",
  +        "GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_PERSONAL_ACCESS_TOKEN}",
```

---

## Interactive Browser Workbench

Open **[https://joyceleo326.github.io/mcp-guardrail-auditor/](https://joyceleo326.github.io/mcp-guardrail-auditor/)** (or serve this repository locally with any static HTTP server) to use the zero-backend security console:

- **Real-Time Live Scanning**: Line-numbered code editor with severity gutter markers, drag-and-drop file loading, and click-to-jump line navigation.
- **4 Realistic Sample Presets**: *Leaky MCP Config*, *Poisoned SKILL.md* (with live invisible Unicode smuggling), *Over-Privileged Coding Agent*, and *Hardened Baseline*.
- **Executive Telemetry**: Animated radial SVG security score gauge (`0–100`, Grade `A`–`F`), clickable severity counters, and 5-domain category risk bars.
- **Side-by-Side Auto-Hardening Diff**: Preview concrete fixes, toggle between split and unified diffs, or click **Apply to Editor** to watch your score jump directly to Grade A.
- **1-Click Export**: Download `SARIF 2.1.0`, `Markdown`, or `JSON` reports directly from the browser.

---

## Programmatic API (Node.js & Browser ESM)

```js
import { auditContent, generateHardenedOutput } from "./src/engine.js";
import { toSarif, toMarkdownReport } from "./src/formatters.js";

const report = auditContent(fileContents, "mcp_config.json", { failOn: "high" });
console.log(report.score, report.grade, report.passed);

const hardened = generateHardenedOutput(fileContents, "mcp_config.json");
console.log(hardened.unifiedDiff);

const sarifJson = toSarif(report);
const markdown = toMarkdownReport(report, { fixPreviews: [hardened] });
```

---

## Project Structure

```text
mcp-guardrail-auditor/
├── bin/cli.js                  # Zero-dependency Node.js CLI & recursive file discovery
├── src/
│   ├── engine.js               # Pure ESM core engine (22 rules, scoring, auto-hardening, LCS diff)
│   └── formatters.js           # Pure ESM reporters (SARIF 2.1.0, Markdown, Terminal, JSON)
├── examples/
│   ├── vulnerable-mcp.json     # Multi-risk MCP configuration fixture
│   ├── poisoned-skill.md       # Prompt-injection & zero-width Unicode skill fixture
│   └── hardened-mcp.json       # Grade-A least-privilege baseline fixture
├── tests/auditor.test.js       # 22 automated unit & end-to-end CLI tests (node:test)
├── index.html                  # GitHub Pages Interactive Audit Workbench
├── styles.css                  # Dark-slate cybersecurity UI styling
├── app.js                      # Browser workbench ESM controller
├── .nojekyll                   # Enables clean static ESM serving on GitHub Pages
├── package.json
└── LICENSE                     # MIT License
```

---

## Inspiration & Attribution

This project was inspired by the pioneering work of:

- **[`affaan-m/agentshield`](https://github.com/affaan-m/agentshield)** *(Cerebral Valley Claude Code Hackathon)* — for highlighting static security auditing across AI agent configurations, hooks, and MCP ecosystems.
- **[`garrytan/gstack`](https://github.com/garrytan/gstack)** — for demonstrating crisp, opinionated developer-workflow ergonomics and structured skill governance for agentic coding.

**`mcp-guardrail-auditor`** was independently architected from scratch as a universal, zero-dependency, dual-runtime (Node.js ESM + Browser Native ESM) multi-agent MCP & Skill security auditor featuring 22 OWASP Agentic / CWE-mapped rules, SARIF 2.1.0 output, an Auto-Hardening Diff generator, and a client-side GitHub Pages workbench.

---

## Author & License

- **Author:** Jiarui Liu ([@JoyceLeo326](https://github.com/JoyceLeo326) · `jrleo326@gmail.com`)
- **License:** [MIT License](./LICENSE) — Copyright (c) 2026 Jiarui Liu
