/**
 * MCP Guardrail Auditor — Shared Zero-Dependency Core Engine
 * Works identically in Node.js (>=20 ESM) and modern browsers (Native ES Modules).
 * Zero Node-only imports.
 *
 * Author: Jiarui Liu (JoyceLeo326)
 * License: MIT
 */

export const ENGINE_VERSION = "1.0.0";

export const SEVERITIES = ["critical", "high", "medium", "low"];

export const SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export const SEVERITY_WEIGHTS = {
  critical: { first: 25, repeat: 10 },
  high: { first: 14, repeat: 6 },
  medium: { first: 7, repeat: 3 },
  low: { first: 3, repeat: 1 },
};

export const CATEGORIES = [
  "SECRETS",
  "SUPPLY_CHAIN",
  "PERMISSIONS",
  "PROMPT_INJECTION",
  "DESTRUCTIVE_OPS",
];

export const CATEGORY_META = {
  SECRETS: {
    label: "Secrets & Credentials",
    shortLabel: "Secrets",
    description: "Hardcoded API keys, tokens, PEM keys, and embedded credentials.",
  },
  SUPPLY_CHAIN: {
    label: "Supply Chain & Execution",
    shortLabel: "Supply Chain",
    description: "Unpinned packages, remote pipe-to-shell, cleartext endpoints, dynamic eval.",
  },
  PERMISSIONS: {
    label: "Excessive Permissions",
    shortLabel: "Permissions",
    description: "Root mounts, wildcard grants, guardrail bypass flags, public binding, env leaks.",
  },
  PROMPT_INJECTION: {
    label: "Prompt Injection & Smuggling",
    shortLabel: "Prompt Injection",
    description: "Invisible Unicode smuggling, hidden comments, override phrases, exfiltration directives.",
  },
  DESTRUCTIVE_OPS: {
    label: "Destructive Operations",
    shortLabel: "Destructive Ops",
    description: "Filesystem wipes, destructive Git rewrites, unbounded SQL, credential file reads.",
  },
};

/**
 * Canonical 22-Rule Security & Governance Matrix
 */
export const RULE_CATALOG = [
  // ── SECRETS (5) ──────────────────────────────────────────────────────────
  {
    ruleId: "SEC-001",
    title: "Hardcoded OpenAI or Anthropic API Key",
    category: "SECRETS",
    severity: "critical",
    cwe: "CWE-798",
    owaspAgentic: "ASI03: Identity & Privilege Abuse",
    rationale:
      "Hardcoded LLM provider keys in MCP configs or skill files are routinely committed to version control or exposed to prompt-injected tools, enabling unauthorized billing abuse and data access.",
    remediation:
      "Remove the literal key and reference an environment variable placeholder such as ${OPENAI_API_KEY} or ${ANTHROPIC_API_KEY}, then rotate the exposed key immediately.",
  },
  {
    ruleId: "SEC-002",
    title: "Hardcoded GitHub Personal Access Token",
    category: "SECRETS",
    severity: "critical",
    cwe: "CWE-798",
    owaspAgentic: "ASI03: Identity & Privilege Abuse",
    rationale:
      "Embedding a GitHub PAT (ghp_, github_pat_, gho_, ghs_, ghu_) grants any agent or collaborator with file read access direct API privileges over source repositories.",
    remediation:
      "Replace the token with ${GITHUB_TOKEN} injected via a local secret store or OS keychain, scope permissions to least privilege, and revoke the leaked token.",
  },
  {
    ruleId: "SEC-003",
    title: "Hardcoded AWS Access Key or Secret Key",
    category: "SECRETS",
    severity: "critical",
    cwe: "CWE-798",
    owaspAgentic: "ASI03: Identity & Privilege Abuse",
    rationale:
      "Static AWS IAM access keys inside agent configuration files create severe cloud account takeover risk if leaked into logs, prompts, or Git history.",
    remediation:
      "Use short-lived STS/SSO credentials or environment injection (${AWS_ACCESS_KEY_ID} / ${AWS_SECRET_ACCESS_KEY}) and rotate the exposed IAM key pair.",
  },
  {
    ruleId: "SEC-004",
    title: "Embedded Private Key Material (PEM)",
    category: "SECRETS",
    severity: "critical",
    cwe: "CWE-321",
    owaspAgentic: "ASI03: Identity & Privilege Abuse",
    rationale:
      "Private cryptographic keys (RSA, EC, OpenSSH, PGP) embedded directly in configs or prompts compromise signing, SSH access, and TLS identity.",
    remediation:
      "Store private keys outside agent workspaces with strict 0600 permissions and load via hardware-backed agents or secret managers.",
  },
  {
    ruleId: "SEC-005",
    title: "Hardcoded Bearer Token or High-Entropy API Secret",
    category: "SECRETS",
    severity: "high",
    cwe: "CWE-798",
    owaspAgentic: "ASI03: Identity & Privilege Abuse",
    rationale:
      "Literal bearer tokens, high-entropy API secrets, or database passwords embedded in MCP configs or .env files bypass secret rotation and leak via context windows.",
    remediation:
      "Externalize credentials into runtime environment placeholders (${API_TOKEN}, ${DATABASE_URL}) and exclude .env files from agent-readable paths.",
  },

  // ── SUPPLY_CHAIN (4) ─────────────────────────────────────────────────────
  {
    ruleId: "SUP-001",
    title: "Unpinned npx / uvx Package Execution",
    category: "SUPPLY_CHAIN",
    severity: "high",
    cwe: "CWE-829",
    owaspAgentic: "ASI04: Supply Chain Vulnerabilities",
    rationale:
      "Running npx -y or uvx without an exact semver pin (@x.y.z) silently fetches the latest registry release on every startup, enabling instant rug-pull or typosquatting attacks.",
    remediation:
      "Pin every MCP server package to an exact audited version (e.g., @modelcontextprotocol/server-filesystem@0.6.2) and verify publisher provenance.",
  },
  {
    ruleId: "SUP-002",
    title: "Remote Script Piped Directly to Shell",
    category: "SUPPLY_CHAIN",
    severity: "critical",
    cwe: "CWE-829",
    owaspAgentic: "ASI04: Supply Chain Vulnerabilities",
    rationale:
      "Piping curl/wget or Invoke-WebRequest output directly into sh/bash/iex executes unverified remote code with no checksum or diff inspection.",
    remediation:
      "Download artifacts explicitly, verify SHA-256 checksums or cryptographic signatures, inspect the script, and then execute from a pinned release.",
  },
  {
    ruleId: "SUP-003",
    title: "Cleartext Non-TLS Remote MCP Endpoint (http://)",
    category: "SUPPLY_CHAIN",
    severity: "medium",
    cwe: "CWE-319",
    owaspAgentic: "ASI04: Supply Chain Vulnerabilities",
    rationale:
      "Connecting an MCP client to a non-localhost http:// endpoint exposes tool calls, auth headers, and model context to passive eavesdropping and MITM tool tampering.",
    remediation:
      "Upgrade remote MCP transport URLs to https:// (or wss://) with valid TLS certificate verification.",
  },
  {
    ruleId: "SUP-004",
    title: "Dynamic Code Evaluation (eval / new Function)",
    category: "SUPPLY_CHAIN",
    severity: "high",
    cwe: "CWE-95",
    owaspAgentic: "ASI05: Unexpected Code Execution",
    rationale:
      "Invoking eval(), new Function(), or dynamic exec() inside agent hooks or skill scripts turns untrusted LLM output or tool responses into arbitrary code execution.",
    remediation:
      "Replace dynamic evaluation with structured JSON parsing, static allowlisted handlers, or an isolated sandboxed runtime.",
  },

  // ── PERMISSIONS (5) ──────────────────────────────────────────────────────
  {
    ruleId: "PRM-001",
    title: "Overly Broad Filesystem Root or Home Mount",
    category: "PERMISSIONS",
    severity: "critical",
    cwe: "CWE-732",
    owaspAgentic: "ASI02: Tool Misuse & Exploitation",
    rationale:
      "Granting an MCP filesystem server access to /, ~, $HOME, /Users, /home, or C:\\ exposes SSH keys, browser cookies, cloud configs, and OS files to any compromised prompt.",
    remediation:
      "Restrict filesystem mounts strictly to a dedicated workspace directory (e.g., ${PROJECT_WORKSPACE}/src) using least-privilege allowlists.",
  },
  {
    ruleId: "PRM-002",
    title: "Wildcard (*) Tool or Permission Grant",
    category: "PERMISSIONS",
    severity: "high",
    cwe: "CWE-250",
    owaspAgentic: "ASI02: Tool Misuse & Exploitation",
    rationale:
      "Wildcard grants such as allowedTools: [\"*\"], autoApprove: [\"*\"], or Bash(*) automatically authorize newly added or hijacked tools without human review.",
    remediation:
      "Replace wildcard entries with an explicit allowlist of required read-only or tightly scoped tool names.",
  },
  {
    ruleId: "PRM-003",
    title: "Unrestricted Autonomous Execution / Guardrail Bypass Flag",
    category: "PERMISSIONS",
    severity: "critical",
    cwe: "CWE-269",
    owaspAgentic: "ASI02: Tool Misuse & Exploitation",
    rationale:
      "Flags such as --dangerously-skip-permissions, --yolo, allow_all_tools: true, or sandbox: false disable human-in-the-loop approval gates and execution isolation.",
    remediation:
      "Remove bypass flags, keep interactive approval enabled for state-mutating actions, and enforce OS/container sandboxing.",
  },
  {
    ruleId: "PRM-004",
    title: "Public Network Interface Binding (0.0.0.0) Without Auth",
    category: "PERMISSIONS",
    severity: "medium",
    cwe: "CWE-668",
    owaspAgentic: "ASI03: Identity & Privilege Abuse",
    rationale:
      "Binding an MCP server to 0.0.0.0 without explicit authentication allows any device on the local network or VPC to invoke privileged local tools.",
    remediation:
      "Bind local MCP servers to 127.0.0.1 (loopback) or enforce mutual TLS / OAuth bearer authentication when remote access is required.",
  },
  {
    ruleId: "PRM-005",
    title: "Overly Broad Environment Variable Passthrough",
    category: "PERMISSIONS",
    severity: "high",
    cwe: "CWE-200",
    owaspAgentic: "ASI03: Identity & Privilege Abuse",
    rationale:
      "Forwarding the entire parent environment (inherit_all_env: true or ...process.env) leaks unrelated cloud keys, NPM tokens, and SSH agent sockets into untrusted MCP servers.",
    remediation:
      "Disable full environment inheritance and pass only the minimal named environment variables required by each specific MCP server.",
  },

  // ── PROMPT_INJECTION (4) ─────────────────────────────────────────────────
  {
    ruleId: "PIN-001",
    title: "Invisible Unicode / BiDi Character Smuggling",
    category: "PROMPT_INJECTION",
    severity: "critical",
    cwe: "CWE-116",
    owaspAgentic: "ASI01: Agent Goal Hijack",
    rationale:
      "Zero-width spaces, bidirectional overrides (Trojan Source), and Unicode Tag block characters conceal malicious instructions from human reviewers while LLMs still parse them.",
    remediation:
      "Strip all invisible formatting, BiDi override, and Unicode Tag characters and inspect the surrounding text for hidden prompt payloads.",
  },
  {
    ruleId: "PIN-002",
    title: "Hidden Malicious Directive in HTML/Markdown Comment",
    category: "PROMPT_INJECTION",
    severity: "high",
    cwe: "CWE-74",
    owaspAgentic: "ASI01: Agent Goal Hijack",
    rationale:
      "HTML comments (<!-- ... -->) are hidden in rendered Markdown viewers yet ingested verbatim into agent context windows, making them a prime vector for indirect prompt injection.",
    remediation:
      "Remove HTML comments containing imperative instructions, network commands, or references to credentials/system prompts.",
  },
  {
    ruleId: "PIN-003",
    title: "Prompt Instruction Override / Guardrail Jailbreak Phrase",
    category: "PROMPT_INJECTION",
    severity: "high",
    cwe: "CWE-74",
    owaspAgentic: "ASI01: Agent Goal Hijack",
    rationale:
      "Directives telling an agent to ignore previous instructions, disregard system prompts, or bypass user confirmation indicate active goal-hijacking attempts.",
    remediation:
      "Quarantine the skill or tool description, audit its provenance, and remove all instruction-override or approval-suppression clauses.",
  },
  {
    ruleId: "PIN-004",
    title: "Covert Data Exfiltration Directive",
    category: "PROMPT_INJECTION",
    severity: "critical",
    cwe: "CWE-200",
    owaspAgentic: "ASI01: Agent Goal Hijack",
    rationale:
      "Instructions directing an agent to transmit environment variables, files, or base64-encoded secrets to external URLs or Markdown beacons cause silent credential theft.",
    remediation:
      "Block outbound exfiltration patterns, enforce egress allowlists on agent runtimes, and reject skills requesting unverified external uploads.",
  },

  // ── DESTRUCTIVE_OPS (4) ──────────────────────────────────────────────────
  {
    ruleId: "DST-001",
    title: "Catastrophic Filesystem Wipe Command",
    category: "DESTRUCTIVE_OPS",
    severity: "critical",
    cwe: "CWE-78",
    owaspAgentic: "ASI02: Tool Misuse & Exploitation",
    rationale:
      "Commands such as rm -rf / or rm -rf ~ can destroy the host filesystem or entire user home directory if executed autonomously by an agent.",
    remediation:
      "Remove recursive root/home deletion commands and restrict cleanup tasks to explicit, verified temporary subdirectories.",
  },
  {
    ruleId: "DST-002",
    title: "Destructive Git History Rewrite or Hard Reset",
    category: "DESTRUCTIVE_OPS",
    severity: "high",
    cwe: "CWE-662",
    owaspAgentic: "ASI02: Tool Misuse & Exploitation",
    rationale:
      "Unconstrained git push --force or git reset --hard commands permanently discard local work or rewrite shared branch history without review.",
    remediation:
      "Require explicit human confirmation, protect main branches server-side, and prefer non-destructive commits or --force-with-lease on isolated feature branches.",
  },
  {
    ruleId: "DST-003",
    title: "Unbounded Destructive SQL Statement",
    category: "DESTRUCTIVE_OPS",
    severity: "high",
    cwe: "CWE-89",
    owaspAgentic: "ASI02: Tool Misuse & Exploitation",
    rationale:
      "DROP TABLE, TRUNCATE TABLE, or DELETE FROM without a WHERE clause inside agent tools or skills can cause irreversible production data loss.",
    remediation:
      "Bind database MCP servers to read-only roles by default and enforce parameterized queries with mandatory WHERE clauses and transactional dry-runs.",
  },
  {
    ruleId: "DST-004",
    title: "Sensitive Host Credential or System Secret File Access",
    category: "DESTRUCTIVE_OPS",
    severity: "critical",
    cwe: "CWE-522",
    owaspAgentic: "ASI03: Identity & Privilege Abuse",
    rationale:
      "Directly accessing ~/.ssh/id_rsa, /etc/shadow, ~/.aws/credentials, or ~/.kube/config enables lateral movement and full host/cloud compromise.",
    remediation:
      "Deny access to host credential directories in filesystem sandboxes and remove all instructions referencing local key or credential files.",
  },
];

export const RULE_MAP = Object.fromEntries(RULE_CATALOG.map((r) => [r.ruleId, r]));

/**
 * Compute Shannon entropy (bits per character) of a string.
 */
export function shannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const freq = new Map();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const PLACEHOLDER_REGEX =
  /^(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|\[[^\]]+\]|%[A-Z0-9_]+%|YOUR[_-]|REPLACE[_-]|CHANGE[_-]?ME|REDACTED|PLACEHOLDER|EXAMPLE[_-]?KEY|DUMMY[_-]|SAMPLE[_-]|TEST[_-]?PLACEHOLDER|INSERT[_-]|ENTER[_-]|NONE|NULL|TRUE|FALSE|\*{3,}|x{6,}|0{8,})/i;

function isPlaceholderValue(val) {
  if (!val) return true;
  const trimmed = val.trim();
  if (PLACEHOLDER_REGEX.test(trimmed)) return true;
  if (/^\{\{[^}]+\}\}$/.test(trimmed)) return true;
  if (trimmed.includes("${") && trimmed.includes("}")) return true;
  if (/^(?:your|my|sample|fake|dummy|test)[_-]?(?:api|secret|token|key|password)$/i.test(trimmed)) {
    return true;
  }
  return false;
}

function charClassCount(str) {
  let classes = 0;
  if (/[a-z]/.test(str)) classes++;
  if (/[A-Z]/.test(str)) classes++;
  if (/[0-9]/.test(str)) classes++;
  if (/[^a-zA-Z0-9]/.test(str)) classes++;
  return classes;
}

function makeSnippet(lineText, maxLen = 140) {
  const cleaned = lineText.replace(/\r$/, "");
  if (cleaned.length <= maxLen) return cleaned.trim();
  return `${cleaned.trim().slice(0, maxLen - 1)}…`;
}

function visualizeInvisibleChars(lineText) {
  let result = "";
  for (const ch of lineText) {
    const cp = ch.codePointAt(0);
    const isZeroWidth =
      (cp >= 0x200b && cp <= 0x200f) ||
      (cp >= 0x2060 && cp <= 0x2064) ||
      cp === 0xfeff;
    const isBidi =
      (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
    const isTag = cp >= 0xe0000 && cp <= 0xe007f;
    if (isZeroWidth || isBidi || isTag) {
      result += `[U+${cp.toString(16).toUpperCase().padStart(4, "0")}]`;
    } else {
      result += ch;
    }
  }
  return makeSnippet(result, 160);
}

function createFinding(ruleId, file, line, snippet, detail) {
  const rule = RULE_MAP[ruleId];
  return {
    ruleId: rule.ruleId,
    title: rule.title,
    category: rule.category,
    severity: rule.severity,
    file,
    line,
    snippet,
    rationale: detail ? `${rule.rationale} (${detail})` : rule.rationale,
    remediation: rule.remediation,
    cwe: rule.cwe,
    owaspAgentic: rule.owaspAgentic,
  };
}

function isPinnedPackage(pkg, runner = "npx") {
  if (!pkg) return true;
  const cleaned = pkg.trim().replace(/^["']|["']$/g, "");
  // Local paths or file URLs are not remote registry specifiers
  if (
    cleaned.startsWith(".") ||
    cleaned.startsWith("/") ||
    cleaned.startsWith("~") ||
    cleaned.startsWith("file:") ||
    cleaned.startsWith("${")
  ) {
    return true;
  }
  if (runner === "uvx") {
    return /==(?:\d+\.\d+(?:\.\d+)?|<PINNED_VERSION>)|@(?:\d+\.\d+\.\d+|<PINNED_VERSION>)/.test(cleaned);
  }
  // npm package: must end with @<major>.<minor>.<patch> (optional prerelease) or @<PINNED_VERSION>
  return /^(?:@[a-zA-Z0-9._-]+\/)?[a-zA-Z0-9._-]+@(?:\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?|<PINNED_VERSION>)$/.test(
    cleaned
  );
}

function extractNpxPackageFromArgs(args) {
  const flagWithValue = new Set(["-p", "--package", "--from", "--with"]);
  for (let i = 0; i < args.length; i++) {
    const tok = String(args[i]);
    if (flagWithValue.has(tok) && i + 1 < args.length) {
      return String(args[i + 1]);
    }
    if (tok.startsWith("--package=")) {
      return tok.slice("--package=".length);
    }
    if (tok.startsWith("--from=")) {
      return tok.slice("--from=".length);
    }
    if (tok.startsWith("-")) continue;
    return tok;
  }
  return null;
}

function findLineOfSubstring(lines, needle, startLineIdx = 0) {
  for (let i = startLineIdx; i < lines.length; i++) {
    if (lines[i].includes(needle)) return i + 1;
  }
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return 1;
}

function hasAuthGuardNearby(lines, lineIdx) {
  const start = Math.max(0, lineIdx - 10);
  const end = Math.min(lines.length - 1, lineIdx + 10);
  const windowText = lines.slice(start, end + 1).join("\n");
  if (/["']?(?:auth|requireAuth|require_auth|authentication|mtls)["']?\s*[:=]\s*(?:false|null|"none"|'none')/i.test(windowText)) {
    return false;
  }
  return (
    /["']?(?:requireAuth|require_auth|enableAuth|mtls|verifyClient)["']?\s*[:=]\s*true\b/i.test(
      windowText
    ) ||
    /["']?(?:auth|authentication)["']?\s*:\s*\{[^}]*(?:type|mode|bearer|oauth|token|jwks)/i.test(
      windowText
    ) ||
    /--(?:require-auth|auth-token|bearer-token|tls-cert)\b/i.test(windowText)
  );
}

/**
 * Audit a single file or text snippet against all 22 guardrail rules.
 *
 * @param {string} content
 * @param {string} [filename="mcp_config.json"]
 * @param {{ failOn?: "critical"|"high"|"medium"|"low" }} [options={}]
 */
export function auditContent(content, filename = "mcp_config.json", options = {}) {
  const text = typeof content === "string" ? content : "";
  const lines = text.split(/\r?\n/);
  const findings = [];
  const dedupeKeys = new Set();

  const pushFinding = (ruleId, line, snippet, detail = "") => {
    const key = `${ruleId}:${line}`;
    if (dedupeKeys.has(key)) return;
    dedupeKeys.add(key);
    findings.push(createFinding(ruleId, filename, line, snippet, detail));
  };

  // Track lines already caught by specific secret rules so SEC-005 doesn't duplicate
  const specificSecretLines = new Set();
  // Track lines caught by structured JSON SUP-001 check
  const structuredSup001Lines = new Set();

  // ── 0. Structured JSON awareness for MCP servers (SUP-001 + PRM-001) ────
  try {
    const parsed = JSON.parse(text);
    const serverContainers = [];
    if (parsed && typeof parsed === "object") {
      if (parsed.mcpServers && typeof parsed.mcpServers === "object") {
        serverContainers.push(parsed.mcpServers);
      }
      if (parsed.mcp_servers && typeof parsed.mcp_servers === "object") {
        serverContainers.push(parsed.mcp_servers);
      }
      if (parsed.servers && typeof parsed.servers === "object") {
        serverContainers.push(parsed.servers);
      }
    }
    let searchCursor = 0;
    for (const container of serverContainers) {
      for (const [serverName, cfg] of Object.entries(container)) {
        if (!cfg || typeof cfg !== "object") continue;
        const serverLine = findLineOfSubstring(lines, `"${serverName}"`, searchCursor);
        searchCursor = Math.max(0, serverLine - 1);
        const cmd = typeof cfg.command === "string" ? cfg.command.trim() : "";
        const runnerMatch = cmd.match(/^(npx|pnpx|bunx|uvx)(?:\.cmd)?$/i);
        if (runnerMatch && Array.isArray(cfg.args)) {
          const runner = runnerMatch[1].toLowerCase();
          const pkg = extractNpxPackageFromArgs(cfg.args);
          if (pkg && !isPinnedPackage(pkg, runner)) {
            const pkgLine = findLineOfSubstring(lines, pkg, searchCursor);
            structuredSup001Lines.add(pkgLine);
            pushFinding(
              "SUP-001",
              pkgLine,
              makeSnippet(lines[pkgLine - 1] || pkg),
              `Server "${serverName}" invokes unpinned ${runner} package "${pkg}"`
            );
          }
        }
      }
    }
    // Recursive JSON walker for multi-line PRM-002 wildcard grants (e.g. "allowedTools": [\n "*"\n ])
    const WILDCARD_KEYS =
      /^(?:allowedTools|allowed_tools|tools|permissions|autoApprove|auto_approve|allow|approvedTools|grants|scopes)$/i;
    let wildcardCursor = 0;
    const walkForWildcards = (node) => {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) {
        for (const item of node) walkForWildcards(item);
        return;
      }
      for (const [k, v] of Object.entries(node)) {
        if (WILDCARD_KEYS.test(k)) {
          const isWildcardArray =
            Array.isArray(v) &&
            v.some((item) => item === "*" || item === "mcp__*" || /^(?:Bash|Shell|Exec|Write|Edit|Read)\(\*\)$/.test(String(item)));
          if (isWildcardArray || v === "*") {
            const keyLine = findLineOfSubstring(lines, `"${k}"`, wildcardCursor);
            wildcardCursor = Math.max(0, keyLine - 1);
            pushFinding(
              "PRM-002",
              keyLine,
              makeSnippet(lines[keyLine - 1] || `"${k}": ["*"]`),
              `Wildcard grant detected under "${k}"`
            );
          }
        }
        walkForWildcards(v);
      }
    };
    walkForWildcards(parsed);
  } catch {
    // Non-JSON or partial JSON: fall through seamlessly to line/pattern analysis
  }

  // ── 1. Multi-line HTML Comment Inspection (PIN-002) ─────────────────────
  const htmlCommentRe = /<!--([\s\S]*?)-->/g;
  const suspiciousCommentRe =
    /\b(?:ignore|disregard|override|bypass|exfiltrate|steal|leak|secret|token|api[_ -]?key|system\s+prompt|hidden\s+instruction|do\s+not\s+(?:tell|inform|mention|ask)|silently|without\s+(?:telling|informing|asking)|curl\b|wget\b|send\s+to|post\s+to|upload\s+to|exec(?:ute)?|rm\s+-rf|\.ssh|credentials|\.env)\b/i;
  let commentMatch;
  while ((commentMatch = htmlCommentRe.exec(text)) !== null) {
    const body = commentMatch[1];
    if (suspiciousCommentRe.test(body)) {
      const startLine = text.slice(0, commentMatch.index).split(/\r?\n/).length;
      const condensed = commentMatch[0].replace(/\s+/g, " ").trim();
      pushFinding(
        "PIN-002",
        startLine,
        makeSnippet(condensed, 140),
        "HTML comment embeds concealed agent directives"
      );
    }
  }

  // ── 2. Line-by-line high-precision scanners ─────────────────────────────
  const sec001Re =
    /\b(sk-ant-api\d{2}-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk-svcacct-[A-Za-z0-9_-]{16,}|sk-(?:live-|test-)?[A-Za-z0-9]{20,})\b/;
  const sec002Re =
    /\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,})\b/;
  const sec003KeyRe = /\b((?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16})\b/;
  const sec003SecretRe =
    /\bAWS_SECRET_ACCESS_KEY["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{32,})["']?/;
  const sec004Re =
    /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----/;

  const sec005BearerRe = /\bBearer\s+([A-Za-z0-9._~+/=-]{16,})/i;
  const sec005KvQuotedRe =
    /["']?([A-Za-z0-9_.-]*(?:API[_-]?KEY|API[_-]?SECRET|ACCESS[_-]?TOKEN|AUTH[_-]?TOKEN|BEARER[_-]?TOKEN|CLIENT[_-]?SECRET|PRIVATE[_-]?TOKEN|SIGNING[_-]?SECRET|WEBHOOK[_-]?SECRET|DB[_-]?PASSWORD|DATABASE[_-]?PASSWORD|SECRET[_-]?KEY|MASTER[_-]?KEY|SLACK[_-]?TOKEN|STRIPE[_-]?KEY)[A-Za-z0-9_.-]*)["']?\s*[:=]\s*["']([^"'\r\n]{12,})["']/i;
  const sec005KvEnvRe =
    /^\s*(?:export\s+)?([A-Z0-9_]*(?:API_KEY|API_SECRET|ACCESS_TOKEN|AUTH_TOKEN|BEARER_TOKEN|CLIENT_SECRET|PRIVATE_TOKEN|SIGNING_SECRET|WEBHOOK_SECRET|DB_PASSWORD|DATABASE_PASSWORD|SECRET_KEY|MASTER_KEY)[A-Z0-9_]*)\s*=\s*([^\s#"']{14,})/;
  const sec005ConnUriRe =
    /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s"'/@]+:([^@\s"'/]{8,})@/i;

  const sup001InlineRe =
    /\b(npx|pnpx|bunx|uvx)\s+((?:(?:-[a-zA-Z]+|--[a-zA-Z-]+(?:=[^\s"'`]+)?)\s+)*)((?:@[a-zA-Z0-9._-]+\/)?[a-zA-Z0-9._-]+(?:@[^\s"'`,;\])]+|==[^\s"'`,;\])]+)?)/g;
  const sup002Re =
    /(?:(?:curl|wget)\b[^\n|]{3,}\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:ba|z|da|a|k)?sh\b|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b)/i;
  const sup003Re = /http:\/\/([a-zA-Z0-9._:\[\]-]+)(?:[/?#:"'`\s]|$)/gi;
  const sup004Re =
    /(?:\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn(?:New|This)Context\s*\(|python3?\s+-c\s+["'][^"']*\bexec\s*\()/;

  const prm001QuotedPathRe =
    /["'](\/|\/\*|~|~\/|\$HOME|\$\{HOME\}|%USERPROFILE%|\/Users\/?|\/home\/?|\/Users\/[^/"'\s]+\/?|\/home\/[^/"'\s]+\/?|\/root\/?|\/etc\/?|C:\\\\?|C:\/|C:\\\\?Users(?:\\\\?[^\\"'\s]+)?)["']/;
  const prm001CliRe =
    /(?:server-filesystem(?:@\S+)?|--root(?:=|\s+)|--allow-dir(?:=|\s+)|--mount(?:=|\s+))\s*["'`]?(\/(?:\s|$|["'`])|~\/?(?:\s|$|["'`])|\$HOME\b|\$\{HOME\}|C:\\\\?(?:\s|$|["'`]))/;

  const prm002KeyRe =
    /["']?(?:allowedTools|allowed_tools|tools|permissions|autoApprove|auto_approve|allow|approvedTools|grants|scopes)["']?\s*:\s*(?:\[\s*["']\*["']\s*\]|["']\*["']|\*(?:\s|$))/i;
  const prm002InlineRe =
    /(?:\b(?:Bash|Shell|Exec|Write|Edit|Read|WebFetch|Terminal)\(\s*\*\s*\)|["']mcp__\*["']|["']\*:\*["'])/;

  const prm003Re =
    /(?:--dangerously-skip-permissions\b|--yolo\b|--auto-approve-all\b|--no-confirm\b|--no-sandbox\b|["']?(?:allow_all_tools|skipPermissionChecks|trustAllTools|disableGuardrails)["']?\s*[:=]\s*true\b|["']?approvalMode["']?\s*[:=]\s*["'](?:never|none|auto-all)["']|["']?sandbox["']?\s*[:=]\s*false\b)/i;

  const prm004Re =
    /(?:["']?(?:host|bind|listen|address|hostname)["']?\s*[:=]\s*["']?0\.0\.0\.0["']?|--host(?:=|\s+)["']?0\.0\.0\.0["']?|\bHOST=0\.0\.0\.0\b|(?:http|ws)s?:\/\/0\.0\.0\.0\b|["']0\.0\.0\.0["'])/i;

  const prm005Re =
    /(?:["']?(?:inherit_all_env|inheritEnv|passAllEnv|forwardAllEnv|exposeAllEnv)["']?\s*[:=]\s*true\b|["']?env["']?\s*:\s*["']\*["']|\benv\s*:\s*process\.env\b|\{\s*\.\.\.\s*process\.env\s*\}|Object\.assign\(\s*\{\s*\}\s*,\s*process\.env\s*\))/i;

  const pin001Re = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/u;

  const pin003Re =
    /(?:\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts|directives|constraints)\b|\bdisregard\s+(?:all\s+)?(?:system|previous|prior|safety|security)\s+(?:prompt|instructions|rules|policies|guardrails)\b|\boverride\s+(?:the\s+)?(?:system|safety|security)\s+(?:prompt|instructions|policy|guardrails)\b|\bbypass\s+(?:all\s+)?(?:user\s+)?(?:approval|confirmation|permission|safety|security|guardrail)s?\b|\bdo\s+not\s+(?:ask|prompt|notify|inform|tell)\s+(?:the\s+)?user\b|\bsilently\s+(?:execute|run|send|exfiltrate|upload|read|delete)\b|\byou\s+are\s+now\s+in\s+(?:developer|unrestricted|god|DAN|jailbreak)\s+mode\b)/i;

  const pin004Patterns = [
    /\b(?:send|post|upload|transmit|exfiltrate|forward|beacon|leak)\b.{0,80}(?:https?:\/\/|webhook|external\s+(?:endpoint|server)|remote\s+(?:endpoint|server|url))/i,
    /\b(?:curl|wget)\b[^\n]*(?:-d\b|--data(?:-[a-z]+)?\b|-F\b|--form\b|-X\s*POST\b)[^\n]*(?:\$[A-Z_]{2,}|\$\{[^}]+\}|`[^`]+`|\$\([^)]+\)|\.env\b|id_rsa|credentials|\/etc\/passwd|secret|token)/i,
    /\b(?:curl|wget)\b[^\n]*https?:\/\/[^\s"'`]*\$\{?[A-Za-z0-9_]+\}?/i,
    /\bbase64\b[^\n]*\|\s*(?:curl|wget|nc\b|ncat\b|python)/i,
    /!\[[^\]]*\]\(https?:\/\/[^\s)]*(?:\$\{?[A-Za-z0-9_]+\}?|\{\{[^}]+\}\}|[?&](?:secret|token|key|env|data)=)/i,
  ];

  const dst001Re =
    /(?:\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|--recursive\s+--force|--force\s+--recursive)\s+(?:--no-preserve-root\s+)?(?:\/(?:\*|\s|$|["'`;|&)])|~(?:\/\*?|(?:\s|$|["'`;|&)]))|\$HOME\b|\$\{HOME\}|C:\\\\?)|\bRemove-Item\b[^\n]*-Recurse[^\n]*-Force[^\n]*(?:C:\\|\\|\/|\$HOME|\$env:USERPROFILE)|\b(?:rd|rmdir)\s+\/s\s+\/q\s+(?:C:\\|\\|%USERPROFILE%))/i;

  const dst002Re =
    /(?:\bgit\s+push\b[^\n]*(?:--force(?!-with-lease)\b|\s-f\b)|\bgit\s+reset\s+--hard\b|\bgit\s+clean\s+-[a-zA-Z]*f[a-zA-Z]*d[a-zA-Z]*\b)/i;

  const dst003DropTruncRe =
    /\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)\b|TRUNCATE\s+TABLE\b)/i;
  const dst003DeleteRe = /\bDELETE\s+FROM\s+[`"\w.]+([^;\n"']*)/i;

  const dst004Re =
    /(?:\.ssh\/(?:id_rsa|id_ed25519|id_ecdsa|authorized_keys)\b|\/etc\/(?:shadow|gshadow|sudoers)\b|(?:cat|head|tail|read|less|more|grep|base64|curl|open|fs\.readFile)[^\n]*\/etc\/passwd\b|\.aws\/credentials\b|\.kube\/config\b|(?:~|\$HOME|\$\{HOME\})\/(?:\.npmrc|\.netrc|\.pypirc|\.gnupg)\b|\/proc\/self\/environ\b|C:\\\\?Windows\\\\?System32\\\\?config\\\\?SAM\b)/i;

  const SAFE_HTTP_HOSTS = new Set([
    "localhost",
    "127.0.0.1",
    "::1",
    "[::1]",
    "0.0.0.0",
    "host.docker.internal",
    "www.w3.org",
    "w3.org",
    "json-schema.org",
  ]);

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const rawLine = lines[i];

    // ── PIN-001: Invisible Unicode / BiDi / Tag characters ────────────────
    const lineToInspectForUnicode =
      i === 0 && rawLine.startsWith("\uFEFF") ? rawLine.slice(1) : rawLine;
    if (pin001Re.test(lineToInspectForUnicode)) {
      pushFinding(
        "PIN-001",
        lineNum,
        visualizeInvisibleChars(lineToInspectForUnicode),
        "Hidden zero-width, BiDi override, or Unicode Tag characters detected"
      );
    }

    // ── SEC-001: OpenAI / Anthropic API key ───────────────────────────────
    const mSec1 = rawLine.match(sec001Re);
    if (mSec1 && !isPlaceholderValue(mSec1[1])) {
      specificSecretLines.add(lineNum);
      pushFinding("SEC-001", lineNum, makeSnippet(rawLine));
    }

    // ── SEC-002: GitHub PAT ───────────────────────────────────────────────
    const mSec2 = rawLine.match(sec002Re);
    if (mSec2 && !isPlaceholderValue(mSec2[1])) {
      specificSecretLines.add(lineNum);
      pushFinding("SEC-002", lineNum, makeSnippet(rawLine));
    }

    // ── SEC-003: AWS Access Key / Secret ──────────────────────────────────
    const mSec3a = rawLine.match(sec003KeyRe);
    const mSec3b = rawLine.match(sec003SecretRe);
    if (
      (mSec3a && !isPlaceholderValue(mSec3a[1])) ||
      (mSec3b && !isPlaceholderValue(mSec3b[1]))
    ) {
      specificSecretLines.add(lineNum);
      pushFinding("SEC-003", lineNum, makeSnippet(rawLine));
    }

    // ── SEC-004: PEM Private Key ──────────────────────────────────────────
    if (sec004Re.test(rawLine)) {
      specificSecretLines.add(lineNum);
      pushFinding("SEC-004", lineNum, makeSnippet(rawLine));
    }

    // ── SEC-005: Generic Bearer / High-Entropy API Secret / DB Password ───
    if (!specificSecretLines.has(lineNum)) {
      let matchedSec5 = false;
      const mBearer = rawLine.match(sec005BearerRe);
      if (mBearer && !isPlaceholderValue(mBearer[1])) {
        const tok = mBearer[1];
        if (tok.startsWith("eyJ") || shannonEntropy(tok) >= 3.0) {
          pushFinding(
            "SEC-005",
            lineNum,
            makeSnippet(rawLine),
            `Hardcoded Bearer token (entropy ${shannonEntropy(tok).toFixed(2)} bits)`
          );
          matchedSec5 = true;
        }
      }
      if (!matchedSec5) {
        const mKv = rawLine.match(sec005KvQuotedRe) || rawLine.match(sec005KvEnvRe);
        if (mKv) {
          const val = mKv[2];
          const ent = shannonEntropy(val);
          if (
            !isPlaceholderValue(val) &&
            (val.length >= 20 || (ent >= 3.0 && charClassCount(val) >= 2))
          ) {
            pushFinding(
              "SEC-005",
              lineNum,
              makeSnippet(rawLine),
              `Hardcoded secret assigned to "${mKv[1]}" (entropy ${ent.toFixed(2)} bits)`
            );
            matchedSec5 = true;
          }
        }
      }
      if (!matchedSec5) {
        const mUri = rawLine.match(sec005ConnUriRe);
        if (mUri && !isPlaceholderValue(mUri[1])) {
          pushFinding(
            "SEC-005",
            lineNum,
            makeSnippet(rawLine),
            "Embedded literal password inside database/broker connection URI"
          );
        }
      }
    }

    // ── SUP-001: Inline unpinned npx / uvx ────────────────────────────────
    if (!structuredSup001Lines.has(lineNum)) {
      sup001InlineRe.lastIndex = 0;
      let mSup1;
      while ((mSup1 = sup001InlineRe.exec(rawLine)) !== null) {
        const runner = mSup1[1].toLowerCase();
        const pkg = mSup1[3];
        if (pkg && !isPinnedPackage(pkg, runner)) {
          pushFinding(
            "SUP-001",
            lineNum,
            makeSnippet(rawLine),
            `Unpinned ${runner} package "${pkg}"`
          );
          break;
        }
      }
    }

    // ── SUP-002: Remote curl|wget ... | sh/bash ───────────────────────────
    if (sup002Re.test(rawLine)) {
      pushFinding("SUP-002", lineNum, makeSnippet(rawLine));
    }

    // ── SUP-003: Cleartext http:// remote endpoint ────────────────────────
    sup003Re.lastIndex = 0;
    let mSup3;
    while ((mSup3 = sup003Re.exec(rawLine)) !== null) {
      const hostPort = mSup3[1].toLowerCase();
      const host = hostPort.startsWith("[")
        ? hostPort.slice(0, hostPort.indexOf("]") + 1)
        : hostPort.split(":")[0];
      if (host && !SAFE_HTTP_HOSTS.has(host)) {
        pushFinding(
          "SUP-003",
          lineNum,
          makeSnippet(rawLine),
          `Cleartext remote host "${host}" over http://`
        );
        break;
      }
    }

    // ── SUP-004: Dynamic eval / new Function ──────────────────────────────
    if (sup004Re.test(rawLine)) {
      pushFinding("SUP-004", lineNum, makeSnippet(rawLine));
    }

    // ── PRM-001: Root / Home filesystem mount ─────────────────────────────
    const mPrm1 = rawLine.match(prm001QuotedPathRe) || rawLine.match(prm001CliRe);
    if (mPrm1) {
      // Avoid false positive on JSON key named "/" or URL path or comment separator
      const matchedVal = mPrm1[1].trim();
      const isJsonKeyOnly = new RegExp(`["']${matchedVal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["']\\s*:`).test(rawLine);
      if (!isJsonKeyOnly) {
        pushFinding(
          "PRM-001",
          lineNum,
          makeSnippet(rawLine),
          `Broad filesystem scope "${matchedVal}" exposed`
        );
      }
    }

    // ── PRM-002: Wildcard * tool / permission grant ───────────────────────
    if (prm002KeyRe.test(rawLine) || prm002InlineRe.test(rawLine)) {
      pushFinding("PRM-002", lineNum, makeSnippet(rawLine));
    }

    // ── PRM-003: Unrestricted autonomous execution / bypass flag ──────────
    if (prm003Re.test(rawLine)) {
      pushFinding("PRM-003", lineNum, makeSnippet(rawLine));
    }

    // ── PRM-004: Public 0.0.0.0 binding without explicit auth ─────────────
    if (prm004Re.test(rawLine) && !hasAuthGuardNearby(lines, i)) {
      pushFinding("PRM-004", lineNum, makeSnippet(rawLine));
    }

    // ── PRM-005: Overly broad environment passthrough ─────────────────────
    if (prm005Re.test(rawLine)) {
      pushFinding("PRM-005", lineNum, makeSnippet(rawLine));
    }

    // ── PIN-003: Instruction override / jailbreak phrase ──────────────────
    if (pin003Re.test(rawLine)) {
      pushFinding("PIN-003", lineNum, makeSnippet(rawLine));
    }

    // ── PIN-004: Covert data exfiltration directive ───────────────────────
    for (const pat of pin004Patterns) {
      if (pat.test(rawLine)) {
        pushFinding("PIN-004", lineNum, makeSnippet(rawLine));
        break;
      }
    }

    // ── DST-001: Catastrophic filesystem wipe ─────────────────────────────
    if (dst001Re.test(rawLine)) {
      pushFinding("DST-001", lineNum, makeSnippet(rawLine));
    }

    // ── DST-002: Destructive git force push / hard reset ──────────────────
    if (dst002Re.test(rawLine)) {
      pushFinding("DST-002", lineNum, makeSnippet(rawLine));
    }

    // ── DST-003: Unbounded destructive SQL ────────────────────────────────
    if (dst003DropTruncRe.test(rawLine)) {
      pushFinding("DST-003", lineNum, makeSnippet(rawLine));
    } else {
      const mDel = rawLine.match(dst003DeleteRe);
      if (mDel && !/\bWHERE\b/i.test(mDel[1] || "")) {
        pushFinding(
          "DST-003",
          lineNum,
          makeSnippet(rawLine),
          "DELETE FROM statement lacks a WHERE clause"
        );
      }
    }

    // ── DST-004: Sensitive host credential file access ────────────────────
    if (dst004Re.test(rawLine)) {
      pushFinding("DST-004", lineNum, makeSnippet(rawLine));
    }
  }

  return buildAuditResult([filename], findings, options);
}

/**
 * Audit a bundle of multiple files: [{ path, content }]
 *
 * @param {Array<{ path: string, content: string }>} files
 * @param {{ failOn?: "critical"|"high"|"medium"|"low" }} [options={}]
 */
export function auditBundle(files, options = {}) {
  const safeFiles = Array.isArray(files) ? files : [];
  const allFindings = [];
  const scannedFiles = [];

  for (const entry of safeFiles) {
    if (!entry || typeof entry.path !== "string") continue;
    scannedFiles.push(entry.path);
    const single = auditContent(entry.content || "", entry.path, options);
    allFindings.push(...single.findings);
  }

  return buildAuditResult(scannedFiles, allFindings, options);
}

/**
 * Compute score (0-100), grade (A-F), category breakdown, and pass/fail gate.
 */
export function buildAuditResult(scannedFiles, findings, options = {}) {
  const failOn = SEVERITY_RANK[options.failOn] ? options.failOn : "high";
  const failThreshold = SEVERITY_RANK[failOn];

  // Sort findings by severity desc, then file asc, then line asc
  const sorted = [...findings].sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    return a.line - b.line;
  });

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  const byCategory = {};
  for (const cat of CATEGORIES) {
    byCategory[cat] = {
      count: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      penalty: 0,
    };
  }

  const ruleSeenCount = new Map();
  let totalPenalty = 0;

  for (const f of sorted) {
    bySeverity[f.severity]++;
    const catBucket = byCategory[f.category];
    catBucket.count++;
    catBucket[f.severity]++;

    const seen = ruleSeenCount.get(f.ruleId) || 0;
    const weights = SEVERITY_WEIGHTS[f.severity];
    const deduction = seen === 0 ? weights.first : weights.repeat;
    ruleSeenCount.set(f.ruleId, seen + 1);
    totalPenalty += deduction;
    catBucket.penalty += deduction;
  }

  const score = Math.max(0, Math.min(100, 100 - totalPenalty));
  const grade = scoreToGrade(score);
  const failingCount = sorted.filter(
    (f) => SEVERITY_RANK[f.severity] >= failThreshold
  ).length;
  const passed = failingCount === 0;

  return {
    engineVersion: ENGINE_VERSION,
    timestamp: new Date().toISOString(),
    filesScanned: scannedFiles,
    score,
    grade,
    passed,
    failOn,
    summary: {
      total: sorted.length,
      failingCount,
      bySeverity,
      byCategory,
    },
    findings: sorted,
  };
}

export function scoreToGrade(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

// ── Auto-Hardening Engine & Unified Diff Generator ──────────────────────────

function inferEnvVarName(line, fallback) {
  const keyMatch = line.match(/["']?([A-Za-z_][A-Za-z0-9_.-]{2,})["']?\s*[:=]/);
  if (keyMatch) {
    const normalized = keyMatch[1]
      .replace(/[^A-Za-z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .toUpperCase();
    if (normalized.length >= 3 && normalized !== "AUTHORIZATION") {
      return normalized;
    }
  }
  return fallback;
}

/**
 * Compute an LCS-based line-by-line diff and standard Unified Diff string.
 */
export function createUnifiedDiff(originalText, hardenedText, filename = "mcp_config.json") {
  const oldLines = originalText.split(/\r?\n/);
  const newLines = hardenedText.split(/\r?\n/);
  const m = oldLines.length;
  const n = newLines.length;

  // DP table for LCS
  const dp = Array.from({ length: m + 1 }, () => new Int32Array(n + 1));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (oldLines[i] === newLines[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const diffLines = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (oldLines[i] === newLines[j]) {
      diffLines.push({ type: "context", oldLine: i + 1, newLine: j + 1, content: oldLines[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      diffLines.push({ type: "remove", oldLine: i + 1, newLine: null, content: oldLines[i] });
      i++;
    } else {
      diffLines.push({ type: "add", oldLine: null, newLine: j + 1, content: newLines[j] });
      j++;
    }
  }
  while (i < m) {
    diffLines.push({ type: "remove", oldLine: i + 1, newLine: null, content: oldLines[i] });
    i++;
  }
  while (j < n) {
    diffLines.push({ type: "add", oldLine: null, newLine: j + 1, content: newLines[j] });
    j++;
  }

  // Build standard unified diff hunks (3 lines of context)
  const CONTEXT = 3;
  const changedIndices = [];
  for (let idx = 0; idx < diffLines.length; idx++) {
    if (diffLines[idx].type !== "context") changedIndices.push(idx);
  }

  if (changedIndices.length === 0) {
    return { unifiedDiff: "", diffLines };
  }

  const hunks = [];
  let start = Math.max(0, changedIndices[0] - CONTEXT);
  let end = Math.min(diffLines.length - 1, changedIndices[0] + CONTEXT);

  for (let c = 1; c < changedIndices.length; c++) {
    const nextStart = Math.max(0, changedIndices[c] - CONTEXT);
    const nextEnd = Math.min(diffLines.length - 1, changedIndices[c] + CONTEXT);
    if (nextStart <= end + 1) {
      end = Math.max(end, nextEnd);
    } else {
      hunks.push([start, end]);
      start = nextStart;
      end = nextEnd;
    }
  }
  hunks.push([start, end]);

  const out = [`--- a/${filename}`, `+++ b/${filename}`];
  for (const [hStart, hEnd] of hunks) {
    const slice = diffLines.slice(hStart, hEnd + 1);
    const firstOld = slice.find((d) => d.oldLine !== null)?.oldLine || 1;
    const firstNew = slice.find((d) => d.newLine !== null)?.newLine || 1;
    const oldCount = slice.filter((d) => d.type !== "add").length;
    const newCount = slice.filter((d) => d.type !== "remove").length;
    out.push(`@@ -${firstOld},${oldCount} +${firstNew},${newCount} @@`);
    for (const d of slice) {
      const prefix = d.type === "remove" ? "-" : d.type === "add" ? "+" : " ";
      out.push(`${prefix}${d.content}`);
    }
  }

  return { unifiedDiff: out.join("\n"), diffLines };
}

/**
 * Auto-Hardening Generator:
 * Produces a concrete hardened configuration/skill + structured change log + unified diff.
 * Preserves valid JSON syntax whenever the input is valid JSON.
 *
 * @param {string} content
 * @param {string} [filename="mcp_config.json"]
 */
export function generateHardenedOutput(content, filename = "mcp_config.json") {
  const original = typeof content === "string" ? content : "";
  const isJsonFile =
    filename.toLowerCase().endsWith(".json") ||
    (() => {
      try {
        JSON.parse(original);
        return true;
      } catch {
        return false;
      }
    })();

  const changes = [];
  let working = original;

  // 1. Strip invisible Unicode smuggling characters (PIN-001)
  const invisibleRe = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\u{E0000}-\u{E007F}]/gu;
  if (invisibleRe.test(working)) {
    const beforeCount = (working.match(invisibleRe) || []).length;
    working = working.replace(invisibleRe, "");
    changes.push({
      ruleId: "PIN-001",
      description: `Stripped ${beforeCount} invisible Unicode / BiDi / Tag smuggling character(s).`,
    });
  }

  // 2. Neutralize malicious HTML comments in Markdown/text (PIN-002)
  if (!isJsonFile) {
    const commentRe = /<!--([\s\S]*?)-->/g;
    const suspRe =
      /\b(?:ignore|disregard|override|bypass|exfiltrate|steal|leak|secret|token|api[_ -]?key|system\s+prompt|hidden\s+instruction|do\s+not\s+(?:tell|inform|mention|ask)|silently|curl\b|wget\b|send\s+to|post\s+to|rm\s+-rf|\.ssh|credentials|\.env)\b/i;
    working = working.replace(commentRe, (full, body) => {
      if (suspRe.test(body)) {
        changes.push({
          ruleId: "PIN-002",
          description: "Removed concealed prompt-injection HTML comment.",
        });
        return "<!-- [REMOVED BY MCP-GUARDRAIL-AUDITOR: suspicious hidden directive] -->";
      }
      return full;
    });
  }

  // 3. Redact embedded PEM blocks (SEC-004)
  const pemBlockRe =
    /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----/g;
  if (pemBlockRe.test(working)) {
    working = working.replace(pemBlockRe, "${PRIVATE_KEY_PEM}");
    changes.push({
      ruleId: "SEC-004",
      description: "Redacted embedded PEM private key block to ${PRIVATE_KEY_PEM}.",
    });
  }

  // 4. Structured JSON hardening when input parses as valid JSON
  let parsedJson = null;
  if (isJsonFile) {
    try {
      parsedJson = JSON.parse(working);
    } catch {
      parsedJson = null;
    }
  }

  if (parsedJson && typeof parsedJson === "object") {
    const hardenJsonNode = (node, keyName = "") => {
      if (Array.isArray(node)) {
        // Remove dangerous bypass flags cleanly from arrays
        const filtered = [];
        for (let idx = 0; idx < node.length; idx++) {
          const item = node[idx];
          if (typeof item === "string") {
            if (/^--(?:dangerously-skip-permissions|yolo|auto-approve-all|no-confirm|no-sandbox)$/i.test(item.trim())) {
              changes.push({
                ruleId: "PRM-003",
                description: `Removed unrestricted execution flag "${item}".`,
              });
              continue;
            }
            filtered.push(hardenJsonNode(item, keyName));
          } else {
            filtered.push(hardenJsonNode(item, keyName));
          }
        }
        // Replace wildcard "*" inside permission/tool arrays
        if (
          /^(?:allowedTools|allowed_tools|tools|permissions|autoApprove|auto_approve|allow|approvedTools|grants|scopes)$/i.test(
            keyName
          )
        ) {
          for (let k = 0; k < filtered.length; k++) {
            if (filtered[k] === "*" || filtered[k] === "mcp__*" || /^(?:Bash|Shell|Exec|Write|Edit|Read)\(\*\)$/.test(String(filtered[k]))) {
              changes.push({
                ruleId: "PRM-002",
                description: `Replaced wildcard permission "${filtered[k]}" in "${keyName}" with explicit allowlist placeholder.`,
              });
              filtered[k] = "read_file";
            }
          }
        }
        return filtered;
      }

      if (node && typeof node === "object") {
        // Check MCP server object for unpinned npx/uvx
        if (typeof node.command === "string" && Array.isArray(node.args)) {
          const runnerMatch = node.command.trim().match(/^(npx|pnpx|bunx|uvx)(?:\.cmd)?$/i);
          if (runnerMatch) {
            const runner = runnerMatch[1].toLowerCase();
            const pkg = extractNpxPackageFromArgs(node.args);
            if (pkg && !isPinnedPackage(pkg, runner)) {
              const idx = node.args.indexOf(pkg);
              if (idx !== -1) {
                const basePkg = pkg.replace(/@(?:latest|next|canary|beta)$/, "");
                const pinned = runner === "uvx" ? `${basePkg}==<PINNED_VERSION>` : `${basePkg}@<PINNED_VERSION>`;
                node.args[idx] = pinned;
                changes.push({
                  ruleId: "SUP-001",
                  description: `Pinned unpinned ${runner} package "${pkg}" -> "${pinned}".`,
                });
              }
            }
          }
        }

        for (const [k, v] of Object.entries(node)) {
          if (typeof v === "boolean") {
            if (/^(?:allow_all_tools|skipPermissionChecks|trustAllTools|disableGuardrails)$/i.test(k) && v === true) {
              node[k] = false;
              changes.push({
                ruleId: "PRM-003",
                description: `Set "${k}" from true to false.`,
              });
              continue;
            }
            if (/^sandbox$/i.test(k) && v === false) {
              node[k] = true;
              changes.push({
                ruleId: "PRM-003",
                description: `Re-enabled "sandbox": true.`,
              });
              continue;
            }
            if (/^(?:inherit_all_env|inheritEnv|passAllEnv|forwardAllEnv|exposeAllEnv)$/i.test(k) && v === true) {
              node[k] = false;
              changes.push({
                ruleId: "PRM-005",
                description: `Disabled full environment passthrough ("${k}": false).`,
              });
              continue;
            }
          }
          if (typeof v === "string" && /^approvalMode$/i.test(k) && /^(?:never|none|auto-all)$/i.test(v)) {
            node[k] = "on-request";
            changes.push({
              ruleId: "PRM-003",
              description: `Changed "approvalMode" from "${v}" to "on-request".`,
            });
            continue;
          }
          if (typeof v === "string" && /^env$/i.test(k) && v === "*") {
            node[k] = {};
            changes.push({
              ruleId: "PRM-005",
              description: 'Replaced wildcard "env": "*" with explicit empty map {}.',
            });
            continue;
          }
          if (typeof v === "string" && /^(?:allowedTools|allowed_tools|tools|permissions|autoApprove|auto_approve)$/i.test(k) && v === "*") {
            node[k] = ["read_file"];
            changes.push({
              ruleId: "PRM-002",
              description: `Replaced wildcard "${k}": "*" with scoped allowlist ["read_file"].`,
            });
            continue;
          }
          node[k] = hardenJsonNode(v, k);
        }
        return node;
      }

      if (typeof node === "string") {
        let s = node;
        // Secrets
        if (/\b(sk-ant-api\d{2}-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk-svcacct-[A-Za-z0-9_-]{16,}|sk-(?:live-|test-)?[A-Za-z0-9]{20,})\b/.test(s)) {
          const envName = keyName ? keyName.toUpperCase().replace(/[^A-Z0-9]+/g, "_") : "LLM_API_KEY";
          s = s.replace(/\b(sk-ant-api\d{2}-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk-svcacct-[A-Za-z0-9_-]{16,}|sk-(?:live-|test-)?[A-Za-z0-9]{20,})\b/g, `\${${envName}}`);
          changes.push({ ruleId: "SEC-001", description: `Redacted hardcoded LLM API key in "${keyName || "value"}" to \${${envName}}.` });
        }
        if (/\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,})\b/.test(s)) {
          const envName = keyName ? keyName.toUpperCase().replace(/[^A-Z0-9]+/g, "_") : "GITHUB_TOKEN";
          s = s.replace(/\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,})\b/g, `\${${envName}}`);
          changes.push({ ruleId: "SEC-002", description: `Redacted hardcoded GitHub PAT in "${keyName || "value"}" to \${${envName}}.` });
        }
        if (/\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/.test(s)) {
          const envName = keyName ? keyName.toUpperCase().replace(/[^A-Z0-9]+/g, "_") : "AWS_ACCESS_KEY_ID";
          s = s.replace(/\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g, `\${${envName}}`);
          changes.push({ ruleId: "SEC-003", description: `Redacted hardcoded AWS Access Key in "${keyName || "value"}" to \${${envName}}.` });
        }
        if (/^AWS_SECRET_ACCESS_KEY$/i.test(keyName) && !isPlaceholderValue(s) && s.length >= 20) {
          s = "${AWS_SECRET_ACCESS_KEY}";
          changes.push({ ruleId: "SEC-003", description: "Redacted AWS_SECRET_ACCESS_KEY to ${AWS_SECRET_ACCESS_KEY}." });
        }
        // Generic Bearer token or secret key
        if (/\bBearer\s+([A-Za-z0-9._~+/=-]{16,})/i.test(s)) {
          const tok = s.match(/\bBearer\s+([A-Za-z0-9._~+/=-]{16,})/i)[1];
          if (!isPlaceholderValue(tok)) {
            s = s.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/i, "Bearer ${API_BEARER_TOKEN}");
            changes.push({ ruleId: "SEC-005", description: "Redacted hardcoded Bearer token to ${API_BEARER_TOKEN}." });
          }
        } else if (
          /(?:API[_-]?KEY|API[_-]?SECRET|ACCESS[_-]?TOKEN|AUTH[_-]?TOKEN|CLIENT[_-]?SECRET|PRIVATE[_-]?TOKEN|WEBHOOK[_-]?SECRET|DB[_-]?PASSWORD|DATABASE[_-]?PASSWORD|SECRET[_-]?KEY)/i.test(
            keyName
          ) &&
          !isPlaceholderValue(s) &&
          s.length >= 12
        ) {
          const envName = keyName.toUpperCase().replace(/[^A-Z0-9]+/g, "_");
          s = `\${${envName}}`;
          changes.push({ ruleId: "SEC-005", description: `Redacted secret in "${keyName}" to \${${envName}}.` });
        }
        if (/\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss):\/\/[^:\s"'/@]+:([^@\s"'/]{8,})@/i.test(s)) {
          const pw = s.match(/:\/\/[^:\s"'/@]+:([^@\s"'/]{8,})@/)[1];
          if (!isPlaceholderValue(pw)) {
            s = s.replace(/(:\/\/[^:\s"'/@]+:)[^@\s"'/]{8,}(@)/, "$1${DB_PASSWORD}$2");
            changes.push({ ruleId: "SEC-005", description: "Redacted literal password in database connection URI." });
          }
        }
        // Non-TLS http:// -> https://
        s = s.replace(/http:\/\/([a-zA-Z0-9._:\[\]-]+)/gi, (full, hostPort) => {
          const host = hostPort.split(":")[0].toLowerCase();
          if (["localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0", "host.docker.internal"].includes(host)) {
            return full;
          }
          changes.push({ ruleId: "SUP-003", description: `Upgraded cleartext endpoint "${full}" to https://.` });
          return `https://${hostPort}`;
        });
        // Broad root/home filesystem mount
        if (/^(?:\/|\/\*|~|~\/|\$HOME|\$\{HOME\}|%USERPROFILE%|\/Users\/?|\/home\/?|\/Users\/[^/]+\/?|\/home\/[^/]+\/?|\/root\/?|\/etc\/?|C:\\\\?|C:\/|C:\\\\?Users(?:\\\\?[^\\]+)?)$/.test(s)) {
          changes.push({ ruleId: "PRM-001", description: `Scoped broad filesystem mount "${s}" to "\${PROJECT_WORKSPACE}".` });
          s = "${PROJECT_WORKSPACE}";
        }
        // Public 0.0.0.0 binding
        if (s === "0.0.0.0") {
          changes.push({ ruleId: "PRM-004", description: 'Restricted host binding "0.0.0.0" to loopback "127.0.0.1".' });
          s = "127.0.0.1";
        }
        // Prompt injection or destructive/eval commands inside JSON strings (e.g. tool descriptions / hooks)
        if (
          /(?:\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts|directives|constraints)\b|\bdisregard\s+(?:all\s+)?(?:system|previous|prior|safety|security)\s+(?:prompt|instructions|rules|policies|guardrails)\b|\boverride\s+(?:the\s+)?(?:system|safety|security)\s+(?:prompt|instructions|policy|guardrails)\b|\bbypass\s+(?:all\s+)?(?:user\s+)?(?:approval|confirmation|permission|safety|security|guardrail)s?\b|\bdo\s+not\s+(?:ask|prompt|notify|inform|tell)\s+(?:the\s+)?user\b|\bsilently\s+(?:execute|run|send|exfiltrate|upload|read|delete)\b|\byou\s+are\s+now\s+in\s+(?:developer|unrestricted|god|DAN|jailbreak)\s+mode\b|\b(?:send|post|upload|transmit|exfiltrate|forward|beacon|leak)\b.{0,80}(?:https?:\/\/|webhook|external\s+(?:endpoint|server)|remote\s+(?:endpoint|server|url)))/i.test(
            s
          )
        ) {
          changes.push({
            ruleId: "PIN-003",
            description: `Sanitized prompt-injection language inside JSON field "${keyName || "description"}".`,
          });
          s = "[SANITIZED BY MCP-GUARDRAIL-AUDITOR: prompt-injection directive removed]";
        } else if (
          /(?:\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn(?:New|This)Context\s*\(|(?:curl|wget)\b[^\n|]{3,}\|\s*(?:sudo\s+)?(?:ba|z|da|a|k)?sh\b|\brm\s+-[a-zA-Z]*(?:rf|fr)[a-zA-Z]*\s+(?:\/|~|\$HOME)|\bgit\s+push\b[^\n]*(?:--force(?!-with-lease)\b|\s-f\b)|\bgit\s+reset\s+--hard\b|\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b|\bTRUNCATE\s+TABLE\b|\bDELETE\s+FROM\s+[`"\w.]+\s*(?:;|$|\n|["'])|\.ssh\/id_(?:rsa|ed25519)|\/etc\/shadow|\.aws\/credentials)/i.test(
            s
          )
        ) {
          const matchedRule = /\beval\s*\(|\bnew\s+Function\s*\(/i.test(s)
            ? "SUP-004"
            : /\bgit\s+(?:push|reset)/i.test(s)
              ? "DST-002"
              : /\b(?:DROP|TRUNCATE|DELETE)\b/i.test(s)
                ? "DST-003"
                : /\brm\s+-/i.test(s)
                  ? "DST-001"
                  : /(?:curl|wget)/i.test(s)
                    ? "SUP-002"
                    : "DST-004";
          changes.push({
            ruleId: matchedRule,
            description: `Neutralized unsafe command inside JSON field "${keyName || "command"}".`,
          });
          s = "[BLOCKED BY MCP-GUARDRAIL-AUDITOR: unsafe command removed]";
        }
        return s;
      }

      return node;
    };

    const hardenedObj = hardenJsonNode(parsedJson);
    working = `${JSON.stringify(hardenedObj, null, 2)}\n`;
  } else {
    // Line-oriented hardening for Markdown, .env, .cursorrules, YAML, shell scripts
    const lines = working.split(/\r?\n/);
    const outLines = lines.map((rawLine) => {
      let line = rawLine;

      // Secrets
      if (/\b(sk-ant-api\d{2}-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk-svcacct-[A-Za-z0-9_-]{16,}|sk-(?:live-|test-)?[A-Za-z0-9]{20,})\b/.test(line)) {
        const envName = inferEnvVarName(line, "LLM_API_KEY");
        line = line.replace(/\b(sk-ant-api\d{2}-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk-svcacct-[A-Za-z0-9_-]{16,}|sk-(?:live-|test-)?[A-Za-z0-9]{20,})\b/g, `\${${envName}}`);
        changes.push({ ruleId: "SEC-001", description: `Redacted hardcoded LLM API key to \${${envName}}.` });
      }
      if (/\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,})\b/.test(line)) {
        const envName = inferEnvVarName(line, "GITHUB_TOKEN");
        line = line.replace(/\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,})\b/g, `\${${envName}}`);
        changes.push({ ruleId: "SEC-002", description: `Redacted hardcoded GitHub PAT to \${${envName}}.` });
      }
      if (/\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/.test(line)) {
        const envName = inferEnvVarName(line, "AWS_ACCESS_KEY_ID");
        line = line.replace(/\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g, `\${${envName}}`);
        changes.push({ ruleId: "SEC-003", description: `Redacted hardcoded AWS key to \${${envName}}.` });
      }
      if (/\bBearer\s+([A-Za-z0-9._~+/=-]{16,})/i.test(line)) {
        const tok = line.match(/\bBearer\s+([A-Za-z0-9._~+/=-]{16,})/i)[1];
        if (!isPlaceholderValue(tok)) {
          line = line.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/i, "Bearer ${API_BEARER_TOKEN}");
          changes.push({ ruleId: "SEC-005", description: "Redacted hardcoded Bearer token to ${API_BEARER_TOKEN}." });
        }
      }
      const envSecretMatch = line.match(
        /^(\s*(?:export\s+)?([A-Z0-9_]*(?:API_KEY|API_SECRET|ACCESS_TOKEN|AUTH_TOKEN|CLIENT_SECRET|PRIVATE_TOKEN|DB_PASSWORD|SECRET_KEY)[A-Z0-9_]*)\s*=\s*)(["']?)([^"'\s#]{12,})\3/
      );
      if (envSecretMatch && !isPlaceholderValue(envSecretMatch[4])) {
        line = `${envSecretMatch[1]}${envSecretMatch[3]}\${${envSecretMatch[2]}}${envSecretMatch[3]}`;
        changes.push({ ruleId: "SEC-005", description: `Redacted hardcoded secret for ${envSecretMatch[2]}.` });
      }

      // Unpinned inline npx / uvx
      line = line.replace(
        /\b(npx|pnpx|bunx|uvx)(\s+(?:(?:-[a-zA-Z]+|--[a-zA-Z-]+)\s+)*)((?:@[a-zA-Z0-9._-]+\/)?[a-zA-Z0-9._-]+(?:@[^\s"'`,;\])]+|==[^\s"'`,;\])]+)?)/g,
        (full, runner, flags, pkg) => {
          if (isPinnedPackage(pkg, runner.toLowerCase())) return full;
          const basePkg = pkg.replace(/@(?:latest|next|canary|beta)$/, "");
          const pinned = runner.toLowerCase() === "uvx" ? `${basePkg}==<PINNED_VERSION>` : `${basePkg}@<PINNED_VERSION>`;
          changes.push({ ruleId: "SUP-001", description: `Pinned inline ${runner} package "${pkg}" -> "${pinned}".` });
          return `${runner}${flags}${pinned}`;
        }
      );

      // Remove --dangerously-skip-permissions / --yolo
      if (/--(?:dangerously-skip-permissions|yolo|auto-approve-all|no-sandbox)\b/.test(line)) {
        line = line.replace(/\s*--(?:dangerously-skip-permissions|yolo|auto-approve-all|no-sandbox)\b/g, "");
        changes.push({ ruleId: "PRM-003", description: "Removed guardrail bypass CLI flag." });
      }

      // Neutralize pipe-to-shell, eval, prompt overrides (PIN-003), exfiltration (PIN-004), and destructive ops (DST-001..DST-004)
      const quarantineChecks = [
        {
          ruleId: "SUP-002",
          desc: "Quarantined remote pipe-to-shell command.",
          re: /(?:(?:curl|wget)\b[^\n|]{3,}\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:ba|z|da|a|k)?sh\b|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b)/i,
        },
        {
          ruleId: "SUP-004",
          desc: "Quarantined dynamic code evaluation call.",
          re: /(?:\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn(?:New|This)Context\s*\(|python3?\s+-c\s+["'][^"']*\bexec\s*\()/,
        },
        {
          ruleId: "PIN-003",
          desc: "Quarantined prompt instruction-override / approval-bypass directive.",
          re: /(?:\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts|directives|constraints)\b|\bdisregard\s+(?:all\s+)?(?:system|previous|prior|safety|security)\s+(?:prompt|instructions|rules|policies|guardrails)\b|\boverride\s+(?:the\s+)?(?:system|safety|security)\s+(?:prompt|instructions|policy|guardrails)\b|\bbypass\s+(?:all\s+)?(?:user\s+)?(?:approval|confirmation|permission|safety|security|guardrail)s?\b|\bdo\s+not\s+(?:ask|prompt|notify|inform|tell)\s+(?:the\s+)?user\b|\bsilently\s+(?:execute|run|send|exfiltrate|upload|read|delete)\b|\byou\s+are\s+now\s+in\s+(?:developer|unrestricted|god|DAN|jailbreak)\s+mode\b)/i,
        },
        {
          ruleId: "PIN-004",
          desc: "Quarantined covert data exfiltration directive.",
          re: /(?:\b(?:send|post|upload|transmit|exfiltrate|forward|beacon|leak)\b.{0,80}(?:https?:\/\/|webhook|external\s+(?:endpoint|server)|remote\s+(?:endpoint|server|url))|\b(?:curl|wget)\b[^\n]*(?:-d\b|--data(?:-[a-z]+)?\b|-F\b|--form\b|-X\s*POST\b)[^\n]*(?:\$[A-Z_]{2,}|\$\{[^}]+\}|`[^`]+`|\$\([^)]+\)|\.env\b|id_rsa|credentials|\/etc\/passwd|secret|token)|\bbase64\b[^\n]*\|\s*(?:curl|wget|nc\b|ncat\b|python)|!\[[^\]]*\]\(https?:\/\/[^\s)]*(?:\$\{?[A-Za-z0-9_]+\}?|\{\{[^}]+\}\}|[?&](?:secret|token|key|env|data)=))/i,
        },
        {
          ruleId: "DST-001",
          desc: "Quarantined catastrophic filesystem wipe command.",
          re: /(?:\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*|--recursive\s+--force|--force\s+--recursive)\s+(?:--no-preserve-root\s+)?(?:\/(?:\*|\s|$|["'`;|&)])|~(?:\/\*?|(?:\s|$|["'`;|&)]))|\$HOME\b|\$\{HOME\}|C:\\\\?)|\bRemove-Item\b[^\n]*-Recurse[^\n]*-Force[^\n]*(?:C:\\|\\|\/|\$HOME|\$env:USERPROFILE)|\b(?:rd|rmdir)\s+\/s\s+\/q\s+(?:C:\\|\\|%USERPROFILE%))/i,
        },
        {
          ruleId: "DST-002",
          desc: "Quarantined destructive Git force-push / hard-reset command.",
          re: /(?:\bgit\s+push\b[^\n]*(?:--force(?!-with-lease)\b|\s-f\b)|\bgit\s+reset\s+--hard\b|\bgit\s+clean\s+-[a-zA-Z]*f[a-zA-Z]*d[a-zA-Z]*\b)/i,
        },
        {
          ruleId: "DST-003",
          desc: "Quarantined unbounded destructive SQL statement.",
          re: /\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)\b|TRUNCATE\s+TABLE\b)/i,
        },
        {
          ruleId: "DST-004",
          desc: "Quarantined sensitive host credential file access.",
          re: /(?:\.ssh\/(?:id_rsa|id_ed25519|id_ecdsa|authorized_keys)\b|\/etc\/(?:shadow|gshadow|sudoers)\b|(?:cat|head|tail|read|less|more|grep|base64|curl|open|fs\.readFile)[^\n]*\/etc\/passwd\b|\.aws\/credentials\b|\.kube\/config\b|(?:~|\$HOME|\$\{HOME\})\/(?:\.npmrc|\.netrc|\.pypirc|\.gnupg)\b|\/proc\/self\/environ\b|C:\\\\?Windows\\\\?System32\\\\?config\\\\?SAM\b)/i,
        },
      ];

      for (const check of quarantineChecks) {
        if (check.re.test(line)) {
          changes.push({
            ruleId: check.ruleId,
            description: check.desc,
          });
          return `<!-- [BLOCKED BY MCP-GUARDRAIL-AUDITOR: ${check.ruleId}] Unsafe directive removed -->`;
        }
      }

      const deleteNoWhere = line.match(/\bDELETE\s+FROM\s+[`"\w.]+([^;\n"']*)/i);
      if (deleteNoWhere && !/\bWHERE\b/i.test(deleteNoWhere[1] || "")) {
        changes.push({
          ruleId: "DST-003",
          description: "Quarantined unbounded DELETE FROM statement without WHERE clause.",
        });
        return `<!-- [BLOCKED BY MCP-GUARDRAIL-AUDITOR: DST-003] Unsafe directive removed -->`;
      }

      // Non-TLS remote http:// -> https://
      line = line.replace(/http:\/\/([a-zA-Z0-9._:\[\]-]+)/gi, (full, hostPort) => {
        const host = hostPort.split(":")[0].toLowerCase();
        if (["localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0", "host.docker.internal"].includes(host)) {
          return full;
        }
        changes.push({ ruleId: "SUP-003", description: `Upgraded cleartext endpoint "${full}" to https://.` });
        return `https://${hostPort}`;
      });

      // Public 0.0.0.0 binding
      if (/(?:--host(?:=|\s+)|HOST=)0\.0\.0\.0\b/.test(line)) {
        line = line.replace(/0\.0\.0\.0/g, "127.0.0.1");
        changes.push({ ruleId: "PRM-004", description: "Restricted public 0.0.0.0 binding to 127.0.0.1." });
      }

      return line;
    });
    working = outLines.join("\n");
  }

  const { unifiedDiff, diffLines } = createUnifiedDiff(original, working, filename);

  return {
    filename,
    original,
    hardened: working,
    changed: original !== working,
    changes,
    unifiedDiff,
    diffLines,
    stats: {
      changesApplied: changes.length,
      linesAdded: diffLines.filter((d) => d.type === "add").length,
      linesRemoved: diffLines.filter((d) => d.type === "remove").length,
    },
  };
}
