<div align="center">

<img src="assets/banner.svg" alt="Penetration Testing Agent Skill" width="100%" />

<br /><br />

# penetration-testing-skill

**Authorized penetration testing playbook, static secret redaction, passive HTTP audit, and non-destructive active DAST probes for AI coding agents.**

[![CI](https://github.com/cyberspace1116/penetration-testing-skill/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberspace1116/penetration-testing-skill/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/downloads/)

[Quickstart](#quickstart) · [CLI Scanners](#cli-scanners) · [IDE Support](#ide--agent-support) · [Checklists](#checklists--standards) · [Security Policy](SECURITY.md)

</div>

---

## Design Principles

Most AI security prompts have three practical flaws: they echo raw credentials straight back into the model's context window, guess CVSS severity scores instead of calculating them, or depend on heavy Kali Linux toolchains.

This skill separates deterministic analysis from LLM reasoning:

1. **Redact before context:** `recon_audit.py` scans locally and masks matched secrets (`AKIA****MPLE`) before printing findings, keeping raw credentials out of chat transcripts and telemetry.
2. **Deterministic CVSS v3.1:** `cvss_calc.py` implements the FIRST.org CVSS v3.1 Roundup specification so severity scores are computed mathematically, not estimated.
3. **Zero runtime dependencies:** Every script uses the Python 3.10+ standard library only and runs identically on Windows, macOS, and Linux.
4. **Evidence over speculation:** `SKILL.md` enforces source-to-sink code traces or benign non-destructive PoCs before any finding can be marked confirmed.

---

## CLI Scanners

### 1. Static Repository & Secret Scan (`recon_audit.py repo`)

Detects leaked API keys (AWS, OpenAI/Anthropic, Google/Gemini, GitHub, Stripe, DB URIs, `NEXT_PUBLIC_*`/`VITE_*` client exposures, high-entropy assignments), sensitive files (`.env`, `.pem`, `.key`), and dangerous code sinks (`shell=True`, raw SQL/NoSQL, SSRF, `jwt.decode` verification bypass, path traversal, `eval`, `pickle`/`yaml.load`, DOM XSS, TLS `verify=False`, weak hashes).

```bash
python skills/penetration-testing/scripts/recon_audit.py repo ./target-project
```

```markdown
# Recon Audit Summary — `./target-project`

**Findings:** 4 (Critical: 1, High: 2, Medium: 1, Low: 0, Info: 0)

| Severity | Rule | CWE | Location | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| CRITICAL | `SEC-AWS-KEY` | CWE-798 | `src/config.py:12` | `AKIA****MPLE` |
| HIGH | `SEC-PUBLIC-ENV-SECRET` | CWE-200 | `.env.local:4` | `NEXT_PUBLIC_STRIPE_SECRET` |
| HIGH | `SINK-SQL-RAW` | CWE-89 | `src/db.py:48` | `cursor.execute(f"SELECT * FROM users WHERE id = {uid}")` |
| MEDIUM | `FILE-SENSITIVE` | CWE-200 | `.env` | `File '.env' exists in workspace (verify .gitignore & git history)` |
```

### 2. Passive HTTP Header, Cookie & CORS Audit (`recon_audit.py http`)

Performs strictly read-only `GET`/`HEAD` requests to check missing security headers (`HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), exposed technology banners, cookie flags (`HttpOnly`, `Secure`, `SameSite`), arbitrary `Origin` CORS reflection with credentials, and public `/.env` or `/.git/HEAD` exposure.

```bash
python skills/penetration-testing/scripts/recon_audit.py http https://staging.example.com --check-cors --check-metafiles
```

### 3. Non-Destructive Active Probes (`pentest_probe.py`)

Verifies real exploitability safely on local or explicitly `--authorized` targets (blocks non-local probing unless `--authorized` is passed):

```bash
# Inspect JWT claims and test whether an endpoint accepts forged alg=none tokens
python skills/penetration-testing/scripts/pentest_probe.py jwt <TOKEN> --url http://localhost:8000/api/me

# Test missing auth, cross-tenant BOLA/IDOR, and HTTP TRACE
python skills/penetration-testing/scripts/pentest_probe.py auth http://localhost:8000/api/orders/101 --token-a <TOK_A> --url-other http://localhost:8000/api/orders/102

# Check exposed OpenAPI/Swagger/Actuator docs, GraphQL introspection, and Open Redirects
python skills/penetration-testing/scripts/pentest_probe.py surface https://staging.example.com --authorized
```

### 4. Deterministic CVSS v3.1 Calculator (`cvss_calc.py`)

```bash
python skills/penetration-testing/scripts/cvss_calc.py "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
```

```text
Vector:         CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
Base Score:     7.5 (HIGH)
Impact:         3.60
Exploitability: 3.89
```

Append `--json` to any command above for machine-readable CI output.

---

## Quickstart

### Via `skills` CLI (30+ Coding Agents)

```bash
npx skills add https://github.com/cyberspace1116/penetration-testing-skill --skill penetration-testing
```

### Via Claude Code Plugin Marketplace

```text
/plugin marketplace add cyberspace1116/penetration-testing-skill
/plugin install penetration-testing@penetration-testing-marketplace
```

### Via Cross-IDE Installer

<details>
<summary><b>Windows (PowerShell)</b></summary>

```powershell
git clone https://github.com/cyberspace1116/penetration-testing-skill.git
cd penetration-testing-skill

# Auto-detect installed AI IDEs and install globally
powershell -ExecutionPolicy Bypass -File .\install.ps1

# Force-install globally across all 9 supported IDE directories
powershell -ExecutionPolicy Bypass -File .\install.ps1 -All

# Install skill + IDE rules into a specific project repository
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Project C:\path\to\project
```

</details>

<details>
<summary><b>macOS / Linux (Bash)</b></summary>

```bash
git clone https://github.com/cyberspace1116/penetration-testing-skill.git
cd penetration-testing-skill
chmod +x install.sh

./install.sh                         # Auto-detect installed IDEs
./install.sh --all                   # Force-install globally across all IDEs
./install.sh --project /path/to/repo # Install skill + IDE rules into a repo
```

</details>

---

## IDE & Agent Support

| Client | Mechanism | Target Path |
| :--- | :--- | :--- |
| **Antigravity** | Native `SKILL.md` | `~/.gemini/config/skills/penetration-testing` |
| **Claude Code** | `SKILL.md` + `.claude-plugin` | `~/.claude/skills/penetration-testing` |
| **Cursor** | Global skill + `.mdc` rule | `~/.cursor/skills/`, `.cursor/rules/penetration-testing.mdc` |
| **Windsurf** | Global skill + Windsurf rule | `~/.codeium/windsurf/skills/`, `.windsurf/rules/penetration-testing.md` |
| **GitHub Copilot** | Custom instructions | `.github/instructions/penetration-testing.instructions.md` |
| **Codex CLI / OpenCode / Gemini CLI** | Open Agent Skills + `AGENTS.md` | `~/.codex/skills/`, `~/.agents/skills/` |
| **Cline / Roo Code / Zed / Trae** | Rules + `AGENTS.md` | `.clinerules/`, `.roo/rules/`, `AGENTS.md` |

---

## Checklists & Standards

- [SKILL.md](skills/penetration-testing/SKILL.md): 7-phase assessment lifecycle (Scoping, STRIDE Threat Modeling, Audit Playbooks, Non-Destructive PoC, CVSS v3.1, Patch + Regression Test, Retesting).
- [OWASP WSTG v4.2 Checklist](skills/penetration-testing/references/owasp-wstg-checklist.md): Covers `WSTG-INFO` through `WSTG-APIT`, including Next.js/SSR leaks, TOCTOU race conditions, and WebSockets.
- [OWASP API Top 10 (2023)](skills/penetration-testing/references/api-security-checklist.md): BOLA/IDOR, BFLA, mass assignment, SSRF, and webhook HMAC verification.
- [AI & MCP Security Checklist](skills/penetration-testing/references/ai-agent-security-checklist.md): OWASP LLM Top 10, indirect prompt injection, MCP tool poisoning, excessive agency, and credential leakage.
- [Report Template](skills/penetration-testing/assets/templates/penetration-test-report.md): Executive summary, technical findings, PoCs, patch diffs, and retest matrix.

---

## Repository Layout

```text
penetration-testing-skill/
├── .claude-plugin/          # Claude Code plugin & marketplace manifests
├── adapters/                # Cursor (.mdc), Windsurf, Copilot, and AGENTS.md adapters
├── assets/                  # Project SVG architecture banner
├── skills/penetration-testing/
│   ├── SKILL.md             # Canonical skill instructions
│   ├── assets/templates/    # Markdown report template
│   ├── references/          # OWASP WSTG, API Top 10, and LLM/MCP checklists
│   └── scripts/             # Zero-dependency recon_audit.py, pentest_probe.py & cvss_calc.py
├── tests/                   # Automated pytest unit & integrity suites
├── install.ps1              # Windows multi-IDE installer
└── install.sh               # macOS/Linux multi-IDE installer
```

---

## Development & Tests

```bash
pip install pytest
pytest -v
```

Automated tests validate CVSS v3.1 math edge cases, secret redaction guarantees, SAST false-positive filtering, passive HTTP/CORS checks, active JWT/IDOR/Open-Redirect probes against a local mock server, plugin manifests, and markdown link integrity.

---

## Responsible Use

Intended strictly for authorized security assessments, code reviews, local development, and defensive testing. Obtain explicit written authorization before scanning systems you do not own. See [SECURITY.md](SECURITY.md) for vulnerability reporting and [LICENSE](LICENSE) (MIT).
