# Penetration Testing Agent Skill (`penetration-testing`)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0%20External-brightgreen.svg)](#cli-tools-usage)
[![CI](https://github.com/cyberspace1116/penetration-testing-skill/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberspace1116/penetration-testing-skill/actions/workflows/ci.yml)
[![OWASP](https://img.shields.io/badge/Standards-OWASP%20WSTG%20%7C%20API%20%7C%20LLM-red.svg)](#what-it-audits)

**Turn any AI coding agent into a zero-dependency ethical penetration tester — catches hardcoded secrets, dangerous sinks, CORS/header leaks, and AI/MCP agent risks *without* leaking raw keys into LLM context.**

Supports **every major AI IDE & CLI coding agent** out of the box via the Open Agent Skills standard (`SKILL.md`), Claude Plugin manifests, `AGENTS.md`, and dedicated IDE rule adapters.

---

## Supported AI IDEs & Agents

| AI IDE / Agent | Support Method | Install Target |
| :--- | :--- | :--- |
| **Antigravity** | Native `SKILL.md` | `~/.gemini/config/skills/penetration-testing` |
| **Claude Code** | Native `SKILL.md` + `.claude-plugin` | `~/.claude/skills/penetration-testing` or `/plugin marketplace add` |
| **Cursor** | Global Skill + `.mdc` Rule Adapter | `~/.cursor/skills/` + `.cursor/rules/penetration-testing.mdc` |
| **Windsurf** | Global Skill + Windsurf Rule Adapter | `~/.codeium/windsurf/skills/` + `.windsurf/rules/penetration-testing.md` |
| **GitHub Copilot (VS Code)** | `.instructions.md` Adapter | `.github/instructions/penetration-testing.instructions.md` |
| **OpenAI Codex CLI** | Universal `.agents/skills` + `AGENTS.md` | `~/.codex/skills/` & `~/.agents/skills/` |
| **Gemini CLI / OpenCode / Amp / Goose** | Universal `.agents/skills` + `AGENTS.md` | `~/.agents/skills/penetration-testing` |
| **Cline / Roo Code / Zed / Trae** | Rules + `AGENTS.md` Adapter | `.clinerules/`, `.roo/rules/`, `AGENTS.md` |

---

## Why This Exists (vs. Other Pentest Skills)

| Feature | Static Prompt Skills | Kali-Dependent Skills | `penetration-testing` v2.0 |
| :--- | :---: | :---: | :---: |
| **Zero external dependencies (Stdlib Python only)** | N/A | Requires Kali/200+ tools | **Yes (Win / Mac / Linux)** |
| **Auto-redacts secrets before AI reads output** | No | No | **Yes (`AKIA****MPLE`)** |
| **Deterministic CVSS v3.1 Calculator (FIRST.org spec)** | Agent guesses | Rarely | **Yes (`cvss_calc.py`)** |
| **AI / LLM & MCP Tool Poisoning Audit** | Rare | No | **Yes (OWASP LLM Top 10)** |
| **Verified with `pytest` CI** | No | Rare | **Yes (21 tests)** |

---

## Real CLI Output Demo

### 1. Static Repo & Secret Audit (Secrets Auto-Redacted)
```bash
$ python skills/penetration-testing/scripts/recon_audit.py repo ./my-app
```
```markdown
# Recon Audit Summary — `./my-app`

**Findings:** 4 (Critical: 1, High: 2, Medium: 1, Low: 0, Info: 0)

| Severity | Rule | CWE | Location | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| CRITICAL | `SEC-AWS-KEY` | CWE-798 | `src/config.py:12` | `AKIA****MPLE` |
| HIGH | `SEC-PUBLIC-ENV-SECRET` | CWE-200 | `.env.local:4` | `NEXT_PUBLIC_STRIPE_SECRET` |
| HIGH | `SINK-SQL-RAW` | CWE-89 | `src/db.py:48` | `cursor.execute(f"SELECT * FROM users WHERE id = {uid}")` |
| MEDIUM | `FILE-SENSITIVE` | CWE-200 | `.env` | `File '.env' exists in workspace (verify .gitignore & git history)` |
```

### 2. Deterministic CVSS v3.1 Calculator
```bash
$ python skills/penetration-testing/scripts/cvss_calc.py "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
```
```text
Vector:         CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
Base Score:     7.5 (HIGH)
Impact:         3.60
Exploitability: 3.89
```

---

## 10-Second Install

### Universal CLI (`skills.sh` — 30+ Agents)
```bash
npx skills add https://github.com/cyberspace1116/penetration-testing-skill --skill penetration-testing
```

### Claude Code Plugin Marketplace
```text
/plugin marketplace add cyberspace1116/penetration-testing-skill
/plugin install penetration-testing@penetration-testing-marketplace
```

### Windows (PowerShell — Multi-IDE Auto-Detect)
```powershell
git clone https://github.com/cyberspace1116/penetration-testing-skill.git
cd penetration-testing-skill

# Install globally to Antigravity, Claude Code, .agents, and any detected IDE
powershell -ExecutionPolicy Bypass -File .\install.ps1

# Force-install globally across ALL 9 IDE directories (Cursor, Windsurf, Codex, Roo, Cline, OpenCode, etc.)
powershell -ExecutionPolicy Bypass -File .\install.ps1 -All

# Install into a specific project (adds .agents/skills + Cursor/Windsurf/Copilot/Cline/Roo rules + AGENTS.md)
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Project C:\path\to\your-project
```

### macOS / Linux (Multi-IDE Auto-Detect)
```bash
git clone https://github.com/cyberspace1116/penetration-testing-skill.git
cd penetration-testing-skill
chmod +x install.sh

./install.sh                         # Auto-detect installed IDEs
./install.sh --all                   # Force-install globally for all IDEs
./install.sh --project /path/to/repo # Install adapters + skill into a project
```

---

## What It Audits

- **7-Phase Lifecycle:** Scoping & Recon -> STRIDE Threat Modeling -> Audit Playbooks -> Non-Destructive PoC -> CVSS v3.1 Impact -> Defense-in-Depth Patch + Regression Test -> Retesting & Report.
- **Whitebox Code Audit:** Hardcoded keys (AWS, OpenAI/Anthropic, Google/Gemini, GitHub, Stripe, DB URIs), high-entropy assignments, `NEXT_PUBLIC_*` / `VITE_*` leaks, SQL/NoSQL/CMDi sinks, `eval`/`pickle`/`yaml.load`, DOM XSS, TLS `verify=False`, weak hashes.
- **Passive HTTP Audit (`--check-cors --check-metafiles`):** HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, server tech banners, cookie flags (`HttpOnly`, `Secure`, `SameSite`), CORS origin reflection with credentials, and exposed `/.env` or `/.git/HEAD`.
- **Modern Web & API Playbooks:** IDOR/BOLA, BFLA, JWT `alg: none`, OAuth `state`/`redirect_uri`, SSRF (cloud metadata + DNS rebinding), Race Conditions (TOCTOU), File Uploads, and Webhook HMAC verification.
- **AI, LLM & MCP Agent Security:** Prompt injection, indirect retrieval injection, secret leakage into LLM context, MCP tool poisoning, excessive agency, and Denial of Wallet.

---

## CLI Tools Usage

```bash
# Static codebase & secret scan
python skills/penetration-testing/scripts/recon_audit.py repo /path/to/project [--json]

# Passive HTTP header, cookie, CORS & metafile scan
python skills/penetration-testing/scripts/recon_audit.py http https://staging.example.com --check-cors --check-metafiles [--json]

# Exact CVSS v3.1 base score calculation
python skills/penetration-testing/scripts/cvss_calc.py "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" [--json]
```

---

## Repository Structure

```text
penetration-testing-skill/
├── .claude-plugin/
│   ├── plugin.json
│   └── marketplace.json
├── adapters/
│   ├── AGENTS.md
│   ├── copilot/penetration-testing.instructions.md
│   ├── cursor/penetration-testing.mdc
│   └── windsurf/penetration-testing.md
├── skills/penetration-testing/
│   ├── SKILL.md
│   ├── assets/templates/penetration-test-report.md
│   ├── references/
│   │   ├── ai-agent-security-checklist.md
│   │   ├── api-security-checklist.md
│   │   └── owasp-wstg-checklist.md
│   └── scripts/
│       ├── cvss_calc.py
│       └── recon_audit.py
├── tests/
├── install.ps1
├── install.sh
├── SECURITY.md
├── CONTRIBUTING.md
└── LICENSE
```

---

## Running Tests

```bash
pip install pytest
pytest -v
```

---

## Responsible Use Disclaimer

This skill and its tools are strictly intended for **authorized security assessments, code reviews, local development testing, and defensive engineering**. Never scan or test systems without explicit authorization.

## License

[MIT](LICENSE)
