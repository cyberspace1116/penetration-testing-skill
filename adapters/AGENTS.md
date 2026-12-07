# Penetration Testing & Security Audit (`AGENTS.md` Universal Adapter)

> Compatible with OpenAI Codex CLI, Cline, Roo Code, OpenCode, Zed, Trae, Aider, Antigravity, and any `AGENTS.md`-aware AI IDE.

When performing any security review, penetration test, secret scan, or OWASP audit in this project:

1. **Primary Skill Guide:** Follow `.agents/skills/penetration-testing/SKILL.md`.
2. **Rules of Engagement:**
   - Authorized targets only; non-destructive PoCs only.
   - Always redact discovered secrets (`AKIA****MPLE`); never echo raw credentials.
   - Evidence-only reporting: trace `Source -> Validator -> Sink` or produce a benign PoC before marking any finding as confirmed.
3. **Bundled Zero-Dependency Scripts:**
   - Static repo scan: `python .agents/skills/penetration-testing/scripts/recon_audit.py repo .`
   - Passive HTTP/CORS scan: `python .agents/skills/penetration-testing/scripts/recon_audit.py http <url> --check-cors --check-metafiles`
   - Active non-destructive DAST probe: `python .agents/skills/penetration-testing/scripts/pentest_probe.py surface <url> --authorized`
   - CVSS v3.1 calculator: `python .agents/skills/penetration-testing/scripts/cvss_calc.py "<VECTOR>"`
4. **Checklists & Template:**
   - Web (`OWASP WSTG v4.2`): `.agents/skills/penetration-testing/references/owasp-wstg-checklist.md`
   - API (`OWASP API Top 10`): `.agents/skills/penetration-testing/references/api-security-checklist.md`
   - AI / LLM / MCP Agents: `.agents/skills/penetration-testing/references/ai-agent-security-checklist.md`
   - Report Template: `.agents/skills/penetration-testing/assets/templates/penetration-test-report.md`
