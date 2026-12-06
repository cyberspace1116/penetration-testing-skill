---
applyTo: "**"
---

# Penetration Testing & Security Audit Instructions (GitHub Copilot Adapter)

When asked to perform a security audit, penetration test, vulnerability assessment, or secret scan:

- Load and follow `.agents/skills/penetration-testing/SKILL.md` and its checklists in `references/` (`owasp-wstg-checklist.md`, `api-security-checklist.md`, `ai-agent-security-checklist.md`).
- Only audit authorized codebases or URLs; use non-destructive PoCs only; redact all discovered credentials before outputting; never report unverified suspicions as confirmed vulnerabilities.
- Use the zero-dependency Python scripts included in the skill:
  - `python .agents/skills/penetration-testing/scripts/recon_audit.py repo .`
  - `python .agents/skills/penetration-testing/scripts/recon_audit.py http <url> --check-cors --check-metafiles`
  - `python .agents/skills/penetration-testing/scripts/cvss_calc.py "<VECTOR>"`
- Provide exact patch code, a regression test, and format reports using `.agents/skills/penetration-testing/assets/templates/penetration-test-report.md`.
