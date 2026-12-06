---
trigger: model_decision
description: Ethical penetration testing, whitebox secret/sink scanning, passive HTTP/CORS auditing, AI/MCP security, and CVSS v3.1 scoring.
---

# Penetration Testing & Security Audit Skill (Windsurf Adapter)

Activate this rule for authorized security reviews, penetration tests, secret leak scans, or OWASP audits:

1. Follow the full 7-phase lifecycle in `.agents/skills/penetration-testing/SKILL.md` (or `~/.codeium/windsurf/skills/penetration-testing/SKILL.md`).
2. Enforce strict secret redaction (`AKIA****MPLE`), non-destructive verification, and evidence-only reporting.
3. Run the zero-dependency Python tools:
   - Static repo audit: `python .agents/skills/penetration-testing/scripts/recon_audit.py repo .`
   - Passive HTTP audit: `python .agents/skills/penetration-testing/scripts/recon_audit.py http <url> --check-cors --check-metafiles`
   - Deterministic CVSS v3.1 score: `python .agents/skills/penetration-testing/scripts/cvss_calc.py "<VECTOR>"`
4. Include before/after remediation code and a security regression test for every confirmed finding.
