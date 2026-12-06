# Security Policy

## Reporting a Vulnerability

If you discover a security flaw in `penetration-testing-skill` (for example, an unredacted secret pattern, unsafe URL handling, or false-negative bypass in `recon_audit.py` or `cvss_calc.py`):

1. **Do not open a public GitHub issue with sensitive details or live credentials.**
2. Use GitHub's **Private Vulnerability Reporting** ("Security" tab -> "Report a vulnerability") or contact the maintainer directly.
3. Include minimal reproduction steps and a suggested fix if possible.

## Scope & Ethics

This project provides **defensive, non-destructive auditing tools** for authorized security reviews only. Pull requests adding destructive exploit payloads, DoS tools, or credential-exfiltration utilities will be rejected.
