# Contributing to `penetration-testing-skill`

Thank you for helping improve this open-source security skill!

## Guidelines

1. **Ethical & Non-Destructive Only:** Never add exploit payloads designed for denial-of-service, destructive database writes, credential harvesting, or unauthorized access.
2. **Zero Runtime Dependencies:** Keep scripts under `skills/penetration-testing/scripts/` strictly Python 3.10+ standard library so users can run them anywhere without `pip install`.
3. **Always Redact Secrets:** Any secret detection output must mask raw credentials before printing or returning JSON.
4. **Keep Links & Tests Passing:** Every relative link inside `SKILL.md` is verified automatically by `tests/test_skill_integrity.py`.

## Development Setup

```bash
pip install pytest
pytest -v
```
