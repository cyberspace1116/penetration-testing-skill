"""Integrity tests ensuring SKILL.md, plugin manifests, and IDE adapters stay valid."""
from __future__ import annotations

import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = REPO_ROOT / "skills" / "penetration-testing"


def test_required_skill_files_exist() -> None:
    expected = [
        SKILL_DIR / "SKILL.md",
        SKILL_DIR / "references" / "owasp-wstg-checklist.md",
        SKILL_DIR / "references" / "api-security-checklist.md",
        SKILL_DIR / "references" / "ai-agent-security-checklist.md",
        SKILL_DIR / "assets" / "templates" / "penetration-test-report.md",
        SKILL_DIR / "scripts" / "cvss_calc.py",
        SKILL_DIR / "scripts" / "recon_audit.py",
        SKILL_DIR / "scripts" / "pentest_probe.py",
    ]
    for path in expected:
        assert path.is_file(), f"Missing expected skill file: {path}"


def test_skill_markdown_links_resolve() -> None:
    text = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
    links = re.findall(r"\[[^\]]+\]\(([^)]+)\)", text)
    assert links, "SKILL.md should link to its bundled references and templates"
    for target in links:
        if target.startswith(("http://", "https://", "#")):
            continue
        resolved = SKILL_DIR / target
        assert resolved.exists(), f"Broken relative link in SKILL.md: {target}"


def test_skill_has_valid_frontmatter() -> None:
    text = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
    assert text.startswith("---\n")
    assert "\nname: penetration-testing\n" in text
    assert "\nlicense: MIT\n" in text


def test_claude_plugin_manifests_valid() -> None:
    plugin_data = json.loads(
        (REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")
    )
    assert plugin_data["name"] == "penetration-testing"
    for skill_rel in plugin_data["skills"]:
        assert (REPO_ROOT / skill_rel / "SKILL.md").is_file()

    market_data = json.loads(
        (REPO_ROOT / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8")
    )
    assert any(p["name"] == "penetration-testing" for p in market_data["plugins"])


def test_ide_adapters_exist_and_reference_skill() -> None:
    adapters = [
        REPO_ROOT / "adapters" / "AGENTS.md",
        REPO_ROOT / "adapters" / "cursor" / "penetration-testing.mdc",
        REPO_ROOT / "adapters" / "windsurf" / "penetration-testing.md",
        REPO_ROOT / "adapters" / "copilot" / "penetration-testing.instructions.md",
    ]
    for path in adapters:
        assert path.is_file(), f"Missing IDE adapter: {path}"
        content = path.read_text(encoding="utf-8")
        assert "SKILL.md" in content
        assert "recon_audit.py" in content

    assert (REPO_ROOT / "assets" / "banner.svg").is_file()
