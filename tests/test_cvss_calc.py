"""Tests for deterministic CVSS v3.1 calculator."""
from __future__ import annotations

import json

import pytest

from cvss_calc import calculate_cvss31, main, roundup


def test_roundup_edge_cases() -> None:
    assert roundup(4.0) == 4.0
    assert roundup(4.000001) == 4.0  # 10^-6 precision noise ignored per FIRST.org
    assert roundup(4.02) == 4.1
    assert roundup(6.4316) == 6.5


@pytest.mark.parametrize(
    ("vector", "expected_score", "expected_severity"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "HIGH"),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, "MEDIUM"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "MEDIUM"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "CRITICAL"),
        ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8, "LOW"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "NONE"),
    ],
)
def test_known_cvss_vectors(
    vector: str, expected_score: float, expected_severity: str
) -> None:
    result = calculate_cvss31(vector)
    assert result.base_score == expected_score
    assert result.severity == expected_severity


@pytest.mark.parametrize(
    "bad_vector",
    [
        "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CVSS:3.1/AV:N/AC:L/PR:N",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ],
)
def test_invalid_vectors_raise(bad_vector: str) -> None:
    with pytest.raises(ValueError):
        calculate_cvss31(bad_vector)


def test_cli_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["base_score"] == 7.5
    assert payload["severity"] == "HIGH"
