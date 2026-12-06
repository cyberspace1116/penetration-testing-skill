#!/usr/bin/env python3
"""Deterministic CVSS v3.1 Base Score Calculator.

Implements the official FIRST.org CVSS v3.1 specification using exact integer
scaling in Roundup to avoid IEEE 754 floating-point drift.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import asdict, dataclass

AV_WEIGHTS: dict[str, float] = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC_WEIGHTS: dict[str, float] = {"L": 0.77, "H": 0.44}
PR_WEIGHTS_UNCHANGED: dict[str, float] = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_WEIGHTS_CHANGED: dict[str, float] = {"N": 0.85, "L": 0.68, "H": 0.50}
UI_WEIGHTS: dict[str, float] = {"N": 0.85, "R": 0.62}
CIA_WEIGHTS: dict[str, float] = {"N": 0.00, "L": 0.22, "H": 0.56}
VALID_SCOPE: set[str] = {"U", "C"}
REQUIRED_ORDER: tuple[str, ...] = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


@dataclass(frozen=True)
class CvssResult:
    """Computed CVSS v3.1 base score result."""

    vector: str
    base_score: float
    severity: str
    impact_score: float
    exploitability_score: float


def roundup(value: float) -> float:
    """FIRST.org CVSS v3.1 Roundup function (smallest multiple of 0.1 >= value)."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def severity_rating(score: float) -> str:
    """Map CVSS v3.1 base score to qualitative severity label."""
    if score == 0.0:
        return "NONE"
    if score <= 3.9:
        return "LOW"
    if score <= 6.9:
        return "MEDIUM"
    if score <= 8.9:
        return "HIGH"
    return "CRITICAL"


def parse_vector(vector: str) -> dict[str, str]:
    """Parse and validate a CVSS:3.1 base vector string."""
    raw = vector.strip()
    parts = raw.split("/")
    if not parts or parts[0] != "CVSS:3.1":
        raise ValueError("Vector must start with 'CVSS:3.1/'")

    metrics: dict[str, str] = {}
    for item in parts[1:]:
        if ":" not in item:
            raise ValueError(f"Invalid metric token: '{item}'")
        key, val = item.split(":", 1)
        if key in metrics:
            raise ValueError(f"Duplicate metric '{key}' in vector")
        metrics[key] = val

    missing = [k for k in REQUIRED_ORDER if k not in metrics]
    if missing:
        raise ValueError(f"Missing required CVSS v3.1 metrics: {', '.join(missing)}")

    validators: dict[str, set[str]] = {
        "AV": set(AV_WEIGHTS),
        "AC": set(AC_WEIGHTS),
        "PR": set(PR_WEIGHTS_UNCHANGED),
        "UI": set(UI_WEIGHTS),
        "S": VALID_SCOPE,
        "C": set(CIA_WEIGHTS),
        "I": set(CIA_WEIGHTS),
        "A": set(CIA_WEIGHTS),
    }
    for key, allowed in validators.items():
        if metrics[key] not in allowed:
            raise ValueError(f"Invalid value '{metrics[key]}' for metric '{key}'")

    return metrics


def calculate_cvss31(vector: str) -> CvssResult:
    """Calculate the CVSS v3.1 base score, impact, exploitability, and severity."""
    m = parse_vector(vector)
    scope_changed = m["S"] == "C"

    av = AV_WEIGHTS[m["AV"]]
    ac = AC_WEIGHTS[m["AC"]]
    pr = (PR_WEIGHTS_CHANGED if scope_changed else PR_WEIGHTS_UNCHANGED)[m["PR"]]
    ui = UI_WEIGHTS[m["UI"]]
    c = CIA_WEIGHTS[m["C"]]
    i = CIA_WEIGHTS[m["I"]]
    a = CIA_WEIGHTS[m["A"]]

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        base_score = 0.0
    elif scope_changed:
        base_score = roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        base_score = roundup(min(impact + exploitability, 10.0))

    normalized_vector = "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in REQUIRED_ORDER)
    return CvssResult(
        vector=normalized_vector,
        base_score=base_score,
        severity=severity_rating(base_score),
        impact_score=round(max(impact, 0.0), 2),
        exploitability_score=round(exploitability, 2),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic CVSS v3.1 Base Score Calculator"
    )
    parser.add_argument(
        "vector",
        help="CVSS v3.1 vector string (e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)",
    )
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args(argv)

    try:
        result = calculate_cvss31(args.vector)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(asdict(result), indent=2))
    else:
        print(f"Vector:         {result.vector}")
        print(f"Base Score:     {result.base_score:.1f} ({result.severity})")
        print(f"Impact:         {result.impact_score:.2f}")
        print(f"Exploitability: {result.exploitability_score:.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
