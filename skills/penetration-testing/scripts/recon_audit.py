#!/usr/bin/env python3
"""Zero-dependency static repository & passive HTTP security recon scanner.

Designed for authorized whitebox code audits and passive endpoint header checks:
- Redacts all discovered secrets before printing (never leaks raw keys into logs).
- Performs strictly non-destructive GET/HEAD/OPTIONS HTTP checks.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

SKIP_DIRS: set[str] = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    "dist",
    "build",
    ".pytest_cache",
    ".mypy_cache",
    "coverage",
}

SCAN_EXTENSIONS: set[str] = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".env",
    ".sh",
    ".ps1",
    ".sql",
    ".html",
    ".php",
    ".go",
    ".rb",
    ".java",
}

MAX_FILE_BYTES = 1_000_000
USER_AGENT = "PentestSkill-PassiveAudit/2.0"


@dataclass(frozen=True)
class Finding:
    """Single security finding produced by static or HTTP passive audit."""

    rule_id: str
    severity: str
    cwe: str
    title: str
    location: str
    line: int | None
    evidence: str
    recommendation: str


@dataclass(frozen=True)
class PatternRule:
    """Regex-based static detection rule."""

    rule_id: str
    severity: str
    cwe: str
    title: str
    pattern: re.Pattern[str]
    recommendation: str
    redact: bool = False
    code_only: bool = False


def redact_secret(value: str) -> str:
    """Mask secret tokens so raw credentials are never emitted in reports or logs."""
    cleaned = value.strip().strip("\"'`")
    if len(cleaned) <= 8:
        return "[REDACTED]"
    return f"{cleaned[:4]}****{cleaned[-4:]}"


def scrub_secrets(text: str) -> str:
    """Redact any secret patterns inside a generic code-sink evidence snippet."""
    scrubbed = text
    for rule in SECRET_RULES:
        if rule.redact:
            scrubbed = rule.pattern.sub(lambda m: redact_secret(m.group(0)), scrubbed)
    return scrubbed


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) for secret-assignment heuristics."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


SECRET_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        rule_id="SEC-AWS-KEY",
        severity="CRITICAL",
        cwe="CWE-798",
        title="Hardcoded AWS Access Key ID",
        pattern=re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
        recommendation="Move AWS credentials to IAM roles or environment secrets manager and rotate exposed key.",
        redact=True,
    ),
    PatternRule(
        rule_id="SEC-PRIVATE-KEY",
        severity="CRITICAL",
        cwe="CWE-798",
        title="Hardcoded Private Key Material",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        recommendation="Remove private keys from repository history and store in a secrets manager.",
        redact=True,
    ),
    PatternRule(
        rule_id="SEC-OPENAI-KEY",
        severity="CRITICAL",
        cwe="CWE-798",
        title="Hardcoded OpenAI / Anthropic / API Bearer Key",
        pattern=re.compile(r"\b(sk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_\-]{20,})\b"),
        recommendation="Load LLM API keys from server-side environment variables and rotate immediately.",
        redact=True,
    ),
    PatternRule(
        rule_id="SEC-GOOGLE-API-KEY",
        severity="HIGH",
        cwe="CWE-798",
        title="Hardcoded Google / Gemini API Key",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        recommendation="Move Google API keys out of source code and apply HTTP referrer/API restrictions.",
        redact=True,
    ),
    PatternRule(
        rule_id="SEC-GITHUB-TOKEN",
        severity="CRITICAL",
        cwe="CWE-798",
        title="Hardcoded GitHub Personal Access Token",
        pattern=re.compile(r"\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b"),
        recommendation="Revoke the exposed GitHub token and use short-lived OIDC/GitHub App tokens.",
        redact=True,
    ),
    PatternRule(
        rule_id="SEC-STRIPE-LIVE",
        severity="CRITICAL",
        cwe="CWE-798",
        title="Hardcoded Stripe Live Secret Key",
        pattern=re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b"),
        recommendation="Rotate Stripe live key and store exclusively in server-side secret configuration.",
        redact=True,
    ),
    PatternRule(
        rule_id="SEC-DB-URI-CREDS",
        severity="HIGH",
        cwe="CWE-798",
        title="Database Connection URI with Embedded Password",
        pattern=re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:[^@\s]{4,}@[^\s\"']+"
        ),
        recommendation="Inject database credentials via environment variables rather than committing URIs.",
        redact=True,
    ),
    PatternRule(
        rule_id="SEC-HTTP-URI-CREDS",
        severity="HIGH",
        cwe="CWE-798",
        title="HTTP/AMQP URI with Embedded Credentials",
        pattern=re.compile(
            r"\b(?:https?|amqp)://[^:\s/]+:[^@\s]{4,}@[^\s\"']+"
        ),
        recommendation="Pass credentials via Authorization headers or environment variables instead of inline URLs.",
        redact=True,
    ),
    PatternRule(
        rule_id="SEC-PUBLIC-ENV-SECRET",
        severity="HIGH",
        cwe="CWE-200",
        title="Sensitive Secret Name Exposed via Client-Bundled Env Prefix",
        pattern=re.compile(
            r"\b(?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|API_KEY|AUTH_TOKEN|PASSWORD)\b"
        ),
        recommendation="Never expose secrets with NEXT_PUBLIC_/VITE_ prefixes; move sensitive calls to server routes.",
        redact=False,
    ),
)

SINK_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        rule_id="SINK-CMD-SHELL",
        severity="HIGH",
        cwe="CWE-78",
        title="Potential OS Command Injection Sink (shell execution)",
        pattern=re.compile(
            r"(?:subprocess\.(?:run|Popen|call|check_output)\([^)]*shell\s*=\s*True|os\.system\(|child_process\.(?:exec|execSync)\()"
        ),
        recommendation="Use parameterized argument lists (shell=False, execFile/spawn with array args) and strict allowlists.",
        code_only=True,
    ),
    PatternRule(
        rule_id="SINK-EVAL",
        severity="HIGH",
        cwe="CWE-94",
        title="Dynamic Code Execution Sink (eval / new Function)",
        pattern=re.compile(r"\b(?:eval|new Function)\s*\("),
        recommendation="Replace eval/Function with safe parsers (json.loads / JSON.parse) or structured dispatch tables.",
        code_only=True,
    ),
    PatternRule(
        rule_id="SINK-DESERIALIZE",
        severity="HIGH",
        cwe="CWE-502",
        title="Unsafe Deserialization Sink (pickle.loads / yaml.load)",
        pattern=re.compile(r"\b(?:pickle\.loads?\(|yaml\.load\((?!.*SafeLoader))"),
        recommendation="Use JSON or yaml.safe_load() instead of pickle or unrestricted yaml.load().",
        code_only=True,
    ),
    PatternRule(
        rule_id="SINK-DOM-XSS",
        severity="MEDIUM",
        cwe="CWE-79",
        title="Potential DOM XSS Sink (dangerouslySetInnerHTML / innerHTML / document.write)",
        pattern=re.compile(r"(?:dangerouslySetInnerHTML\s*[=:]|\.innerHTML\s*=|document\.write\s*\()"),
        recommendation="Render escaped JSX/textContent or sanitize HTML strictly with DOMPurify before insertion.",
        code_only=True,
    ),
    PatternRule(
        rule_id="SINK-SQL-RAW",
        severity="HIGH",
        cwe="CWE-89",
        title="Potential Unparameterized SQL Query Construction",
        pattern=re.compile(
            r"(?:\$queryRawUnsafe\(|\.execute\(\s*f[\"']|\.execute\([^)]*\+\s*[A-Za-z_]|knex\.raw\([^)]*\$\{)"
        ),
        recommendation="Use bound parameterized queries ($queryRaw tagged template or cursor.execute(sql, params)).",
        code_only=True,
    ),
    PatternRule(
        rule_id="SINK-NOSQL-RAW",
        severity="HIGH",
        cwe="CWE-943",
        title="Potential NoSQL Injection Sink (unvalidated request object or $where)",
        pattern=re.compile(
            r"(?:\.(?:find|findOne|findOneAndUpdate|updateOne|deleteOne)\(\s*(?:req\.body|request\.(?:json|data|form))|\$where\s*:)"
        ),
        recommendation="Validate and allowlist query fields with Zod/Pydantic and sanitize MongoDB operator keys ($ne, $gt, $where).",
        code_only=True,
    ),
    PatternRule(
        rule_id="SINK-SSRF",
        severity="HIGH",
        cwe="CWE-918",
        title="Potential SSRF Sink (request input passed directly to HTTP client)",
        pattern=re.compile(
            r"(?:requests\.(?:get|post|put|request)|httpx\.(?:get|post)|fetch|axios\.(?:get|post))\(\s*(?:req\.(?:query|body|params)|request\.(?:args|form|json|GET|POST))"
        ),
        recommendation="Validate destination against an allowlist of hosts/schemes and block private/loopback/metadata IPs after DNS resolution.",
        code_only=True,
    ),
    PatternRule(
        rule_id="SINK-JWT-WEAK",
        severity="CRITICAL",
        cwe="CWE-347",
        title="JWT Signature Verification Disabled or 'none' Algorithm Allowed",
        pattern=re.compile(
            r"(?:[\"']verify_signature[\"']\s*:\s*False|verify_signature\s*=\s*False|algorithms\s*=\s*\[[^\]]*[\"']none[\"']|jwt\.decode\([^)]*verify\s*=\s*False)"
        ),
        recommendation="Enforce strict signature verification and specify an explicit asymmetric/HMAC algorithm allowlist (never 'none').",
        code_only=True,
    ),
    PatternRule(
        rule_id="SINK-PATH-TRAVERSAL",
        severity="HIGH",
        cwe="CWE-22",
        title="Potential Path Traversal Sink (request input in file path operation)",
        pattern=re.compile(
            r"(?:os\.path\.join|path\.join|send_file|sendFile|readFileSync|open)\([^)]*(?:req\.(?:query|params|body)|request\.(?:args|form|files))"
        ),
        recommendation="Resolve canonical path (Path.resolve / path.resolve) and verify it stays strictly within the intended base directory.",
        code_only=True,
    ),
    PatternRule(
        rule_id="SINK-TLS-DISABLE",
        severity="MEDIUM",
        cwe="CWE-295",
        title="TLS Certificate Verification Disabled",
        pattern=re.compile(
            r"(?:verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]0['\"]|rejectUnauthorized\s*:\s*false)"
        ),
        recommendation="Keep TLS verification enabled and configure trusted CA certificates instead of bypassing checks.",
        code_only=True,
    ),
    PatternRule(
        rule_id="SINK-WEAK-HASH",
        severity="LOW",
        cwe="CWE-328",
        title="Weak Cryptographic Hash Function (MD5 / SHA-1)",
        pattern=re.compile(r"\b(?:hashlib\.(?:md5|sha1)|createHash\(\s*['\"](?:md5|sha1)['\"])\b"),
        recommendation="Use SHA-256+ for integrity checks and Argon2id/bcrypt/scrypt for password hashing.",
        code_only=True,
    ),
)

HIGH_ENTROPY_ASSIGN = re.compile(
    r"""(?i)\b(?:password|passwd|secret|api_?key|access_?token|auth_?token|private_?key)\b\s*[:=]\s*(['"])([A-Za-z0-9+/=_\-!@#$%^&*]{16,})\1"""
)
PLACEHOLDER_RE = re.compile(r"(?i)(example|placeholder|changeme|your[_-]|dummy|test[_-]|redacted|xxxx|\*{4})")
CODE_FILE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".php", ".go", ".rb", ".java"}
SENSITIVE_FILENAMES = {".env", ".env.local", ".env.production", ".env.development", "id_rsa", "id_ed25519"}


STATIC_INNERHTML_RE = re.compile(
    r"""\.innerHTML\s*=\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`$\\])*`)\s*(?!\s*\+)"""
)


def _is_benign_dom_sink(rule_id: str, line: str) -> bool:
    """Ignore empty resets or static single-line string literals assigned to innerHTML."""
    if rule_id != "SINK-DOM-XSS":
        return False
    if "dangerouslySetInnerHTML" in line or "document.write" in line:
        return False
    return bool(STATIC_INNERHTML_RE.search(line))


def iter_candidate_files(root: Path) -> Iterable[Path]:
    """Yield non-ignored files within root under the size threshold."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fname in SENSITIVE_FILENAMES or fpath.suffix.lower() in SCAN_EXTENSIONS or fname.endswith((".pem", ".key")):
                try:
                    if fpath.stat().st_size <= MAX_FILE_BYTES:
                        yield fpath
                except OSError:
                    continue


def scan_repo(root: Path) -> list[Finding]:
    """Run static secret and dangerous-sink audit on a local directory."""
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")

    findings: list[Finding] = []
    for fpath in iter_candidate_files(root):
        rel = str(fpath.relative_to(root)).replace("\\", "/")
        fname = fpath.name

        if fname in SENSITIVE_FILENAMES or fname.endswith((".pem", ".key")):
            findings.append(
                Finding(
                    rule_id="FILE-SENSITIVE",
                    severity="MEDIUM",
                    cwe="CWE-200",
                    title=f"Sensitive Environment/Key File Present ({fname})",
                    location=rel,
                    line=None,
                    evidence=f"File '{rel}' exists in workspace (verify .gitignore & git history)",
                    recommendation="Ensure secret/key files are gitignored and never mounted or shipped in container builds.",
                )
            )

        if fname.endswith((".example", ".template", ".sample")):
            continue

        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        is_code_file = fpath.suffix.lower() in CODE_FILE_EXTS
        lines = text.splitlines()
        for lineno, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue

            matched_secret_line = False
            for rule in SECRET_RULES:
                match = rule.pattern.search(line)
                if match:
                    matched_secret_line = True
                    evidence = redact_secret(match.group(0)) if rule.redact else match.group(0)
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            severity=rule.severity,
                            cwe=rule.cwe,
                            title=rule.title,
                            location=rel,
                            line=lineno,
                            evidence=evidence,
                            recommendation=rule.recommendation,
                        )
                    )

            if not matched_secret_line:
                ent_match = HIGH_ENTROPY_ASSIGN.search(line)
                if ent_match:
                    candidate = ent_match.group(2)
                    if not PLACEHOLDER_RE.search(candidate) and shannon_entropy(candidate) >= 3.5:
                        findings.append(
                            Finding(
                                rule_id="SEC-HIGH-ENTROPY",
                                severity="HIGH",
                                cwe="CWE-798",
                                title="High-Entropy Secret Assignment",
                                location=rel,
                                line=lineno,
                                evidence=redact_secret(candidate),
                                recommendation="Move hardcoded secret assignment into environment/secret management.",
                            )
                        )

            if (
                is_code_file
                and not stripped.startswith(("#", "//", "*", "title=", "recommendation=", "pattern="))
            ):
                for rule in SINK_RULES:
                    if rule.pattern.search(line) and not _is_benign_dom_sink(rule.rule_id, stripped):
                        findings.append(
                            Finding(
                                rule_id=rule.rule_id,
                                severity=rule.severity,
                                cwe=rule.cwe,
                                title=rule.title,
                                location=rel,
                                line=lineno,
                                evidence=scrub_secrets(stripped[:140]),
                                recommendation=rule.recommendation,
                            )
                        )

    return findings


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent urllib from automatically following 3xx responses during passive checks."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _safe_fetch(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: float = 8.0,
    follow_redirects: bool = True,
) -> tuple[int, dict[str, str], list[str], str]:
    """Perform a single passive HTTP request returning status, lowercased headers, Set-Cookie list, and final URL."""
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, method=method, headers=req_headers)
    ctx = ssl.create_default_context()
    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPSHandler(context=ctx)]
    if not follow_redirects:
        handlers.insert(0, _NoRedirectHandler())
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw_headers = {k.lower(): v for k, v in resp.headers.items()}
            cookies = resp.headers.get_all("Set-Cookie") or []
            return resp.status, raw_headers, cookies, resp.geturl()
    except urllib.error.HTTPError as err:
        raw_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        cookies = err.headers.get_all("Set-Cookie") if err.headers else []
        return err.code, raw_headers, cookies or [], err.geturl()


def audit_http(
    url: str,
    *,
    check_cors: bool = False,
    check_metafiles: bool = False,
    timeout: float = 8.0,
) -> list[Finding]:
    """Perform passive HTTP security header, cookie, CORS, and metafile checks."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"URL must be valid http:// or https:// URL: '{url}'")

    status, headers, cookies, final_url = _safe_fetch(url, timeout=timeout)
    final_scheme = urllib.parse.urlparse(final_url).scheme
    findings: list[Finding] = []

    expected_headers = [
        ("strict-transport-security", "HDR-HSTS", "LOW", "CWE-319", "Missing Strict-Transport-Security (HSTS) Header"),
        ("content-security-policy", "HDR-CSP", "MEDIUM", "CWE-693", "Missing Content-Security-Policy (CSP) Header"),
        ("x-content-type-options", "HDR-NOSNIFF", "LOW", "CWE-693", "Missing X-Content-Type-Options: nosniff Header"),
        ("x-frame-options", "HDR-CLICKJACK", "LOW", "CWE-1021", "Missing X-Frame-Options / Clickjacking Protection"),
        ("referrer-policy", "HDR-REFERRER", "INFO", "CWE-200", "Missing Referrer-Policy Header"),
    ]
    csp = headers.get("content-security-policy", "")
    for hdr_name, rule_id, sev, cwe, title in expected_headers:
        if hdr_name == "strict-transport-security" and final_scheme != "https":
            continue
        if hdr_name == "x-frame-options" and "frame-ancestors" in csp.lower():
            continue
        if hdr_name not in headers:
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity=sev,
                    cwe=cwe,
                    title=title,
                    location=url,
                    line=None,
                    evidence=f"HTTP {status} response lacked '{hdr_name}'",
                    recommendation=f"Configure the web server/proxy to emit a strict '{hdr_name}' header.",
                )
            )

    for banner in ("x-powered-by", "x-aspnet-version"):
        if banner in headers:
            findings.append(
                Finding(
                    rule_id="HDR-BANNER",
                    severity="INFO",
                    cwe="CWE-200",
                    title=f"Technology Banner Exposed ({banner})",
                    location=url,
                    line=None,
                    evidence=f"{banner}: {headers[banner]}",
                    recommendation=f"Strip the '{banner}' header at reverse-proxy/framework level.",
                )
            )
    server_hdr = headers.get("server", "")
    if server_hdr and re.search(r"/\d+\.\d+", server_hdr):
        findings.append(
            Finding(
                rule_id="HDR-SERVER-VERSION",
                severity="LOW",
                cwe="CWE-200",
                title="Web Server Version Exposed in 'Server' Header",
                location=url,
                line=None,
                evidence=f"server: {server_hdr}",
                recommendation="Configure server tokens to minimal/off (e.g. 'server_tokens off;' in nginx).",
            )
        )

    for cookie in cookies:
        low = cookie.lower()
        cookie_name = cookie.split("=", 1)[0].strip()
        missing_flags = [
            flag
            for flag in ("httponly", "samesite")
            if flag not in low
        ]
        if final_scheme == "https" and "secure" not in low:
            missing_flags.append("secure")
        if missing_flags:
            findings.append(
                Finding(
                    rule_id="COOKIE-FLAGS",
                    severity="MEDIUM",
                    cwe="CWE-614",
                    title=f"Cookie '{cookie_name}' Missing Security Flags",
                    location=url,
                    line=None,
                    evidence=f"Missing flags: {', '.join(missing_flags)}",
                    recommendation="Set HttpOnly, Secure, and SameSite=Lax/Strict on session and auth cookies.",
                )
            )

    if check_cors:
        evil_origin = "https://evil.example"
        _, cors_headers, _, _ = _safe_fetch(
            url,
            headers={"Origin": evil_origin},
            timeout=timeout,
            follow_redirects=False,
        )
        acao = cors_headers.get("access-control-allow-origin", "")
        acac = cors_headers.get("access-control-allow-credentials", "").lower() == "true"
        if acao == evil_origin and acac:
            findings.append(
                Finding(
                    rule_id="CORS-REFLECT-CREDS",
                    severity="HIGH",
                    cwe="CWE-942",
                    title="Arbitrary Origin Reflected with Credentials Enabled",
                    location=url,
                    line=None,
                    evidence=f"ACAO='{acao}' with ACAC=true",
                    recommendation="Enforce an exact origin allowlist before reflecting Access-Control-Allow-Origin.",
                )
            )
        elif acao == "*":
            findings.append(
                Finding(
                    rule_id="CORS-WILDCARD",
                    severity="LOW",
                    cwe="CWE-942",
                    title="Wildcard CORS Policy (Access-Control-Allow-Origin: *)",
                    location=url,
                    line=None,
                    evidence="ACAO='*' (verify endpoint serves strictly public non-sensitive data)",
                    recommendation="Restrict CORS origins if the endpoint exposes authenticated or tenant-specific data.",
                )
            )

    if check_metafiles:
        base = f"{parsed.scheme}://{parsed.netloc}"
        for path, sev, desc in (
            ("/.git/HEAD", "CRITICAL", "Exposed .git/HEAD metadata"),
            ("/.env", "CRITICAL", "Exposed .env environment file"),
            ("/robots.txt", "INFO", "robots.txt present (inspect manually for sensitive disallowed paths)"),
        ):
            try:
                m_status, _, _, _ = _safe_fetch(
                    base + path,
                    method="HEAD",
                    timeout=timeout,
                    follow_redirects=False,
                )
            except urllib.error.URLError:
                continue
            if path in {"/.git/HEAD", "/.env"} and m_status == 200:
                findings.append(
                    Finding(
                        rule_id="META-SENSITIVE-EXPOSED",
                        severity=sev,
                        cwe="CWE-538",
                        title=desc,
                        location=base + path,
                        line=None,
                        evidence=f"HEAD {path} returned HTTP 200",
                        recommendation=f"Block public access to '{path}' at reverse proxy and rotate exposed credentials.",
                    )
                )
            elif path == "/robots.txt" and m_status == 200:
                findings.append(
                    Finding(
                        rule_id="META-ROBOTS-PRESENT",
                        severity=sev,
                        cwe="CWE-200",
                        title=desc,
                        location=base + path,
                        line=None,
                        evidence="HEAD /robots.txt returned HTTP 200",
                        recommendation="Verify Disallow entries do not inadvertently advertise hidden admin or internal routes.",
                    )
                )

    return findings


def format_markdown(target: str, findings: list[Finding]) -> str:
    """Render findings as a concise Markdown report."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lines = [
        f"# Recon Audit Summary — `{target}`",
        "",
        f"**Findings:** {len(findings)} "
        f"(Critical: {counts['CRITICAL']}, High: {counts['HIGH']}, "
        f"Medium: {counts['MEDIUM']}, Low: {counts['LOW']}, Info: {counts['INFO']})",
        "",
    ]
    if not findings:
        lines.append("No findings detected by automated static/passive rules.")
        return "\n".join(lines)

    lines.extend([
        "| Severity | Rule | CWE | Location | Evidence |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ])
    for f in findings:
        loc = f"{f.location}:{f.line}" if f.line else f.location
        ev = f.evidence.replace("|", "\\|")
        lines.append(f"| {f.severity} | `{f.rule_id}` | {f.cwe} | `{loc}` | `{ev}` |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency static repository & passive HTTP security recon scanner"
    )
    sub = parser.add_subparsers(dest="mode", required=True)

    repo_p = sub.add_parser("repo", help="Scan a local codebase for secrets and dangerous sinks")
    repo_p.add_argument("path", help="Target directory path")
    repo_p.add_argument("--json", action="store_true", help="Output JSON")

    http_p = sub.add_parser("http", help="Passive HTTP security header, cookie, and CORS check")
    http_p.add_argument("url", help="Target http:// or https:// URL")
    http_p.add_argument("--check-cors", action="store_true", help="Probe CORS origin reflection")
    http_p.add_argument("--check-metafiles", action="store_true", help="Check /.git/HEAD and /.env status")
    http_p.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds")
    http_p.add_argument("--json", action="store_true", help="Output JSON")

    args = parser.parse_args(argv)
    try:
        if args.mode == "repo":
            target_label = args.path
            findings = scan_repo(Path(args.path).resolve())
        else:
            target_label = args.url
            findings = audit_http(
                args.url,
                check_cors=args.check_cors,
                check_metafiles=args.check_metafiles,
                timeout=args.timeout,
            )
    except (FileNotFoundError, ValueError, urllib.error.URLError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        print(format_markdown(target_label, findings))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
