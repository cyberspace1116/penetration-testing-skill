"""Tests for static repository and passive HTTP recon scanner."""
from __future__ import annotations

import http.server
import json
import threading
from pathlib import Path

import pytest

from recon_audit import audit_http, main, redact_secret, scan_repo


def test_redact_secret_masks_raw_tokens() -> None:
    raw = "AKIAIOSFODNN7EXAMPLE"
    masked = redact_secret(raw)
    assert masked == "AKIA****MPLE"
    assert "IOSFODNN7" not in masked


def test_scan_repo_detects_and_redacts_secrets_and_sinks(tmp_path: Path) -> None:
    raw_aws = "AKIAIOSFODNN7EXAMPLE"
    raw_gh = "ghp_" + ("a1B2c3D4e5F6" * 3)
    (tmp_path / ".env").write_text("DB_PASS=super_secret_val\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text(f"AWS_ACCESS_KEY_ID={raw_aws}\n", encoding="utf-8")
    (tmp_path / "app.py").write_text(
        "\n".join([
            f'AWS_KEY = "{raw_aws}"',
            f'GH_TOKEN = "{raw_gh}"',
            'NEXT_PUBLIC_STRIPE_SECRET = "placeholder"',
            "import subprocess",
            'subprocess.run(user_cmd, shell=True)',
            'cursor.execute(f"SELECT * FROM users WHERE id = {uid}")',
            'requests.get("https://example.com", verify=False)',
            'requests.get("https://admin:SecretPass123@db.local", verify=False)',
            'requests.get(request.args.get("url"))',
            'jwt.decode(tok, options={"verify_signature": False})',
            'open(os.path.join("/tmp", request.args["f"]))',
        ]),
        encoding="utf-8",
    )
    (tmp_path / "ui.js").write_text(
        "\n".join([
            'tbody.innerHTML = ""; // clear table',
            'svg.innerHTML = \'<path d="M1 12z"/>\';',
            'row.innerHTML = `<td>${userName}</td>`;',
            'msg.innerHTML = "<b>" + userName;',
            "db.users.find(req.body);",
        ]),
        encoding="utf-8",
    )

    findings = scan_repo(tmp_path)
    rule_ids = {f.rule_id for f in findings}

    assert "FILE-SENSITIVE" in rule_ids
    assert "SEC-AWS-KEY" in rule_ids
    assert "SEC-GITHUB-TOKEN" in rule_ids
    assert "SEC-PUBLIC-ENV-SECRET" in rule_ids
    assert "SINK-CMD-SHELL" in rule_ids
    assert "SINK-SQL-RAW" in rule_ids
    assert "SINK-TLS-DISABLE" in rule_ids
    assert "SINK-SSRF" in rule_ids
    assert "SINK-JWT-WEAK" in rule_ids
    assert "SINK-PATH-TRAVERSAL" in rule_ids
    assert "SINK-NOSQL-RAW" in rule_ids

    # Static innerHTML resets/literals (even with inline comments) must not fire;
    # only dynamic template interpolation and '+' concatenation fire.
    dom_xss_lines = [f.line for f in findings if f.rule_id == "SINK-DOM-XSS"]
    assert dom_xss_lines == [3, 4]

    # Ensure raw credentials never appear anywhere in finding evidence (even inside sink snippets)
    all_evidence = "\n".join(f.evidence for f in findings)
    assert raw_aws not in all_evidence
    assert raw_gh not in all_evidence
    assert "SecretPass123" not in all_evidence
    assert all(f.location != ".env.example" or f.rule_id == "FILE-SENSITIVE" for f in findings)


def test_audit_http_passive_checks() -> None:
    class MockHandler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:
            if self.path == "/.env":
                self.send_response(200)
            elif self.path == "/.git/HEAD":
                # SPA/auth-wall redirect must NOT false-positive as exposed .git/HEAD
                self.send_response(302)
                self.send_header("Location", "/login")
            else:
                self.send_response(404)
            self.end_headers()

        def do_GET(self) -> None:
            if self.path == "/login":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"login")
                return
            self.send_response(200)
            origin = self.headers.get("Origin")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Set-Cookie", "session=abc123; Path=/")
            self.send_header("X-Powered-By", "Express")
            self.send_header("Server", "Apache/2.4.49")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        findings = audit_http(
            f"http://127.0.0.1:{port}",
            check_cors=True,
            check_metafiles=True,
            timeout=3.0,
        )
    finally:
        server.shutdown()
        server.server_close()

    rule_ids = {f.rule_id for f in findings}
    assert "HDR-CSP" in rule_ids
    assert "HDR-NOSNIFF" in rule_ids
    assert "HDR-BANNER" in rule_ids
    assert "HDR-SERVER-VERSION" in rule_ids
    assert "COOKIE-FLAGS" in rule_ids
    assert "CORS-REFLECT-CREDS" in rule_ids
    exposed_meta = [f for f in findings if f.rule_id == "META-SENSITIVE-EXPOSED"]
    assert len(exposed_meta) == 1
    assert exposed_meta[0].location.endswith("/.env")


def test_cli_repo_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "clean.py").write_text("print('hello')\n", encoding="utf-8")
    rc = main(["repo", str(tmp_path), "--json"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out) == []
