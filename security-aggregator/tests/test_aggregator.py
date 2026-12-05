import datetime
import json
import os

import pytest

from aggregator import engine
from aggregator.classify import classify, owasp_for, remediation_for
from aggregator.dashboard import render_dashboard, render_index, render_summary
from aggregator.evaluate import evaluate
from aggregator.models import Finding
from aggregator.parsers import load_all, normalize_path
from aggregator.routes import RouteIndex
from aggregator.sarif import to_sarif

HERE = os.path.dirname(__file__)
FIX = os.path.join(HERE, "fixtures")
APP = os.path.join(HERE, "..", "..", "vulnerable-app")


def pipeline(raw=FIX, baseline="/nonexistent.yml"):
    idx = RouteIndex.build(APP)
    findings, status = load_all(raw, "vulnerable-app", idx)
    findings = engine.score(engine.apply_baseline(engine.correlate(engine.enrich(findings, idx)), baseline))
    return findings, status, idx


def test_normalize_path():
    assert normalize_path("vulnerable-app/app/main.py", "vulnerable-app") == "app/main.py"
    assert normalize_path("/path/app/main.py", "vulnerable-app") == "app/main.py"
    assert normalize_path("./vulnerable-app/Dockerfile", "vulnerable-app") == "Dockerfile"


def test_route_index_maps_lines_and_urls():
    idx = RouteIndex.build(APP)
    labels = {r[3] for r in idx.routes}
    assert {"POST /login", "GET /users/{user_id}", "GET /ping", "GET /files"} <= labels
    assert idx.endpoint_for_url("GET", "http://x:8000/users/42?a=1") == "GET /users/{user_id}"
    assert idx.endpoint_for_url("POST", "http://x:8000/login") == "POST /login"


def test_parsers_hide_secret_values():
    findings, status, _ = pipeline()
    assert all(v == "ok" for v in status.values())
    blob = json.dumps([f.to_dict() for f in findings])
    assert "k3Jd8Fq1Zx7Vb2Nm9Lp4Rt6Yw0Hs5Ca" not in blob  # khong ro ri gia tri secret


def test_correlation_merges_sast_and_dast():
    findings, _, _ = pipeline()
    ping = [f for f in findings if f.category == "cmdi"]
    assert len(ping) == 1 and sorted(ping[0].tools) == ["semgrep", "zap"]
    assert ping[0].score > 7.5  # duoc xac nhan boi 2 tool -> diem cao hon


def test_secret_merged_between_gitleaks_and_semgrep():
    findings, _, _ = pipeline()
    secrets = [f for f in findings if f.category == "secret"]
    assert len(secrets) == 2 and all(set(f.tools) == {"gitleaks", "semgrep"} for f in secrets)


def test_gate_fails_on_high_and_blocked_category():
    findings, status, _ = pipeline()
    gate = engine.evaluate_gate(findings, status, engine.load_policy("policy.yml"))
    assert not gate["passed"]
    assert any("secret" in r for r in gate["reasons"])


def test_gate_fail_closed_when_tool_report_missing(tmp_path):
    for n in ("semgrep.json", "gitleaks.json", "trivy.json"):
        (tmp_path / n).write_text(open(os.path.join(FIX, n)).read())
    findings, status, _ = pipeline(raw=str(tmp_path))
    assert status["zap"] == "missing"
    gate = engine.evaluate_gate([], status, {"max_findings": {}, "require_tools": ["zap"]})
    assert not gate["passed"] and "zap" in gate["reasons"][0]


def test_clean_scan_passes_gate(tmp_path):
    for n in ("semgrep", "gitleaks"):
        (tmp_path / f"{n}.json").write_text('{"results": []}' if n == "semgrep" else "[]")
    (tmp_path / "trivy.json").write_text('{"Results": []}')
    (tmp_path / "zap.json").write_text('{"site": []}')
    findings, status, _ = pipeline(raw=str(tmp_path))
    gate = engine.evaluate_gate(findings, status, engine.load_policy("policy.yml"))
    assert gate["passed"] and findings == []


def test_baseline_suppresses_until_expiry(tmp_path):
    findings, _, _ = pipeline()
    fp = next(f.fingerprint for f in findings if f.category == "cors")
    base = tmp_path / "b.yml"
    base.write_text(f"accepted:\n - fingerprint: {fp}\n   reason: test\n   expires: '2099-01-01'\n")
    f1, _, _ = pipeline(baseline=str(base))
    assert next(f for f in f1 if f.fingerprint == fp).suppressed
    base.write_text(f"accepted:\n - fingerprint: {fp}\n   reason: test\n   expires: '2000-01-01'\n")
    f2, _, _ = pipeline(baseline=str(base))
    assert not next(f for f in f2 if f.fingerprint == fp).suppressed  # het han -> quay lai


def test_fingerprint_is_stable():
    a, _, _ = pipeline()
    b, _, _ = pipeline()
    assert sorted(f.fingerprint for f in a) == sorted(f.fingerprint for f in b)


def test_sarif_structure_and_dast_mapped_to_source():
    findings, _, idx = pipeline()
    sarif = to_sarif(findings, "vulnerable-app", idx)
    assert sarif["version"] == "2.1.0"
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in sarif["runs"][0]["results"]}
    assert "vulnerable-app/app/main.py" in uris
    assert all(" " not in u for u in uris)  # loi DAST da duoc gan vao file ma nguon


def test_dashboard_renders_vietnamese_and_escapes_html():
    findings, status, _ = pipeline()
    summary = engine.summarize(findings)
    gate = engine.evaluate_gate(findings, status, engine.load_policy("policy.yml"))
    report = {
        "target": "<script>alert(1)</script>",
        "build": {"build": 1, "branch": "main", "commit": "abc1234", "time": "2026-12-03 00:00 UTC"},
        "tools": status,
        "timings": {"semgrep": 2},
        "gate": gate,
        "summary": summary,
        "run_url": "",
        "findings": [f.to_dict() for f in findings],
    }
    history = [{
        "build": 1, "time": "2026-12-03 00:00", "commit": "abc1234", "branch": "main",
        "counts": summary["counts"], "total": summary["total"], "risk": summary["risk"],
        "gate": gate["passed"], "timings": {"semgrep": 2},
    }]
    html_out = render_dashboard(report, history)
    assert "Điểm rủi ro" in html_out
    assert "Chi tiết phát hiện lỗ hổng" in html_out
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out

    idx_out = render_index([("vulnerable-app", history[0], "vulnerable-app/")])
    assert "DevSecOps Security Dashboard" in idx_out
    assert "Ứng dụng" in idx_out

    md_out = render_summary(report)
    assert "Lý do bị chặn" in md_out


def test_route_index_supports_api_router_prefix(tmp_path):
    (tmp_path / "main.py").write_text(
        "from fastapi import FastAPI\n"
        "from . import users\n"
        "app = FastAPI()\n"
        "app.include_router(users.router, prefix='/api/v1')\n",
        encoding="utf-8",
    )
    (tmp_path / "users.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter(prefix='/users')\n"
        "@router.get('/{user_id}')\n"
        "def get_user(user_id: int):\n"
        "    return {'id': user_id}\n",
        encoding="utf-8",
    )
    idx = RouteIndex.build(str(tmp_path))
    assert idx.endpoint_for_line("users.py", 4) == "GET /api/v1/users/{user_id}"
    assert idx.endpoint_for_url("GET", "http://localhost:8000/api/v1/users/99") == "GET /api/v1/users/{user_id}"


def test_cors_merged_across_sast_and_dast():
    findings, _, _ = pipeline()
    cors_items = [f for f in findings if f.category == "cors"]
    assert len(cors_items) == 1
    assert set(cors_items[0].tools) == {"semgrep", "zap"}


def test_baseline_expiring_warning(tmp_path):
    base = tmp_path / "b.yml"
    base.write_text(
        "accepted:\n"
        " - fingerprint: abc123\n"
        "   reason: demo\n"
        "   owner: an\n"
        "   expires: '2026-12-05'\n",
        encoding="utf-8",
    )
    warnings = engine.check_baseline_expiring(str(base), today=datetime.date(2026, 12, 3), warn_days=7)
    assert len(warnings) == 1 and warnings[0]["days_left"] == 2


def test_evaluate_includes_precision_f1_and_dedupe_rate():
    idx = RouteIndex.build(APP)
    raw_findings, status = load_all(FIX, "vulnerable-app", idx)
    raw_count = len(raw_findings)
    findings = engine.score(engine.correlate(engine.enrich(raw_findings, idx)))
    ev = evaluate(findings, os.path.join(HERE, "..", "ground_truth.json"), list(status), raw_count=raw_count)
    assert ev["raw_findings"] == raw_count
    assert ev["unique_findings"] < ev["raw_findings"]
    assert ev["dedupe_rate"] > 0
    assert 0 < ev["combined_precision"] <= 1.0
    assert 0 < ev["combined_f1"] <= 1.0


def test_classify_plaintext_password():
    cat = classify("custom.plaintext-password-storage", "Plaintext password in SQL")
    assert cat == "plaintext-password"
    assert owasp_for(cat).startswith("A02:2021")


def test_remediation_populated_in_findings_and_dashboard():
    findings, status, _ = pipeline()
    sqli = next(f for f in findings if f.category == "sqli")
    assert "tham số hóa" in sqli.remediation
    assert "parameterized" in remediation_for("sqli")
    summary = engine.summarize(findings)
    gate = engine.evaluate_gate(findings, status, engine.load_policy("policy.yml"))
    report = {
        "target": "vulnerable-app",
        "build": {"build": 1, "branch": "main", "commit": "abc", "time": "2026-12-03"},
        "tools": status,
        "timings": {},
        "gate": gate,
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
    }
    assert "💡 <b>Khắc phục:</b>" in render_dashboard(report, [])
    assert "Gợi ý khắc phục" in render_summary(report)


def test_external_repo_path_policy_and_multilang_categories():
    assert normalize_path("scans/VAmPI/api/users.py", "VAmPI") == "api/users.py"
    policy_static = engine.load_policy("policy-static.yml")
    gate = engine.evaluate_gate([], {"gitleaks": "ok", "semgrep": "ok", "trivy": "ok", "zap": "missing"}, policy_static)
    assert gate["passed"]
    for rule, expected in [
        ("js.ssrf-fetch", "ssrf"),
        ("java.xxe-parser", "xxe"),
        ("python.pickle-deserialization", "deserialization"),
        ("go.weak-hash-md5", "weak-crypto"),
    ]:
        cat = classify(rule, rule)
        assert cat == expected
        assert owasp_for(cat) != "Chưa phân loại"
        assert remediation_for(cat)
