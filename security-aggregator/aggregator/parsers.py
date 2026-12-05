"""Parser cho bao cao JSON cua Gitleaks, Semgrep, Trivy, OWASP ZAP -> Finding chuan hoa."""
import json
import os
import re

from .classify import classify, owasp_for
from .models import Finding

KNOWN_PREFIXES = ["/path/", "/src/", "/github/workspace/", "/zap/wrk/"]


def normalize_path(p: str, target: str = "") -> str:
    """Dua duong dan ve dang tuong doi so voi thu muc ung dung (vd: app/main.py)."""
    p = (p or "").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    for pre in KNOWN_PREFIXES:
        if p.startswith(pre):
            p = p[len(pre):]
    if target:
        t = target.strip("/").replace("\\", "/")
        if p.startswith(t + "/"):
            p = p[len(t) + 1:]
        elif f"/{t}/" in p:
            p = p.split(f"/{t}/", 1)[1]
    return p


def _load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


# ---------------------------------------------------------------- Gitleaks
def parse_gitleaks(path, target="", **_):
    out = []
    for r in _load(path) or []:
        rule = r.get("RuleID", "secret")
        f = Finding(
            tool="gitleaks", rule_id=rule,
            # KHONG luu gia tri secret vao bao cao - chi luu vi tri
            title=r.get("Description") or "Secret bi lo trong ma nguon",
            severity="high", category="secret",
            location=normalize_path(r.get("File", ""), target),
            line=r.get("StartLine", 0),
            description="Phat hien secret (gia tri da duoc an).",
            cwe="CWE-798",
        )
        out.append(f)
    return out


# ----------------------------------------------------------------- Semgrep
SEMGREP_SEV = {
    "CRITICAL": "critical",
    "ERROR": "high",
    "HIGH": "high",
    "WARNING": "medium",
    "MEDIUM": "medium",
    "INFO": "low",
    "LOW": "low",
}


def parse_semgrep(path, target="", **_):
    out = []
    for r in _load(path).get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        rule = r.get("check_id", "").split(".")[-1]
        cwe = meta.get("cwe", "")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ""
        title = (extra.get("message") or rule).strip().split(".")[0]
        out.append(Finding(
            tool="semgrep", rule_id=rule, title=title[:140],
            severity=SEMGREP_SEV.get(extra.get("severity", "INFO"), "low"),
            category=classify(rule, title),
            location=normalize_path(r.get("path", ""), target),
            line=r.get("start", {}).get("line", 0),
            description=(extra.get("message") or "").strip(),
            cwe=str(cwe).split(":")[0],
        ))
    return out


# ------------------------------------------------------------------- Trivy
TRIVY_SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
             "LOW": "low", "UNKNOWN": "info"}


def parse_trivy(path, target="", **_):
    out = []
    for res in _load(path).get("Results", []) or []:
        loc = normalize_path(res.get("Target", ""), target)
        for v in res.get("Vulnerabilities") or []:
            pkg, ver = v.get("PkgName", "?"), v.get("InstalledVersion", "?")
            fixed = v.get("FixedVersion")
            out.append(Finding(
                tool="trivy", rule_id=v.get("VulnerabilityID", ""),
                title=f"{pkg} {ver}: {v.get('Title') or v.get('VulnerabilityID')}",
                severity=TRIVY_SEV.get(v.get("Severity", "UNKNOWN"), "info"),
                category="vulnerable-dependency", location=loc,
                key=f"{pkg}@{ver}:{v.get('VulnerabilityID')}",
                description=(v.get("Description") or "")[:300]
                + (f" Ban va: {fixed}." if fixed else ""),
            ))
        for m in res.get("Misconfigurations") or []:
            line = (m.get("CauseMetadata") or {}).get("StartLine", 0)
            out.append(Finding(
                tool="trivy", rule_id=m.get("ID", ""),
                title=m.get("Title", "Misconfiguration"),
                severity=TRIVY_SEV.get(m.get("Severity", "UNKNOWN"), "info"),
                category="container-misconfig", location=loc, line=line,
                key=f"{loc}:{m.get('ID')}",
                description=m.get("Message", ""),
            ))
        for s in res.get("Secrets") or []:
            out.append(Finding(
                tool="trivy", rule_id=s.get("RuleID", ""), title=s.get("Title", "Secret"),
                severity=TRIVY_SEV.get(s.get("Severity", "HIGH"), "high"),
                category="secret", location=loc, line=s.get("StartLine", 0),
            ))
    return out


# --------------------------------------------------------------------- ZAP
ZAP_SEV = {"3": "high", "2": "medium", "1": "low", "0": "info"}


def parse_zap(path, target="", route_index=None, **_):
    """Doc bao cao ZAP dang traditional-json (zap-api-scan.py -J)."""
    out = []
    seen = set()
    for site in _load(path).get("site", []):
        for a in site.get("alerts", []):
            name = a.get("alert") or a.get("name", "")
            plugin = str(a.get("pluginid", ""))
            sev = ZAP_SEV.get(str(a.get("riskcode", "0")), "info")
            desc = re.sub(r"<[^>]+>", "", a.get("desc", "")).strip()
            for inst in a.get("instances", []) or [{}]:
                method = inst.get("method", "GET")
                url = inst.get("uri", "")
                endpoint = (route_index.endpoint_for_url(method, url)
                            if route_index else f"{method} {url}")
                dedupe = (plugin, endpoint)
                if dedupe in seen:
                    continue
                seen.add(dedupe)
                cwe = a.get("cweid", "")
                out.append(Finding(
                    tool="zap", rule_id=plugin, title=name, severity=sev,
                    category=classify(plugin, name),
                    location=endpoint, endpoint=endpoint,
                    description=desc[:300],
                    cwe=f"CWE-{cwe}" if cwe and cwe != "-1" else "",
                ))
    return out


PARSERS = {
    "gitleaks": ("gitleaks.json", parse_gitleaks),
    "semgrep": ("semgrep.json", parse_semgrep),
    "trivy": ("trivy.json", parse_trivy),
    "zap": ("zap.json", parse_zap),
}


def load_all(raw_dir, target="", route_index=None):
    """Tra ve (findings, tools_run). Tool nao thieu file -> bi danh dau 'missing'."""
    findings, status = [], {}
    for tool, (fname, fn) in PARSERS.items():
        path = os.path.join(raw_dir, fname)
        if not os.path.exists(path):
            status[tool] = "missing"
            continue
        try:
            items = fn(path, target=target, route_index=route_index)
            status[tool] = "ok"
            findings.extend(items)
        except Exception as e:  # report hong khong duoc lam sap pipeline
            status[tool] = f"error: {e}"
    return findings, status
