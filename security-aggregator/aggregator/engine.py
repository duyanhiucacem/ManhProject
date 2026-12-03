"""Lõi của hệ thống: làm giàu, loại trùng/tương quan, baseline, chấm điểm, quality gate."""
import datetime
import hashlib

import yaml

from .classify import owasp_for, remediation_for
from .models import SEV_BASE_SCORE, SEV_RANK, SEVERITIES, Finding

NON_ENDPOINT_CATEGORIES = {"secret", "vulnerable-dependency", "container-misconfig", "cors"}
APP_LEVEL_CATEGORIES = {"cors"}


def enrich(findings, route_index=None):
    """Gán OWASP, gợi ý khắc phục và (với SAST) ánh xạ dòng mã -> endpoint API."""
    for f in findings:
        f.owasp = owasp_for(f.category)
        f.remediation = f.remediation or remediation_for(f.category)
        if (
            not f.endpoint
            and route_index
            and f.line
            and f.tool in ("semgrep",)
            and f.category not in NON_ENDPOINT_CATEGORIES
        ):
            f.endpoint = route_index.endpoint_for_line(f.location, f.line)
    return findings


def _dedupe_key(f: Finding):
    if f.key:
        return (f.category, f.key)
    if f.category in APP_LEVEL_CATEGORIES:
        return (f.category, "app")
    if f.endpoint and f.category not in NON_ENDPOINT_CATEGORIES:
        return (f.category, f.endpoint)
    return (f.category, f.location, f.line)


def correlate(findings):
    """Gộp các phát hiện trùng nhau giữa nhiều công cụ. Lỗi được nhiều công cụ xác nhận -> tin cậy cao hơn."""
    merged = {}
    for f in findings:
        k = _dedupe_key(f)
        if k not in merged:
            f.tools, f.rule_ids = [f.tool], [f"{f.tool}:{f.rule_id}"]
            merged[k] = f
            continue
        m = merged[k]
        if f.tool not in m.tools:
            m.tools.append(f.tool)
        m.rule_ids.append(f"{f.tool}:{f.rule_id}")
        if SEV_RANK[f.severity] > SEV_RANK[m.severity]:
            m.severity = f.severity
        m.endpoint = m.endpoint or f.endpoint
        m.cwe = m.cwe or f.cwe
        if not m.description:
            m.description = f.description
        # Ưu tiên hiển thị vị trí file (hữu ích cho developer) nếu có
        if f.tool != "zap" and " " in m.location and " " not in f.location:
            m.location, m.line = f.location, f.line
    result = list(merged.values())
    for f in result:
        if f.category in APP_LEVEL_CATEGORIES:
            basis, loc = "app", ""
        else:
            basis = f.key or f.endpoint or f"{f.location}:{f.line}"
            loc = "" if f.key else f.location
        f.fingerprint = hashlib.sha1(f"{f.category}|{loc}|{basis}".encode()).hexdigest()[:16]
    return result


def _load_baseline_items(baseline_path):
    try:
        with open(baseline_path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except (FileNotFoundError, TypeError):
        data = {}
    return data.get("accepted", []) or []


def apply_baseline(findings, baseline_path, today=None):
    """Đánh dấu lỗi đã được chấp nhận rủi ro (có lý do + hạn) là suppressed."""
    today = today or datetime.date.today()
    accepted = {}
    for item in _load_baseline_items(baseline_path):
        exp = item.get("expires")
        if exp and datetime.date.fromisoformat(str(exp)) < today:
            continue  # hết hạn -> lỗi quay lại tính vào gate
        accepted[item["fingerprint"]] = item.get("reason", "chấp nhận rủi ro")
    for f in findings:
        if f.fingerprint in accepted:
            f.suppressed, f.suppress_reason = True, accepted[f.fingerprint]
    return findings


def check_baseline_expiring(baseline_path, today=None, warn_days=7):
    """Liệt kê các ngoại lệ trong baseline đã hết hạn hoặc sắp hết hạn trong vòng `warn_days` ngày."""
    today = today or datetime.date.today()
    warnings = []
    for item in _load_baseline_items(baseline_path):
        exp = item.get("expires")
        if not exp:
            warnings.append({
                "fingerprint": item.get("fingerprint", ""),
                "owner": item.get("owner", ""),
                "expires": "không có hạn",
                "days_left": None,
                "reason": "Thiếu ngày hết hạn (expires) trong baseline",
            })
            continue
        exp_date = datetime.date.fromisoformat(str(exp))
        days_left = (exp_date - today).days
        if days_left <= warn_days:
            warnings.append({
                "fingerprint": item.get("fingerprint", ""),
                "owner": item.get("owner", ""),
                "expires": str(exp),
                "days_left": days_left,
                "reason": item.get("reason", ""),
            })
    return warnings


def score(findings):
    """Điểm từng lỗi = điểm cơ sở theo mức độ, tăng 25% cho mỗi công cụ xác nhận thêm (tối đa 10)."""
    for f in findings:
        base = SEV_BASE_SCORE[f.severity]
        f.score = round(min(10.0, base * (1 + 0.25 * (len(f.tools) - 1))), 2)
    return findings


def summarize(findings, raw_count=None):
    active = [f for f in findings if not f.suppressed]
    counts = {s: 0 for s in SEVERITIES}
    by_category, by_tool = {}, {}
    for f in active:
        counts[f.severity] += 1
        by_category[f.category] = by_category.get(f.category, 0) + 1
        for t in f.tools:
            by_tool[t] = by_tool.get(t, 0) + 1
    unique_total = len(findings)
    raw_total = raw_count if raw_count is not None else unique_total
    dedupe_rate = round((raw_total - unique_total) / raw_total, 4) if raw_total > 0 else 0.0
    return {
        "counts": counts,
        "by_category": by_category,
        "by_tool": by_tool,
        "risk": round(sum(f.score for f in active), 1),
        "total": len(active),
        "raw_total": raw_total,
        "dedupe_rate": max(0.0, dedupe_rate),
        "suppressed": len(findings) - len(active),
        "confirmed_multi_tool": sum(1 for f in active if len(f.tools) > 1),
    }


def load_policy(path):
    default = {
        "max_findings": {"critical": 0, "high": 0},
        "block_categories": ["secret"],
        "max_risk_score": None,
        "require_tools": [],
    }
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except (FileNotFoundError, TypeError):
        data = {}
    default.update(data)
    return default


def evaluate_gate(findings, tools_status, policy):
    """Quality gate. Fail-closed: thiếu báo cáo của tool bắt buộc -> không cho qua."""
    reasons = []
    active = [f for f in findings if not f.suppressed]
    counts = {s: 0 for s in SEVERITIES}
    for f in active:
        counts[f.severity] += 1
    for sev, limit in (policy.get("max_findings") or {}).items():
        if limit is not None and counts.get(sev, 0) > limit:
            reasons.append(f"{counts[sev]} lỗi mức {sev} (ngưỡng cho phép: {limit})")
    for cat in policy.get("block_categories") or []:
        n = sum(1 for f in active if f.category == cat)
        if n:
            reasons.append(f"{n} lỗi thuộc nhóm bị chặn tuyệt đối: {cat}")
    max_risk = policy.get("max_risk_score")
    risk = sum(f.score for f in active)
    if max_risk is not None and risk > max_risk:
        reasons.append(f"tổng điểm rủi ro {risk:.1f} vượt ngưỡng {max_risk}")
    for tool in policy.get("require_tools") or []:
        if tools_status.get(tool) != "ok":
            reasons.append(f"thiếu báo cáo hợp lệ của {tool} ({tools_status.get(tool, 'missing')})")
    return {"passed": not reasons, "reasons": reasons}
