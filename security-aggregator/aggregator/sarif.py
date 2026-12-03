"""Xuat SARIF 2.1.0 de day len GitHub Code Scanning (tab Security)."""
from .models import SEV_RANK

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(findings, target, route_index=None):
    rules, rule_ids, results = [], set(), []
    for f in findings:
        rid = f"{f.category}/{f.rule_ids[0] if f.rule_ids else f.rule_id}"
        if rid not in rule_ids:
            rule_ids.add(rid)
            rules.append({
                "id": rid, "name": f.category,
                "shortDescription": {"text": f.title[:200]},
                "properties": {"tags": [f.owasp, f.cwe] if f.cwe else [f.owasp]},
            })
        path, line = f.location, max(f.line, 1)
        if " " in path:  # loi DAST: tro ve ham xu ly cua endpoint
            src = route_index.source_for_endpoint(f.endpoint) if route_index else None
            path, line = src if src else ("README.md", 1)
        uri = f"{target}/{path}" if target else path
        res = {
            "ruleId": rid, "level": LEVEL[f.severity],
            "message": {"text": f"{f.title} [{', '.join(f.tools)}]"
                                + (f" - {f.endpoint}" if f.endpoint else "")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": line}}}],
            "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
            "properties": {"security-severity": str(f.score), "tools": f.tools},
        }
        if f.suppressed:
            res["suppressions"] = [{"kind": "external", "justification": f.suppress_reason}]
        results.append(res)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {
            "name": "security-aggregator", "version": "1.0.0", "rules": rules}},
            "results": results}],
    }
