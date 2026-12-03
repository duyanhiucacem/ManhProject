"""Danh gia hieu qua tung cong cu dua tren ground truth (danh sach loi da cai san)."""
import json


def _matches(f, gt):
    if f.category != gt["category"]:
        return False
    if gt.get("endpoint") and f.endpoint != gt["endpoint"]:
        return False
    if gt.get("file") and gt["file"] not in f.location:
        return False
    return True


def evaluate(findings, ground_truth_path, tools):
    gt_list = json.load(open(ground_truth_path, encoding="utf-8"))
    rows, total = [], len(gt_list)
    detected_count = {t: 0 for t in tools}
    matched_findings = {t: 0 for t in tools}
    all_findings = {t: 0 for t in tools}
    for gt in gt_list:
        hit_tools = set()
        for f in findings:
            if _matches(f, gt):
                hit_tools.update(f.tools)
        for t in hit_tools:
            if t in detected_count:
                detected_count[t] += 1
        rows.append({"id": gt["id"], "name": gt["name"], "detected_by": sorted(hit_tools)})
    for f in findings:
        is_match = any(_matches(f, gt) for gt in gt_list)
        for t in f.tools:
            if t in all_findings:
                all_findings[t] += 1
                matched_findings[t] += int(is_match)
    per_tool = {}
    for t in tools:
        per_tool[t] = {
            "detected": detected_count[t],
            "recall": round(detected_count[t] / total, 2) if total else 0,
            "findings": all_findings[t],
            "matched": matched_findings[t],
            "unmapped": all_findings[t] - matched_findings[t],
        }
    union = sum(1 for r in rows if r["detected_by"])
    return {
        "rows": rows, "per_tool": per_tool, "total": total,
        "combined_detected": union,
        "combined_recall": round(union / total, 2) if total else 0,
        "missed": [r for r in rows if not r["detected_by"]],
    }


def to_markdown(ev, timings=None):
    tools = list(ev["per_tool"])
    out = ["## Danh gia khap ground truth", "",
           "| Lo hong | " + " | ".join(tools) + " |",
           "|---|" + "---|" * len(tools)]
    for r in ev["rows"]:
        out.append(f"| {r['id']} {r['name']} | " +
                   " | ".join("✔" if t in r["detected_by"] else "–" for t in tools) + " |")
    out += ["", "| Cong cu | Phat hien | Recall | Tong ket qua | Khop GT | Ngoai GT (can triage) | Thoi gian (s) |",
            "|---|---|---|---|---|---|---|"]
    for t, m in ev["per_tool"].items():
        sec = (timings or {}).get(t, "n/a")
        out.append(f"| {t} | {m['detected']}/{ev['total']} | {m['recall']:.0%} | {m['findings']} | "
                   f"{m['matched']} | {m['unmapped']} | {sec} |")
    out += ["", f"**Ket hop tat ca cong cu:** {ev['combined_detected']}/{ev['total']} "
                f"({ev['combined_recall']:.0%}).", ""]
    if ev["missed"]:
        out.append("**Khong cong cu nao phat hien (can code review / pentest thu cong):** "
                   + ", ".join(f"{r['id']} ({r['name']})" for r in ev["missed"]))
    return "\n".join(out)
