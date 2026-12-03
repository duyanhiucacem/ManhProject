"""Đánh giá hiệu quả từng công cụ dựa trên ground truth (danh sách lỗi đã cài sẵn)."""
import json


def _matches(f, gt):
    if f.category != gt["category"]:
        return False
    if gt.get("endpoint") and f.endpoint != gt["endpoint"]:
        return False
    if gt.get("file") and gt["file"] not in f.location:
        return False
    return True


def _f1(precision: float, recall: float) -> float:
    return round(2 * precision * recall / (precision + recall), 2) if (precision + recall) > 0 else 0.0


def evaluate(findings, ground_truth_path, tools, raw_count=None):
    with open(ground_truth_path, encoding="utf-8") as fh:
        gt_list = json.load(fh)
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

    matched_unique = 0
    for f in findings:
        is_match = any(_matches(f, gt) for gt in gt_list)
        if is_match:
            matched_unique += 1
        for t in f.tools:
            if t in all_findings:
                all_findings[t] += 1
                matched_findings[t] += int(is_match)

    per_tool = {}
    for t in tools:
        rec = round(detected_count[t] / total, 2) if total else 0.0
        prec = round(matched_findings[t] / all_findings[t], 2) if all_findings[t] else 0.0
        per_tool[t] = {
            "detected": detected_count[t],
            "recall": rec,
            "precision": prec,
            "f1": _f1(prec, rec),
            "findings": all_findings[t],
            "matched": matched_findings[t],
            "unmapped": all_findings[t] - matched_findings[t],
        }

    union = sum(1 for r in rows if r["detected_by"])
    comb_rec = round(union / total, 2) if total else 0.0
    comb_prec = round(matched_unique / len(findings), 2) if findings else 0.0
    raw_total = raw_count if raw_count is not None else len(findings)
    dedupe_rate = round((raw_total - len(findings)) / raw_total, 2) if raw_total > 0 else 0.0

    return {
        "rows": rows,
        "per_tool": per_tool,
        "total": total,
        "combined_detected": union,
        "combined_recall": comb_rec,
        "combined_precision": comb_prec,
        "combined_f1": _f1(comb_prec, comb_rec),
        "raw_findings": raw_total,
        "unique_findings": len(findings),
        "dedupe_rate": max(0.0, dedupe_rate),
        "missed": [r for r in rows if not r["detected_by"]],
    }


def to_markdown(ev, timings=None):
    tools = list(ev["per_tool"])
    out = [
        "## Đánh giá khớp Ground Truth",
        "",
        "| Lỗ hổng | " + " | ".join(tools) + " |",
        "|---|" + "---|" * len(tools),
    ]
    for r in ev["rows"]:
        out.append(
            f"| {r['id']} {r['name']} | "
            + " | ".join("✔" if t in r["detected_by"] else "–" for t in tools)
            + " |"
        )
    out += [
        "",
        "| Công cụ | Phát hiện | Recall | Precision | F1 | Tổng kết quả | Khớp GT | Ngoài GT | Thời gian (s) |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for t, m in ev["per_tool"].items():
        sec = (timings or {}).get(t, "n/a")
        out.append(
            f"| {t} | {m['detected']}/{ev['total']} | {m['recall']:.0%} | "
            f"{m.get('precision', 0):.0%} | {m.get('f1', 0):.0%} | {m['findings']} | "
            f"{m['matched']} | {m['unmapped']} | {sec} |"
        )
    out += [
        "",
        f"**Kết hợp tất cả công cụ:** Recall {ev['combined_detected']}/{ev['total']} ({ev['combined_recall']:.0%}), "
        f"Precision {ev.get('combined_precision', 0):.0%}, F1 {ev.get('combined_f1', 0):.0%} · "
        f"Giảm trùng lặp: {ev.get('dedupe_rate', 0):.0%} ({ev.get('raw_findings', ev.get('unique_findings', 0))} → {ev.get('unique_findings', 0)}).",
        "",
    ]
    if ev["missed"]:
        out.append(
            "**Không công cụ nào phát hiện (cần code review / test hồi quy bảo mật):** "
            + ", ".join(f"{r['id']} ({r['name']})" for r in ev["missed"])
        )
    return "\n".join(out)
