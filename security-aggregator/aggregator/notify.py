"""Gửi cảnh báo Telegram (không phụ thuộc thư viện ngoài)."""
import json
import os
import urllib.parse
import urllib.request


def build_message(report):
    s, g = report["summary"], report["gate"]
    c = s["counts"]
    icon = "✅" if g["passed"] else "🚫"
    lines = [
        f"{icon} Security Gate {'PASSED' if g['passed'] else 'FAILED'} — {report['target']}",
        f"Build #{report['build']['build']} ({report['build']['branch']}@{report['build']['commit']})",
        f"Critical {c['critical']} | High {c['high']} | Medium {c['medium']} | Low {c['low']}",
        f"Điểm rủi ro: {s['risk']} | Giảm trùng lặp: {s.get('dedupe_rate', 0):.0%}",
    ]
    for r in g["reasons"][:5]:
        lines.append(f"• {r}")
    warnings = report.get("baseline_warnings") or []
    if warnings:
        lines.append(f"⚠️ Có {len(warnings)} ngoại lệ baseline sắp/đã hết hạn.")
    run_url = report.get("run_url")
    if run_url:
        lines.append(run_url)
    return "\n".join(lines)


def send_telegram(text, token=None, chat_id=None):
    token = token or os.environ.get("TELEGRAM_BOT_TOKEN")
    chat_id = chat_id or os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        return "skipped (chưa cấu hình TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID)"
    data = urllib.parse.urlencode({"chat_id": chat_id, "text": text}).encode()
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=data)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return "sent" if json.load(resp).get("ok") else "failed"
    except Exception as e:  # thông báo lỗi không được làm hỏng pipeline
        return f"failed: {e}"
