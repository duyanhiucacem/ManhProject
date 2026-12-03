"""Gui canh bao Telegram (khong phu thuoc thu vien ngoai)."""
import json
import os
import urllib.parse
import urllib.request


def build_message(report):
    s, g = report["summary"], report["gate"]
    c = s["counts"]
    icon = "✅" if g["passed"] else "🚫"
    lines = [
        f"{icon} Security gate {'PASSED' if g['passed'] else 'FAILED'} - {report['target']}",
        f"Build #{report['build']['build']} ({report['build']['branch']}@{report['build']['commit']})",
        f"Critical {c['critical']} | High {c['high']} | Medium {c['medium']} | Low {c['low']}",
        f"Risk score: {s['risk']}",
    ]
    for r in g["reasons"][:5]:
        lines.append(f"• {r}")
    run_url = report.get("run_url")
    if run_url:
        lines.append(run_url)
    return "\n".join(lines)


def send_telegram(text, token=None, chat_id=None):
    token = token or os.environ.get("TELEGRAM_BOT_TOKEN")
    chat_id = chat_id or os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        return "skipped (chua cau hinh TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID)"
    data = urllib.parse.urlencode({"chat_id": chat_id, "text": text}).encode()
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=data)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return "sent" if json.load(resp).get("ok") else "failed"
    except Exception as e:  # thong bao loi khong duoc lam hong pipeline
        return f"failed: {e}"
