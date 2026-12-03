"""Sinh dashboard HTML tinh (khong can server) + tom tat Markdown cho GitHub Step Summary."""
import html

def _loc(f):
    if f["endpoint"]:
        return f["endpoint"]
    return f"{f['location']}:{f['line']}" if f["line"] else f["location"]


SEV_COLOR = {"critical": "#b3261e", "high": "#d9480f", "medium": "#c98a00", "low": "#2b7a9e", "info": "#6b7280"}


def render_summary(report, evaluation_md=""):
    s, g, c = report["summary"], report["gate"], report["summary"]["counts"]
    lines = [f"## {'✅' if g['passed'] else '🚫'} Security gate {'PASSED' if g['passed'] else 'FAILED'} — `{report['target']}`", "",
             f"| Critical | High | Medium | Low | Info | Risk score |",
             f"|---|---|---|---|---|---|",
             f"| {c['critical']} | {c['high']} | {c['medium']} | {c['low']} | {c['info']} | {s['risk']} |", ""]
    if g["reasons"]:
        lines += ["**Ly do bi chan:**"] + [f"- {r}" for r in g["reasons"]] + [""]
    lines.append("**Trang thai cong cu:** " + ", ".join(f"{t}: {st}" for t, st in report["tools"].items()))
    lines.append(f"\n{s['confirmed_multi_tool']} loi duoc xac nhan boi tu 2 cong cu tro len; {s['suppressed']} loi da chap nhan rui ro (baseline).\n")
    top = sorted([f for f in report["findings"] if not f["suppressed"]], key=lambda f: -f["score"])[:10]
    if top:
        lines += ["| Diem | Muc do | Loai | Vi tri | Cong cu |", "|---|---|---|---|---|"]
        for f in top:
            loc = _loc(f)
            lines.append(f"| {f['score']} | {f['severity']} | {f['category']} | `{loc}` | {', '.join(f['tools'])} |")
    if evaluation_md:
        lines += ["", evaluation_md]
    return "\n".join(lines)


def _trend_svg(history):
    h = history[-20:]
    if not h:
        return "<p>Chua co lich su.</p>"
    W, H, P = 640, 200, 30
    series = [("Critical+High", lambda r: r["counts"]["critical"] + r["counts"]["high"], "#b3261e"),
              ("Tong so loi", lambda r: r["total"], "#2b7a9e")]
    mx = max([1] + [fn(r) for _, fn, _ in series for r in h])
    step = (W - 2 * P) / max(len(h) - 1, 1)
    parts = [f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Xu huong loi theo build">',
             f'<line x1="{P}" y1="{H-P}" x2="{W-P}" y2="{H-P}" stroke="currentColor" opacity=".3"/>']
    for name, fn, color in series:
        pts = [(P + i * step, H - P - (H - 2 * P) * fn(r) / mx) for i, r in enumerate(h)]
        parts.append(f'<polyline fill="none" stroke="{color}" stroke-width="2" points="' +
                     " ".join(f"{x:.1f},{y:.1f}" for x, y in pts) + '"/>')
        for (x, y), r in zip(pts, h):
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.5" fill="{color}"><title>#{r["build"]}: {name} = {fn(r)}</title></circle>')
    for i, r in enumerate(h):
        parts.append(f'<text x="{P + i*step:.1f}" y="{H-10}" font-size="10" text-anchor="middle" fill="currentColor">#{html.escape(str(r["build"]))}</text>')
    parts.append(f'<text x="{P}" y="14" font-size="11" fill="#b3261e">● Critical+High</text>'
                 f'<text x="{P+110}" y="14" font-size="11" fill="#2b7a9e">● Tong so loi</text>'
                 f'<text x="{W-P}" y="14" font-size="11" text-anchor="end" fill="currentColor">max = {mx}</text></svg>')
    return "".join(parts)


def render_dashboard(report, history, evaluation=None):
    e = html.escape
    s, g, c = report["summary"], report["gate"], report["summary"]["counts"]
    cards = "".join(
        f'<div class="card"><b style="color:{SEV_COLOR[k]}">{c[k]}</b><span>{k}</span></div>'
        for k in ("critical", "high", "medium", "low"))
    rows = ""
    for f in sorted(report["findings"], key=lambda x: (x["suppressed"], -x["score"])):
        loc = _loc(f)
        status = f'<i>chap nhan: {e(f["suppress_reason"])}</i>' if f["suppressed"] else ""
        rows += (f'<tr><td>{f["score"]}</td><td><span class="sev" style="background:{SEV_COLOR[f["severity"]]}">{f["severity"]}</span></td>'
                 f'<td>{e(f["category"])}</td><td><code>{e(loc)}</code></td><td>{e(f["title"][:110])} {status}</td>'
                 f'<td>{e(", ".join(f["tools"]))}</td><td>{e(f["owasp"])}</td><td><code>{f["fingerprint"]}</code></td></tr>')
    hist_rows = "".join(
        f'<tr><td>#{e(str(r["build"]))}</td><td>{e(r["time"])}</td><td>{e(r["commit"])}</td>'
        f'<td>{r["counts"]["critical"]}/{r["counts"]["high"]}/{r["counts"]["medium"]}/{r["counts"]["low"]}</td>'
        f'<td>{r["risk"]}</td><td>{"✅" if r["gate"] else "🚫"}</td></tr>' for r in reversed(history[-15:]))
    tool_rows = "".join(f"<tr><td>{e(t)}</td><td>{e(st)}</td><td>{s['by_tool'].get(t, 0)}</td>"
                        f"<td>{report['timings'].get(t, 'n/a')}</td></tr>" for t, st in report["tools"].items())
    eval_html = ""
    if evaluation:
        tools = list(evaluation["per_tool"])
        er = "".join(f"<tr><td>{e(r['id'])} {e(r['name'])}</td>" +
                     "".join(f"<td>{'✔' if t in r['detected_by'] else '–'}</td>" for t in tools) + "</tr>"
                     for r in evaluation["rows"])
        pt = "".join(f"<tr><td>{e(t)}</td><td>{m['detected']}/{evaluation['total']}</td><td>{m['recall']:.0%}</td>"
                     f"<td>{m['findings']}</td><td>{m['unmapped']}</td></tr>" for t, m in evaluation["per_tool"].items())
        eval_html = (f"<h2>Danh gia so voi ground truth</h2><div class='scroll'><table><tr><th>Lo hong</th>"
                     + "".join(f"<th>{e(t)}</th>" for t in tools) + f"</tr>{er}</table></div>"
                     f"<div class='scroll'><table><tr><th>Cong cu</th><th>Phat hien</th><th>Recall</th><th>Tong ket qua</th><th>Ngoai GT</th></tr>{pt}</table></div>"
                     f"<p>Ket hop: <b>{evaluation['combined_detected']}/{evaluation['total']}</b> ({evaluation['combined_recall']:.0%}).</p>")
    b = report["build"]
    return f"""<!doctype html><html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Security Dashboard - {e(report['target'])}</title>
<style>
:root{{--bg:#fff;--fg:#1c1b1f;--mut:#6b7280;--line:#e5e7eb;--card:#f6f7f9}}
@media(prefers-color-scheme:dark){{:root{{--bg:#16181d;--fg:#ececf1;--mut:#9aa0a6;--line:#2c3038;--card:#1f2329}}}}
body{{margin:0;padding:20px;font:15px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--fg);max-width:1100px;margin-inline:auto}}
h1{{font-size:22px}}h2{{font-size:17px;margin-top:28px}}
.cards{{display:flex;gap:10px;flex-wrap:wrap}}.card{{background:var(--card);border-radius:10px;padding:12px 18px;min-width:90px;text-align:center}}
.card b{{display:block;font-size:26px}}.card span{{color:var(--mut);font-size:13px}}
.gate{{display:inline-block;padding:4px 12px;border-radius:99px;color:#fff;font-weight:600;background:{'#2e7d32' if g['passed'] else '#b3261e'}}}
.scroll{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;font-size:13px;margin:8px 0}}
th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}}
.sev{{color:#fff;padding:1px 8px;border-radius:99px;font-size:12px}}code{{font-size:12px;word-break:break-all}}
svg{{width:100%;height:auto}}.mut{{color:var(--mut)}}
</style></head><body>
<h1>Security Dashboard — {e(report['target'])}</h1>
<p class="mut">Build #{e(str(b['build']))} · {e(b['branch'])}@{e(b['commit'])} · {e(b['time'])}</p>
<p><span class="gate">{'PASSED' if g['passed'] else 'FAILED'}</span> Risk score: <b>{s['risk']}</b>
 · {s['confirmed_multi_tool']} loi duoc xac nhan boi ≥2 cong cu · {s['suppressed']} loi da chap nhan rui ro</p>
{''.join(f'<p>🚫 {e(r)}</p>' for r in g['reasons'])}
<div class="cards">{cards}</div>
<h2>Xu huong theo build</h2>{_trend_svg(history)}
<h2>Cong cu</h2><div class="scroll"><table><tr><th>Tool</th><th>Trang thai</th><th>So loi</th><th>Thoi gian (s)</th></tr>{tool_rows}</table></div>
<h2>Chi tiet phat hien</h2><div class="scroll"><table><tr><th>Diem</th><th>Muc</th><th>Loai</th><th>Vi tri</th><th>Mo ta</th><th>Tool</th><th>OWASP</th><th>Fingerprint</th></tr>{rows}</table></div>
{eval_html}
<h2>Lich su build</h2><div class="scroll"><table><tr><th>Build</th><th>Thoi gian</th><th>Commit</th><th>C/H/M/L</th><th>Risk</th><th>Gate</th></tr>{hist_rows}</table></div>
</body></html>"""


def render_index(entries):
    """Trang chu: so sanh ban co loi vs ban da sua. entries = [(target, latest_record, link)]."""
    e = html.escape
    rows = "".join(
        f"<tr><td><a href='{e(link)}'>{e(t)}</a></td><td>{r['counts']['critical']}</td><td>{r['counts']['high']}</td>"
        f"<td>{r['counts']['medium']}</td><td>{r['counts']['low']}</td><td>{r['risk']}</td>"
        f"<td>{'✅ PASSED' if r['gate'] else '🚫 FAILED'}</td><td>#{e(str(r['build']))}</td></tr>"
        for t, r, link in entries)
    return f"""<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DevSecOps Dashboard</title><style>body{{font:15px system-ui;max-width:900px;margin:30px auto;padding:0 16px}}
table{{border-collapse:collapse;width:100%}}th,td{{padding:8px;border-bottom:1px solid #8884;text-align:left}}</style></head><body>
<h1>DevSecOps Dashboard</h1><p>So sanh ket qua quet giua ban co loi (vulnerable-app) va ban da sua (secure-app).</p>
<table><tr><th>Ung dung</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Risk</th><th>Gate</th><th>Build</th></tr>{rows}</table></body></html>"""
