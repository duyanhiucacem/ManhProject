"""Sinh dashboard HTML tĩnh (không cần server) + tóm tắt Markdown cho GitHub Step Summary."""
import html

from .classify import remediation_for

SEV_COLOR = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#d97706",
    "low": "#0284c7",
    "info": "#64748b",
}

SEV_LABEL = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}

TOOL_STATUS_LABEL = {
    "ok": ("Hoạt động", "ok"),
    "missing": ("Thiếu báo cáo", "warn"),
}


def _e(value) -> str:
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _loc(f):
    if f.get("endpoint"):
        return f["endpoint"]
    return f"{f['location']}:{f['line']}" if f.get("line") else f.get("location", "")


def render_summary(report, evaluation_md=""):
    s, g, c = report["summary"], report["gate"], report["summary"]["counts"]
    lines = [
        f"## {'✅' if g['passed'] else '🚫'} Security Gate {'PASSED' if g['passed'] else 'FAILED'} — `{report['target']}`",
        "",
        "| Critical | High | Medium | Low | Info | Risk score |",
        "|---|---|---|---|---|---|",
        f"| {c['critical']} | {c['high']} | {c['medium']} | {c['low']} | {c['info']} | {s['risk']} |",
        "",
    ]
    if g["reasons"]:
        lines += ["**Lý do bị chặn:**"] + [f"- {r}" for r in g["reasons"]] + [""]
    lines.append("**Trạng thái công cụ:** " + ", ".join(f"{t}: {st}" for t, st in report["tools"].items()))
    dedupe_txt = (
        f"; giảm trùng lặp {s['dedupe_rate']:.0%} ({s.get('raw_total', s['total'])} → {len(report['findings'])})"
        if "dedupe_rate" in s
        else ""
    )
    lines.append(
        f"\n{s['confirmed_multi_tool']} lỗi được xác nhận bởi từ 2 công cụ trở lên; "
        f"{s['suppressed']} lỗi đã chấp nhận rủi ro (baseline){dedupe_txt}.\n"
    )
    warnings = report.get("baseline_warnings") or []
    if warnings:
        lines += ["**⚠️ Cảnh báo baseline sắp/đã hết hạn:**"] + [
            f"- `{w['fingerprint']}` (hết hạn: {w['expires']}, owner: {w.get('owner') or 'n/a'})"
            for w in warnings
        ] + [""]
    top = sorted([f for f in report["findings"] if not f["suppressed"]], key=lambda f: -f["score"])[:10]
    if top:
        lines += ["| Điểm | Mức độ | Loại | Vị trí | Công cụ | Gợi ý khắc phục |", "|---|---|---|---|---|---|"]
        for f in top:
            loc = _loc(f)
            rem = f.get("remediation") or remediation_for(f["category"])
            lines.append(
                f"| {f['score']} | {f['severity']} | {f['category']} | `{loc}` | {', '.join(f['tools'])} | {rem} |"
            )
    if evaluation_md:
        lines += ["", evaluation_md]
    return "\n".join(lines)


def _trend_svg(history):
    h = history[-20:]
    if not h:
        return '<div class="empty-state">Chưa có dữ liệu lịch sử build.</div>'
    W, H, PL, PR, PT, PB = 680, 220, 42, 20, 28, 32
    plot_w = W - PL - PR
    plot_h = H - PT - PB
    series = [
        ("Critical + High", lambda r: r["counts"]["critical"] + r["counts"]["high"], "#dc2626"),
        ("Tổng số lỗi", lambda r: r["total"], "#0284c7"),
    ]
    mx = max([1] + [fn(r) for _, fn, _ in series for r in h])
    step = plot_w / max(len(h) - 1, 1)

    parts = [
        f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Xu hướng lỗ hổng theo build">',
        '<defs>'
        '<linearGradient id="gradTotal" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0%" stop-color="#0284c7" stop-opacity="0.20"/>'
        '<stop offset="100%" stop-color="#0284c7" stop-opacity="0.0"/>'
        '</linearGradient>'
        '<linearGradient id="gradCrit" x1="0" y1="0" x2="0" y2="1">'
        '<stop offset="0%" stop-color="#dc2626" stop-opacity="0.22"/>'
        '<stop offset="100%" stop-color="#dc2626" stop-opacity="0.0"/>'
        '</linearGradient>'
        '</defs>',
    ]

    # Grid lines + Y-axis labels
    for frac in (0, 0.25, 0.5, 0.75, 1.0):
        y = PT + plot_h * (1 - frac)
        val = int(round(mx * frac))
        parts.append(
            f'<line x1="{PL}" y1="{y:.1f}" x2="{W - PR}" y2="{y:.1f}" '
            f'stroke="currentColor" stroke-dasharray="3,4" opacity="0.16"/>'
        )
        parts.append(
            f'<text x="{PL - 8}" y="{y + 4:.1f}" font-size="11" text-anchor="end" '
            f'fill="currentColor" opacity="0.55">{val}</text>'
        )

    # Draw series (Tổng số lỗi first so Critical+High overlays cleanly)
    grad_map = {"#0284c7": "gradTotal", "#dc2626": "gradCrit"}
    for name, fn, color in reversed(series):
        pts = [(PL + i * step, PT + plot_h - plot_h * fn(r) / mx) for i, r in enumerate(h)]
        if len(pts) > 1:
            area_pts = (
                f"{pts[0][0]:.1f},{PT + plot_h:.1f} "
                + " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
                + f" {pts[-1][0]:.1f},{PT + plot_h:.1f}"
            )
            parts.append(f'<polygon fill="url(#{grad_map[color]})" points="{area_pts}"/>')
            parts.append(
                f'<polyline fill="none" stroke="{color}" stroke-width="2.5" '
                f'stroke-linecap="round" stroke-linejoin="round" points="'
                + " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
                + '"/>'
            )
        for (x, y), r in zip(pts, h):
            parts.append(
                f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="{color}" stroke="var(--card)" stroke-width="2">'
                f'<title>Build #{_e(r["build"])} ({_e(r.get("commit", ""))}): {name} = {fn(r)}</title>'
                f'</circle>'
            )

    # X-axis build labels (thin out if > 10 points)
    stride = 1 if len(h) <= 10 else 2
    for i, r in enumerate(h):
        if i % stride != 0 and i != len(h) - 1:
            continue
        x = PL + i * step
        parts.append(
            f'<text x="{x:.1f}" y="{H - 8}" font-size="11" text-anchor="middle" '
            f'fill="currentColor" opacity="0.65">#{_e(r["build"])}</text>'
        )

    # Legend
    parts.append(
        f'<circle cx="{PL + 6}" cy="12" r="4" fill="#dc2626"/>'
        f'<text x="{PL + 15}" y="16" font-size="12" font-weight="600" fill="currentColor">Critical + High</text>'
        f'<circle cx="{PL + 132}" cy="12" r="4" fill="#0284c7"/>'
        f'<text x="{PL + 141}" y="16" font-size="12" font-weight="600" fill="currentColor">Tổng số lỗi</text>'
        f'<text x="{W - PR}" y="16" font-size="11" text-anchor="end" fill="currentColor" opacity="0.6">'
        f'Đỉnh = {mx} lỗi</text></svg>'
    )
    return "".join(parts)


def _category_bars(summary):
    by_cat = summary.get("by_category") or {}
    if not by_cat:
        return '<div class="empty-state">Không có lỗ hổng nào đang kích hoạt.</div>'
    mx = max(by_cat.values()) or 1
    rows = []
    for cat, count in sorted(by_cat.items(), key=lambda kv: (-kv[1], kv[0])):
        pct = max(6, int(round(100 * count / mx)))
        rows.append(
            f'<div class="bar-row">'
            f'<div class="bar-head"><span>{_e(cat)}</span><b>{count}</b></div>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{pct}%"></div></div>'
            f'</div>'
        )
    return '<div class="bars">' + "".join(rows) + "</div>"


_DASHBOARD_CSS = """
:root {
  --bg: #f8fafc;
  --fg: #0f172a;
  --mut: #64748b;
  --line: #e2e8f0;
  --card: #ffffff;
  --card-alt: #f1f5f9;
  --accent: #2563eb;
  --accent-soft: rgba(37, 99, 235, 0.10);
  --pass: #16a34a;
  --pass-soft: rgba(22, 163, 74, 0.12);
  --fail: #dc2626;
  --fail-soft: rgba(220, 38, 38, 0.10);
  --warn: #d97706;
  --warn-soft: rgba(217, 119, 6, 0.12);
  --shadow: 0 1px 3px rgba(15, 23, 42, 0.06), 0 1px 2px rgba(15, 23, 42, 0.04);
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #0b1120;
    --fg: #f1f5f9;
    --mut: #94a3b8;
    --line: #1e293b;
    --card: #111827;
    --card-alt: #1e293b;
    --accent: #60a5fa;
    --accent-soft: rgba(96, 165, 250, 0.14);
    --pass: #22c55e;
    --pass-soft: rgba(34, 197, 94, 0.14);
    --fail: #ef4444;
    --fail-soft: rgba(239, 68, 68, 0.14);
    --warn: #f59e0b;
    --warn-soft: rgba(245, 158, 11, 0.14);
    --shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
  }
}
:root[data-theme="dark"] {
  --bg: #0b1120;
  --fg: #f1f5f9;
  --mut: #94a3b8;
  --line: #1e293b;
  --card: #111827;
  --card-alt: #1e293b;
  --accent: #60a5fa;
  --accent-soft: rgba(96, 165, 250, 0.14);
  --pass: #22c55e;
  --pass-soft: rgba(34, 197, 94, 0.14);
  --fail: #ef4444;
  --fail-soft: rgba(239, 68, 68, 0.14);
  --warn: #f59e0b;
  --warn-soft: rgba(245, 158, 11, 0.14);
  --shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
}
*, *::before, *::after { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px 16px 48px;
  font: 14px/1.55 "Inter", "Segoe UI", system-ui, -apple-system, sans-serif;
  background: var(--bg);
  color: var(--fg);
}
.container { max-width: 1220px; margin: 0 auto; }
.topbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
  margin-bottom: 20px;
}
.title-wrap h1 {
  margin: 0 0 6px;
  font-size: 24px;
  font-weight: 700;
  letter-spacing: -0.02em;
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}
.meta {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  color: var(--mut);
  font-size: 13px;
}
.meta code {
  background: var(--card-alt);
  padding: 2px 6px;
  border-radius: 6px;
  color: var(--fg);
}
.actions { display: flex; gap: 8px; align-items: center; }
.btn {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 7px 12px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--card);
  color: var(--fg);
  font: inherit;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  text-decoration: none;
  box-shadow: var(--shadow);
}
.btn:hover { border-color: var(--accent); color: var(--accent); }
.gate-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 12px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.04em;
  color: #fff;
}
.gate-pill.pass { background: var(--pass); }
.gate-pill.fail { background: var(--fail); }

.banner {
  border-radius: 12px;
  padding: 14px 18px;
  margin-bottom: 20px;
  border: 1px solid var(--line);
}
.banner.pass { background: var(--pass-soft); border-color: rgba(22, 163, 74, 0.28); }
.banner.fail { background: var(--fail-soft); border-color: rgba(220, 38, 38, 0.28); }
.banner.warn { background: var(--warn-soft); border-color: rgba(217, 119, 6, 0.30); }
.banner-title { font-weight: 700; margin-bottom: 4px; }
.banner ul { margin: 6px 0 0 18px; padding: 0; }
.banner li { margin: 2px 0; }

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-bottom: 20px;
}
.kpi {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 12px;
  padding: 14px 16px;
  box-shadow: var(--shadow);
  position: relative;
  overflow: hidden;
}
.kpi::before {
  content: "";
  position: absolute;
  top: 0; left: 0; right: 0;
  height: 3px;
  background: var(--kpi-color, var(--accent));
}
.kpi-label { font-size: 12px; font-weight: 600; color: var(--mut); text-transform: uppercase; letter-spacing: 0.04em; }
.kpi-val { font-size: 28px; font-weight: 700; margin-top: 4px; line-height: 1.15; }
.kpi-sub { font-size: 12px; color: var(--mut); margin-top: 4px; }

.grid-2 {
  display: grid;
  grid-template-columns: minmax(0, 1.45fr) minmax(0, 1fr);
  gap: 16px;
  margin-bottom: 16px;
}
@media (max-width: 900px) {
  .grid-2 { grid-template-columns: 1fr; }
}
.panel {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: 14px;
  padding: 18px 20px;
  box-shadow: var(--shadow);
  margin-bottom: 16px;
}
.panel-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  margin-bottom: 14px;
}
.panel h2 {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
}
.panel-sub { font-size: 12px; color: var(--mut); }

.scroll { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 13px; }
th, td {
  text-align: left;
  padding: 10px 10px;
  border-bottom: 1px solid var(--line);
  vertical-align: top;
}
th {
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--mut);
  font-weight: 700;
  background: var(--card-alt);
  white-space: nowrap;
}
tbody tr:hover { background: var(--card-alt); }
tbody tr.suppressed-row { opacity: 0.65; }

.sev {
  display: inline-block;
  color: #fff;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.03em;
}
.badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 11px;
  font-weight: 600;
  background: var(--card-alt);
  color: var(--fg);
  border: 1px solid var(--line);
}
.badge.ok { background: var(--pass-soft); color: var(--pass); border-color: transparent; }
.badge.warn { background: var(--warn-soft); color: var(--warn); border-color: transparent; }
.badge.err { background: var(--fail-soft); color: var(--fail); border-color: transparent; }
.badge.multi { background: var(--accent-soft); color: var(--accent); border-color: transparent; }

.loc-code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  background: var(--card-alt);
  padding: 2px 6px;
  border-radius: 5px;
  word-break: break-word;
}
.fp-btn {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 11px;
  background: var(--card-alt);
  color: var(--mut);
  border: 1px solid var(--line);
  border-radius: 6px;
  padding: 3px 7px;
  cursor: pointer;
}
.fp-btn:hover { border-color: var(--accent); color: var(--accent); }
.desc-sub { color: var(--mut); font-size: 12px; margin-top: 3px; }
.rem-note { color: var(--pass); font-size: 12px; margin-top: 4px; }
.sup-note { color: var(--warn); font-size: 12px; margin-top: 3px; font-style: italic; }

.toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  margin-bottom: 12px;
}
.input, .select {
  padding: 7px 11px;
  border-radius: 8px;
  border: 1px solid var(--line);
  background: var(--bg);
  color: var(--fg);
  font: inherit;
  font-size: 13px;
}
.input { flex: 1 1 220px; min-width: 180px; }
.chip-group { display: flex; flex-wrap: wrap; gap: 6px; }
.chip {
  padding: 5px 10px;
  border-radius: 999px;
  border: 1px solid var(--line);
  background: var(--bg);
  color: var(--mut);
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}
.chip.active {
  background: var(--accent);
  color: #fff;
  border-color: var(--accent);
}
.toggle-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: var(--mut);
  cursor: pointer;
}

.bars { display: flex; flex-direction: column; gap: 10px; }
.bar-head { display: flex; justify-content: space-between; font-size: 13px; margin-bottom: 4px; }
.bar-track { height: 8px; background: var(--card-alt); border-radius: 999px; overflow: hidden; }
.bar-fill { height: 100%; background: var(--accent); border-radius: 999px; }

.gt-hit { color: var(--pass); font-weight: 700; text-align: center; }
.gt-miss { color: var(--mut); text-align: center; }
.empty-state { padding: 20px; text-align: center; color: var(--mut); font-size: 13px; }
svg { width: 100%; height: auto; display: block; }
.footer { text-align: center; color: var(--mut); font-size: 12px; margin-top: 24px; }
"""

_DASHBOARD_JS = """
(function() {
  const root = document.documentElement;
  const themeBtn = document.getElementById('themeToggle');
  try {
    const saved = localStorage.getItem('sec-dash-theme');
    if (saved) root.setAttribute('data-theme', saved);
  } catch (_) {}
  if (themeBtn) {
    themeBtn.addEventListener('click', function() {
      const current = root.getAttribute('data-theme');
      const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
      const next = current ? (current === 'dark' ? 'light' : 'dark') : (prefersDark ? 'light' : 'dark');
      root.setAttribute('data-theme', next);
      try { localStorage.setItem('sec-dash-theme', next); } catch (_) {}
    });
  }

  const search = document.getElementById('findingSearch');
  const toolSelect = document.getElementById('toolFilter');
  const showSup = document.getElementById('showSuppressed');
  const chips = Array.from(document.querySelectorAll('.chip[data-sev]'));
  const rows = Array.from(document.querySelectorAll('#findingsBody tr[data-sev]'));
  const countEl = document.getElementById('visibleCount');
  let activeSev = 'all';

  function applyFilter() {
    const q = (search ? search.value : '').trim().toLowerCase();
    const tool = toolSelect ? toolSelect.value : 'all';
    const includeSup = showSup ? showSup.checked : true;
    let shown = 0;
    rows.forEach(function(tr) {
      const sev = tr.getAttribute('data-sev');
      const tools = (tr.getAttribute('data-tools') || '').split(',');
      const sup = tr.getAttribute('data-suppressed') === '1';
      const text = tr.textContent.toLowerCase();
      const ok = (activeSev === 'all' || sev === activeSev)
        && (tool === 'all' || tools.includes(tool))
        && (includeSup || !sup)
        && (!q || text.includes(q));
      tr.style.display = ok ? '' : 'none';
      if (ok) shown += 1;
    });
    if (countEl) countEl.textContent = shown + ' / ' + rows.length + ' phát hiện';
  }

  chips.forEach(function(btn) {
    btn.addEventListener('click', function() {
      chips.forEach(function(b) { b.classList.remove('active'); });
      btn.classList.add('active');
      activeSev = btn.getAttribute('data-sev');
      applyFilter();
    });
  });
  if (search) search.addEventListener('input', applyFilter);
  if (toolSelect) toolSelect.addEventListener('change', applyFilter);
  if (showSup) showSup.addEventListener('change', applyFilter);

  document.querySelectorAll('.fp-btn').forEach(function(btn) {
    btn.addEventListener('click', function() {
      const fp = btn.getAttribute('data-fp');
      if (navigator.clipboard && fp) {
        navigator.clipboard.writeText(fp).then(function() {
          const orig = btn.textContent;
          btn.textContent = 'Đã chép';
          setTimeout(function() { btn.textContent = orig; }, 1200);
        });
      }
    });
  });
  applyFilter();
})();
"""


def _tool_status_badge(st: str) -> str:
    if st in TOOL_STATUS_LABEL:
        label, cls = TOOL_STATUS_LABEL[st]
    elif st.startswith("error"):
        label, cls = st, "err"
    else:
        label, cls = st, "warn"
    return f'<span class="badge {cls}">{_e(label)}</span>'


def render_dashboard(report, history, evaluation=None):
    s, g, c = report["summary"], report["gate"], report["summary"]["counts"]
    b = report["build"]

    # KPI cards
    raw_total = s.get("raw_total", len(report["findings"]))
    dedupe_sub = f"{raw_total} thô → {len(report['findings'])} sau gộp ({s.get('dedupe_rate', 0):.0%})"
    kpi_items = [
        ("Điểm rủi ro", s["risk"], f"{s['total']} lỗi đang kích hoạt", "#2563eb"),
        ("Critical", c["critical"], "Mức nghiêm trọng tối đa", SEV_COLOR["critical"]),
        ("High", c["high"], "Cần ưu tiên xử lý ngay", SEV_COLOR["high"]),
        ("Medium", c["medium"], "Cần lên kế hoạch vá", SEV_COLOR["medium"]),
        ("Low / Info", c["low"] + c["info"], f"{c['low']} Low · {c['info']} Info", SEV_COLOR["low"]),
        ("Đa công cụ", s["confirmed_multi_tool"], dedupe_sub, "#7c3aed"),
    ]
    kpi_html = "".join(
        f'<div class="kpi" style="--kpi-color:{color}">'
        f'<div class="kpi-label">{_e(label)}</div>'
        f'<div class="kpi-val" style="color:{color}">{_e(val)}</div>'
        f'<div class="kpi-sub">{_e(sub)}</div>'
        f'</div>'
        for label, val, sub, color in kpi_items
    )

    # Gate banner
    if g["passed"]:
        banner_html = (
            '<div class="banner pass">'
            '<div class="banner-title">✅ Quality Gate ĐẠT (PASSED)</div>'
            '<div>Không phát hiện vi phạm ngưỡng bảo mật trong chính sách hiện hành.</div>'
            '</div>'
        )
    else:
        reasons_li = "".join(f"<li>{_e(r)}</li>" for r in g["reasons"])
        banner_html = (
            '<div class="banner fail">'
            '<div class="banner-title">🚫 Quality Gate KHÔNG ĐẠT (FAILED)</div>'
            f'<ul>{reasons_li}</ul>'
            '</div>'
        )
    warnings = report.get("baseline_warnings") or []
    if warnings:
        warn_li = "".join(
            f'<li><code>{_e(w["fingerprint"])}</code> — hết hạn: <b>{_e(w["expires"])}</b> '
            f'(phụ trách: {_e(w.get("owner") or "chưa rõ")})</li>'
            for w in warnings
        )
        banner_html += (
            '<div class="banner warn">'
            '<div class="banner-title">⚠️ Cảnh báo ngoại lệ Baseline sắp/đã hết hạn</div>'
            f'<ul>{warn_li}</ul>'
            '</div>'
        )

    # Tool table
    tool_rows = "".join(
        f'<tr>'
        f'<td><b>{_e(t)}</b></td>'
        f'<td>{_tool_status_badge(st)}</td>'
        f'<td>{s["by_tool"].get(t, 0)}</td>'
        f'<td>{_e(report["timings"].get(t, "n/a"))}</td>'
        f'</tr>'
        for t, st in report["tools"].items()
    )

    # Findings table
    sorted_findings = sorted(report["findings"], key=lambda x: (x["suppressed"], -x["score"]))
    finding_rows = []
    for f in sorted_findings:
        loc = _loc(f)
        sev = f["severity"]
        tools_list = f.get("tools") or [f.get("tool", "")]
        multi_badge = (
            f'<span class="badge multi" title="Xác nhận bởi nhiều công cụ">✓ {len(tools_list)} công cụ</span> '
            if len(tools_list) >= 2
            else ""
        )
        cwe_html = f'<span class="badge">{_e(f["cwe"])}</span> ' if f.get("cwe") else ""
        desc_text = (f.get("description") or "").strip()
        desc_html = f'<div class="desc-sub">{_e(desc_text[:180])}</div>' if desc_text else ""
        rem_text = (f.get("remediation") or remediation_for(f["category"])).strip()
        rem_html = f'<div class="rem-note">💡 <b>Khắc phục:</b> {_e(rem_text)}</div>' if rem_text else ""
        sup_html = (
            f'<div class="sup-note">Đã chấp nhận rủi ro (baseline): {_e(f["suppress_reason"])}</div>'
            if f["suppressed"]
            else ""
        )
        tr_cls = ' class="suppressed-row"' if f["suppressed"] else ""
        fp = f.get("fingerprint", "")
        finding_rows.append(
            f'<tr{tr_cls} data-sev="{_e(sev)}" data-tools="{_e(",".join(tools_list))}" '
            f'data-suppressed="{"1" if f["suppressed"] else "0"}">'
            f'<td><b>{f["score"]}</b></td>'
            f'<td><span class="sev" style="background:{SEV_COLOR.get(sev, "#64748b")}">'
            f'{_e(SEV_LABEL.get(sev, sev))}</span></td>'
            f'<td><span class="badge">{_e(f["category"])}</span></td>'
            f'<td><code class="loc-code">{_e(loc)}</code></td>'
            f'<td><div><b>{_e(f["title"][:130])}</b></div>{desc_html}{rem_html}{sup_html}</td>'
            f'<td>{multi_badge}{_e(", ".join(tools_list))}</td>'
            f'<td>{cwe_html}<span class="panel-sub">{_e(f["owasp"])}</span></td>'
            f'<td><button type="button" class="fp-btn" data-fp="{_e(fp)}" title="Bấm để sao chép fingerprint">'
            f'{_e(fp)}</button></td>'
            f'</tr>'
        )
    findings_body = (
        "".join(finding_rows)
        if finding_rows
        else '<tr><td colspan="8"><div class="empty-state">Không có lỗ hổng nào được ghi nhận.</div></td></tr>'
    )

    tool_options = "".join(f'<option value="{_e(t)}">{_e(t)}</option>' for t in report["tools"])

    # Ground truth evaluation section
    eval_html = ""
    if evaluation:
        tools = list(evaluation["per_tool"])
        er = "".join(
            f'<tr><td><b>{_e(r["id"])}</b> {_e(r["name"])}</td>'
            + "".join(
                f'<td class="{"gt-hit" if t in r["detected_by"] else "gt-miss"}">'
                f'{"✔" if t in r["detected_by"] else "–"}</td>'
                for t in tools
            )
            + "</tr>"
            for r in evaluation["rows"]
        )
        pt = "".join(
            f'<tr><td><b>{_e(t)}</b></td><td>{m["detected"]}/{evaluation["total"]}</td>'
            f'<td><b>{m["recall"]:.0%}</b></td><td>{m.get("precision", 0):.0%}</td>'
            f'<td>{m.get("f1", 0):.0%}</td><td>{m["findings"]}</td><td>{m["unmapped"]}</td></tr>'
            for t, m in evaluation["per_tool"].items()
        )
        missed_txt = ""
        if evaluation.get("missed"):
            missed_items = ", ".join(f'{r["id"]} ({r["name"]})' for r in evaluation["missed"])
            missed_txt = (
                f'<p class="panel-sub" style="margin-top:10px">'
                f'⚠️ <b>Lỗ hổng chưa phát hiện tự động (cần review / test hồi quy bảo mật):</b> {_e(missed_items)}</p>'
            )
        eval_badge = (
            f'Recall: {evaluation["combined_detected"]}/{evaluation["total"]} ({evaluation["combined_recall"]:.0%}) · '
            f'Precision: {evaluation.get("combined_precision", 0):.0%} · '
            f'F1: {evaluation.get("combined_f1", 0):.0%} · '
            f'Giảm trùng lặp: {evaluation.get("dedupe_rate", 0):.0%}'
        )
        eval_html = (
            '<div class="panel">'
            '<div class="panel-head">'
            '<h2>Đánh giá độ phủ so với Ground Truth</h2>'
            f'<span class="badge multi">{_e(eval_badge)}</span>'
            '</div>'
            '<div class="grid-2">'
            '<div class="scroll"><table><thead><tr><th>Lỗ hổng mẫu</th>'
            + "".join(f'<th style="text-align:center">{_e(t)}</th>' for t in tools)
            + f'</tr></thead><tbody>{er}</tbody></table></div>'
            '<div class="scroll"><table><thead><tr><th>Công cụ</th><th>Phát hiện</th>'
            '<th>Recall</th><th>Precision</th><th>F1</th><th>Tổng</th><th>Ngoài GT</th></tr></thead>'
            f'<tbody>{pt}</tbody></table>{missed_txt}</div>'
            '</div></div>'
        )

    # History table
    hist_rows = []
    for r in reversed(history[-15:]):
        hist_badge = (
            '<span class="badge ok">PASSED</span>'
            if r["gate"]
            else '<span class="badge err">FAILED</span>'
        )
        hist_rows.append(
            f'<tr><td><b>#{_e(r["build"])}</b></td><td>{_e(r["time"])}</td>'
            f'<td><code>{_e(r["commit"])}</code></td>'
            f'<td>{r["counts"]["critical"]} / {r["counts"]["high"]} / {r["counts"]["medium"]} / {r["counts"]["low"]}</td>'
            f'<td><b>{r["risk"]}</b></td>'
            f'<td>{hist_badge}</td></tr>'
        )
    hist_rows = "".join(hist_rows)

    run_btn = (
        f'<a class="btn" href="{_e(report["run_url"])}" target="_blank" rel="noopener">Xem CI Run ↗</a>'
        if report.get("run_url")
        else ""
    )

    gate_cls = "pass" if g["passed"] else "fail"
    gate_text = "PASSED" if g["passed"] else "FAILED"

    return (
        '<!doctype html><html lang="vi"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<title>Báo cáo Bảo mật — {_e(report["target"])}</title>'
        f'<style>{_DASHBOARD_CSS}</style></head><body>'
        '<div class="container">'
        '<header class="topbar">'
        '<div class="title-wrap">'
        f'<h1>Security Dashboard — {_e(report["target"])} '
        f'<span class="gate-pill {gate_cls}">{gate_text}</span></h1>'
        '<div class="meta">'
        f'<span>Build <b>#{_e(b["build"])}</b></span>'
        f'<span>Nhánh <code>{_e(b["branch"])}@{_e(b["commit"])}</code></span>'
        f'<span>Cập nhật: {_e(b["time"])}</span>'
        '</div></div>'
        '<div class="actions">'
        f'{run_btn}'
        '<button type="button" class="btn" id="themeToggle">🌓 Giao diện</button>'
        '</div></header>'
        f'{banner_html}'
        f'<section class="kpi-grid">{kpi_html}</section>'
        '<section class="grid-2">'
        '<div class="panel"><div class="panel-head"><h2>Xu hướng lỗi theo build</h2>'
        '<span class="panel-sub">Tối đa 20 lần chạy gần nhất</span></div>'
        f'{_trend_svg(history)}</div>'
        '<div class="panel"><div class="panel-head"><h2>Phân bố theo nhóm lỗi</h2>'
        '<span class="panel-sub">Các lỗi đang kích hoạt</span></div>'
        f'{_category_bars(s)}</div>'
        '</section>'
        '<section class="panel"><div class="panel-head"><h2>Trạng thái công cụ quét</h2>'
        '<span class="panel-sub">Cơ chế fail-closed khi thiếu báo cáo bắt buộc</span></div>'
        '<div class="scroll"><table><thead><tr><th>Công cụ</th><th>Trạng thái</th>'
        '<th>Số phát hiện</th><th>Thời gian (giây)</th></tr></thead>'
        f'<tbody>{tool_rows}</tbody></table></div></section>'
        '<section class="panel">'
        '<div class="panel-head"><h2>Chi tiết phát hiện lỗ hổng</h2>'
        '<span class="panel-sub" id="visibleCount"></span></div>'
        '<div class="toolbar">'
        '<input type="search" id="findingSearch" class="input" placeholder="Tìm theo mô tả, vị trí, OWASP, fingerprint...">'
        '<select id="toolFilter" class="select" aria-label="Lọc theo công cụ">'
        f'<option value="all">Tất cả công cụ</option>{tool_options}</select>'
        '<div class="chip-group">'
        '<button type="button" class="chip active" data-sev="all">Tất cả</button>'
        '<button type="button" class="chip" data-sev="critical">Critical</button>'
        '<button type="button" class="chip" data-sev="high">High</button>'
        '<button type="button" class="chip" data-sev="medium">Medium</button>'
        '<button type="button" class="chip" data-sev="low">Low</button>'
        '</div>'
        '<label class="toggle-label"><input type="checkbox" id="showSuppressed" checked> Hiện baseline</label>'
        '</div>'
        '<div class="scroll"><table><thead><tr>'
        '<th>Điểm</th><th>Mức độ</th><th>Nhóm</th><th>Vị trí</th>'
        '<th>Mô tả &amp; Khuyến nghị</th><th>Công cụ</th><th>CWE / OWASP</th><th>Fingerprint</th>'
        f'</tr></thead><tbody id="findingsBody">{findings_body}</tbody></table></div>'
        '</section>'
        f'{eval_html}'
        '<section class="panel"><div class="panel-head"><h2>Lịch sử build gần đây</h2>'
        '<span class="panel-sub">C / H / M / L: Critical / High / Medium / Low</span></div>'
        '<div class="scroll"><table><thead><tr>'
        '<th>Build</th><th>Thời gian (UTC)</th><th>Commit</th><th>C / H / M / L</th><th>Risk</th><th>Gate</th>'
        f'</tr></thead><tbody>{hist_rows}</tbody></table></div></section>'
        '<footer class="footer">Sinh tự động bởi <b>security-aggregator</b> · DevSecOps CI/CD Pipeline</footer>'
        '</div>'
        f'<script>{_DASHBOARD_JS}</script></body></html>'
    )


def render_index(entries):
    """Trang chủ: so sánh bản có lỗi vs bản đã sửa. entries = [(target, latest_record, link)]."""
    cards = []
    rows = []
    for t, r, link in entries:
        c = r["counts"]
        passed = bool(r["gate"])
        pill = '<span class="gate-pill pass">PASSED</span>' if passed else '<span class="gate-pill fail">FAILED</span>'
        cards.append(
            f'<div class="kpi" style="--kpi-color:{"#16a34a" if passed else "#dc2626"}">'
            f'<div class="kpi-label">{_e(t)}</div>'
            f'<div class="kpi-val" style="font-size:22px;margin:8px 0">{pill}</div>'
            f'<div class="kpi-sub">Risk: <b>{r["risk"]}</b> · Build #{_e(r["build"])} · '
            f'<a href="{_e(link)}" style="color:var(--accent);font-weight:600">Xem chi tiết →</a></div>'
            f'</div>'
        )
        gate_badge = (
            '<span class="badge ok">✅ PASSED</span>'
            if passed
            else '<span class="badge err">🚫 FAILED</span>'
        )
        rows.append(
            f'<tr>'
            f'<td><a href="{_e(link)}" style="color:var(--accent);font-weight:700;text-decoration:none">{_e(t)}</a></td>'
            f'<td>{c["critical"]}</td><td>{c["high"]}</td><td>{c["medium"]}</td><td>{c["low"]}</td>'
            f'<td><b>{r["risk"]}</b></td>'
            f'<td>{gate_badge}</td>'
            f'<td>#{_e(r["build"])}</td>'
            f'<td>{_e(r.get("time", ""))}</td>'
            f'</tr>'
        )

    body_rows = (
        "".join(rows)
        if rows
        else '<tr><td colspan="9"><div class="empty-state">Chưa có dữ liệu ứng dụng nào.</div></td></tr>'
    )

    return (
        '<!doctype html><html lang="vi"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>DevSecOps Security Dashboard</title>'
        f'<style>{_DASHBOARD_CSS}</style></head><body>'
        '<div class="container" style="max-width:980px">'
        '<header class="topbar">'
        '<div class="title-wrap">'
        '<h1>DevSecOps Security Dashboard</h1>'
        '<div class="meta">So sánh kết quả kiểm thử bảo mật tự động giữa bản có lỗi '
        '(<code>vulnerable-app</code>) và bản đã khắc phục (<code>secure-app</code>).</div>'
        '</div>'
        '<div class="actions"><button type="button" class="btn" id="themeToggle">🌓 Giao diện</button></div>'
        '</header>'
        f'<section class="kpi-grid">{"".join(cards)}</section>'
        '<section class="panel">'
        '<div class="panel-head"><h2>Bảng tổng hợp theo ứng dụng</h2>'
        '<span class="panel-sub">Bấm vào tên ứng dụng để xem dashboard chi tiết</span></div>'
        '<div class="scroll"><table><thead><tr>'
        '<th>Ứng dụng</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th>'
        '<th>Risk</th><th>Gate</th><th>Build</th><th>Thời gian</th>'
        f'</tr></thead><tbody>{body_rows}</tbody></table></div>'
        '</section>'
        '<footer class="footer">Sinh tự động bởi <b>security-aggregator</b> · DevSecOps CI/CD Pipeline</footer>'
        '</div>'
        f'<script>{_DASHBOARD_JS}</script></body></html>'
    )
