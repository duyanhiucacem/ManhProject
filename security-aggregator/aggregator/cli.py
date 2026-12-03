"""CLI: python -m aggregator run|index|notify"""
import argparse
import datetime
import glob
import json
import os
import sys

from . import history as hist
from .dashboard import render_dashboard, render_index, render_summary
from .engine import (
    apply_baseline,
    check_baseline_expiring,
    correlate,
    enrich,
    evaluate_gate,
    load_policy,
    score,
    summarize,
)
from .evaluate import evaluate, to_markdown
from .notify import build_message, send_telegram
from .parsers import load_all
from .routes import RouteIndex
from .sarif import to_sarif


def read_timings(path):
    timings = {}
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if "=" in line:
                    k, v = line.strip().split("=", 1)
                    try:
                        timings[k] = int(v)
                    except ValueError:
                        pass
    return timings


def cmd_run(a):
    os.makedirs(a.out, exist_ok=True)
    route_index = RouteIndex.build(a.source)
    raw_findings, tools_status = load_all(a.raw, a.target, route_index)
    raw_count = len(raw_findings)
    findings = score(apply_baseline(correlate(enrich(raw_findings, route_index)), a.baseline))
    baseline_warnings = check_baseline_expiring(a.baseline)
    policy = load_policy(a.policy)
    gate = evaluate_gate(findings, tools_status, policy)
    timings = read_timings(a.timings)
    env = os.environ
    run_url = (
        f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}"
        if env.get("GITHUB_RUN_ID")
        else ""
    )
    report = {
        "target": a.target,
        "build": {
            "build": env.get("GITHUB_RUN_NUMBER", "local"),
            "branch": env.get("GITHUB_REF_NAME", "local"),
            "commit": (env.get("GITHUB_SHA", "")[:7] or "local"),
            "time": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        },
        "tools": tools_status,
        "timings": timings,
        "gate": gate,
        "baseline_warnings": baseline_warnings,
        "summary": summarize(findings, raw_count=raw_count),
        "run_url": run_url,
        "findings": [f.to_dict() for f in sorted(findings, key=lambda x: -x.score)],
    }
    history = hist.append(hist.load(a.history), hist.make_record(report))
    evaluation = (
        evaluate(findings, a.ground_truth, list(tools_status), raw_count=raw_count)
        if a.ground_truth
        else None
    )
    eval_md = to_markdown(evaluation, timings) if evaluation else ""

    def write(name, content, is_json=False):
        with open(os.path.join(a.out, name), "w", encoding="utf-8") as f:
            if is_json:
                json.dump(content, f, ensure_ascii=False, indent=2)
            else:
                f.write(content)

    write("report.json", report, True)
    write("history.json", history, True)
    write("results.sarif", to_sarif(findings, a.target, route_index), True)
    write("summary.md", render_summary(report, eval_md))
    write("dashboard.html", render_dashboard(report, history, evaluation))
    if evaluation:
        write("evaluation.json", evaluation, True)
        write("evaluation.md", eval_md)
    print(render_summary(report))
    if not gate["passed"] and a.enforce:
        print("\nQuality gate FAILED -> exit 1", file=sys.stderr)
        return 1
    return 0


def cmd_notify(a):
    with open(os.path.join(a.out, "report.json"), encoding="utf-8") as fh:
        report = json.load(fh)
    if a.only_on_fail and report["gate"]["passed"]:
        print("gate passed -> không gửi thông báo")
        return 0
    print("telegram:", send_telegram(build_message(report)))
    return 0


def cmd_index(a):
    entries = []
    for path in sorted(glob.glob(os.path.join(a.history_dir, "*.json"))):
        h = hist.load(path)
        if h:
            t = os.path.splitext(os.path.basename(path))[0]
            entries.append((t, h[-1], f"{t}/"))
    os.makedirs(os.path.dirname(a.output) or ".", exist_ok=True)
    with open(a.output, "w", encoding="utf-8") as fh:
        fh.write(render_index(entries))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="aggregator")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="gom report, chấm điểm, quality gate")
    r.add_argument("--raw", required=True, help="thư mục chứa gitleaks.json, semgrep.json, trivy.json, zap.json")
    r.add_argument("--target", required=True, help="tên thư mục ứng dụng (vulnerable-app | secure-app)")
    r.add_argument("--source", default="", help="thư mục mã nguồn ứng dụng (để ánh xạ dòng code -> endpoint)")
    r.add_argument("--policy", default="security-aggregator/policy.yml")
    r.add_argument("--baseline", default="security-aggregator/baseline.yml")
    r.add_argument("--history", default="history.json")
    r.add_argument("--ground-truth", default="")
    r.add_argument("--timings", default="")
    r.add_argument("--out", default="out")
    r.add_argument("--enforce", action="store_true", help="exit 1 nếu quality gate fail")
    r.set_defaults(fn=cmd_run)
    n = sub.add_parser("notify")
    n.add_argument("--out", default="out")
    n.add_argument("--only-on-fail", action="store_true")
    n.set_defaults(fn=cmd_notify)
    i = sub.add_parser("index")
    i.add_argument("--history-dir", required=True)
    i.add_argument("--output", required=True)
    i.set_defaults(fn=cmd_index)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
