"""Luu lich su cac lan build (JSON) de ve xu huong tren dashboard."""
import datetime
import json
import os

MAX_BUILDS = 50


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (FileNotFoundError, json.JSONDecodeError):
        return []


def make_record(report):
    env = os.environ
    return {
        "build": env.get("GITHUB_RUN_NUMBER", "local"),
        "time": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M"),
        "commit": env.get("GITHUB_SHA", "")[:7] or "local",
        "branch": env.get("GITHUB_REF_NAME", "local"),
        "counts": report["summary"]["counts"],
        "total": report["summary"]["total"],
        "risk": report["summary"]["risk"],
        "gate": report["gate"]["passed"],
        "timings": report["timings"],
    }


def append(history, record):
    # cung build number -> thay the (vd: re-run job)
    history = [h for h in history if h.get("build") != record["build"] or record["build"] == "local"]
    history.append(record)
    return history[-MAX_BUILDS:]
