"""Read archived delivery evidence only. No report generation or messaging."""
import datetime as dt
import io
import json
import os
import re
import subprocess
import zipfile
from zoneinfo import ZoneInfo

LOCAL = ZoneInfo("Asia/Shanghai")
BASE = "repos/{}/actions/".format(os.environ.get("GITHUB_REPOSITORY", ""))
WORKFLOW = "moi-daily-cloud-acceptance.yml"


def api(path):
    return subprocess.check_output(["gh", "api", BASE + path], timeout=45)


def items(path, key):
    for page in range(1, 21):
        sep = "&" if "?" in path else "?"
        rows = json.loads(api(f"{path}{sep}per_page=100&page={page}"))[key]
        yield from rows
        if len(rows) < 100:
            return
    raise RuntimeError("Pagination limit reached")


def records(day):
    start = dt.datetime.combine(day, dt.time.min, LOCAL)
    end = start + dt.timedelta(days=1, seconds=-1)
    interval = "..".join(t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                         for t in (start, end))
    for run in items(f"workflows/{WORKFLOW}/runs?branch=main&created={interval}", "workflow_runs"):
        if run["event"] not in ("schedule", "workflow_dispatch"):
            continue
        rid = run["id"]
        for obj in items(f"runs/{rid}/artifacts", "artifacts"):
            for kind, member in (("scan", "pipeline/status.json"), ("delivery", "delivery/status.json")):
                if obj["expired"] or obj["name"] != f"moi-security-{kind}-{rid}-{run['run_attempt']}":
                    continue
                if obj["size_in_bytes"] > 32 * 1024 * 1024:
                    raise ValueError("Oversize archive")
                with zipfile.ZipFile(io.BytesIO(api(f"artifacts/{obj['id']}/zip"))) as z:
                    if member in z.namelist() and z.getinfo(member).file_size <= 1024 * 1024:
                        yield kind, json.loads(z.read(member))


def assess(day, evidence):
    complete = False
    calls = set()
    for kind, row in evidence:
        if row.get("date") != day.isoformat():
            continue
        if kind == "scan":
            complete |= (row.get("status") == "passed" and row.get("content_recovery") is False
                         and all(row.get(k) is True for k in (
                             "same_batch_end_to_end_passed", "knowledge_ingestion_verified",
                             "kb_verified", "daily_delivery_readiness_verified")))
        elif kind == "delivery" and row.get("status") in ("sent_verified", "already_sent"):
            if row.get("sent") is not True or row.get("successful_send_count") != 1:
                return False, "Inconsistent delivery status"
            if not all(row.get(k) for k in ("tool_call_id", "receipt_file_id", "task_id", "sent_at_utc")):
                continue
            stamp = re.sub(r"(\.\d{6})\d+(?=Z|[+-])", r"\1", row["sent_at_utc"])
            sent = dt.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            if sent.tzinfo and sent.astimezone(LOCAL).date() == day:
                calls.add(row["tool_call_id"])
    return complete and len(calls) == 1, f"Full report evidence: {complete}. Distinct verified receipts: {len(calls)}."


if __name__ == "__main__":
    today = dt.datetime.now(LOCAL).date()
    try:
        ok, message = assess(today, records(today))
    except Exception as exc:
        ok, message = False, f"Unable to verify archived status ({type(exc).__name__})."
    print(("::notice::" if ok else "::error::") + str(today) + " " + message)
    raise SystemExit(0 if ok else 1)
