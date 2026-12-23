"""Hand off a verified late daily report to the existing once-only sender."""
import datetime as dt
import json
import os
from pathlib import Path

import daily_delivery as delivery
import daily_supervisor as supervisor


def eligible(status, now):
    local = now.astimezone(delivery.LOCAL)
    return (local.hour >= 10 and status.get('date') == local.date().isoformat()
            and status.get('run_id') == local.strftime('daily-%Y%m%d')
            and status.get('mode') == 'full' and status.get('status') == 'passed'
            and status.get('daily_delivery_readiness_verified') is True
            and status.get('sent') is False and bool(status.get('publication_file_id'))
            and (status.get('same_batch_end_to_end_passed') is True
                 or status.get('content_recovery_ready') is True))


def handoff(status, now):
    if not eligible(status, now):
        print('No late daily report to hand off')
        return 0
    date = status['date']
    api = delivery.DailyAPI(os.environ['MOI_API_KEY'])
    objects = delivery.Objects.from_workspace(api)
    base = 'daily/' + date.replace('-', '')
    pointer = delivery.read_json(objects, base + '/ready.json')
    delivery.require(all(pointer.get(k) == status[k] for k in
                         ('date', 'run_id', 'publication_file_id')),
                     'late_report_pointer_mismatch')
    # The normal sender rechecks the bundle, release time and global claim.
    # Even if another worker wins between reads, only the claim owner can send.
    def invoke_daily(kind, env, timeout, out):
        # Do not start a new day's delivery if midnight passed during preflight.
        delivery.require(env['MATRIX_EXPECTED_REPORT_DATE'] == date,
                         'late_report_day_changed')
        return supervisor.invoke(kind, env, timeout, out)

    result = supervisor.supervise('deliver', run=invoke_daily)
    print(json.dumps(result))
    return 0 if result['status'] == 'passed' else 1


if __name__ == '__main__':
    report = json.loads(Path('out/pipeline/status.json').read_text())
    raise SystemExit(handoff(report, dt.datetime.now(delivery.LOCAL)))
