"""Write sanitized, read-only MinIO capacity statistics for preview artifacts."""
import argparse
import json
import os
from pathlib import Path

from cloud_daily import DailyAPI
from minio_capacity import capacity_report, cleanup_suggestions, markdown
from resilient_storage import Objects


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True)
    parser.add_argument('--prefix', default='')
    args = parser.parse_args()
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    api = DailyAPI(os.environ['MOI_API_KEY'])
    objects = Objects.from_workspace(api)
    report = capacity_report(objects, prefix=args.prefix)
    (out / 'capacity.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    (out / 'cleanup-suggestions.json').write_text(json.dumps(
        cleanup_suggestions(report), ensure_ascii=False, indent=2) + '\n')
    (out / 'capacity.md').write_text(markdown(report))
    print(json.dumps(dict(total_objects=report['total_objects'],
                          total_bytes=report['total_bytes'],
                          human_total_bytes=report['human_total_bytes'],
                          read_only=True, delete_executed=False)))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
