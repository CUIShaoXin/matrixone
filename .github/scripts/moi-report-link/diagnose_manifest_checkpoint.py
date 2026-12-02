"""Read-only, sanitized view of the current same-batch component checkpoint."""
import datetime as dt
import json
import os
from pathlib import Path

import cloud_preflight as preflight
from cloud_daily import DailyAPI
from api_port_review import llm_calls
from daily_delivery import verify_send


def optional_json(objects, key):
    try:
        return json.loads(objects.call('GET', key)[2])
    except RuntimeError as exc:
        if str(exc) == 'minio_http_404':
            return None
        raise


def task_observation(api, task_id):
    task = api.rpc('tasks/get', {'id': task_id}, str(__import__('uuid').uuid4()))
    status = task.get('status', {})
    reason = status.get('reason_display') or task.get('reason_display') or {}
    history = task.get('history') or []
    artifacts = task.get('artifacts') or []
    return dict(state=status.get('state'), reason=reason.get('i18n_key'),
                history=[dict(type=e.get('type'), model=e.get('model'), status=e.get('status'))
                         for e in history[-4:]],
                artifact_types=[dict(type=a.get('type'), mime_type=a.get('mime_type')) for a in artifacts])


def delivery_observation(api, objects, date):
    base = 'daily/' + date.replace('-', '') + '/'
    claim = optional_json(objects, base + 'delivery-claim.json')
    complete = optional_json(objects, base + 'delivery-completed.json')
    receipt = optional_json(objects, base + 'native-delivery-receipt.json')
    result = dict(claim_exists=claim is not None,
                  completion_exists=complete is not None,
                  native_receipt=receipt)
    if complete:
        result['completion'] = dict(task_id=complete.get('task_id'),
                                    tool_call_id=complete.get('tool_call_id'),
                                    sent_at_utc=complete.get('sent_at_utc'),
                                    successful_send_count=complete.get('successful_send_count'))
    if not claim:
        return result
    result['claim'] = dict(task_id=claim.get('task_id'), owner=claim.get('owner'),
                           at_utc=claim.get('at_utc'),
                           publication_file_id=claim.get('publication_file_id'),
                           content_sha256=claim.get('content_sha256'))
    task = api.rpc('tasks/get', {'id': claim['task_id']}, str(__import__('uuid').uuid4()))
    result['task'] = task_observation(api, claim['task_id'])
    if task.get('status', {}).get('state') == 'completed':
        try:
            verified = verify_send(task, claim)
        except Exception as exc:
            result['send_verification'] = dict(verified=False, error_type=type(exc).__name__,
                                               safe_code=str(exc) if isinstance(exc, ValueError) else None)
        else:
            result['send_verification'] = dict(
                verified=True, tool_call_id=verified.get('tool_call_id'),
                sent_at_utc=verified.get('sent_at_utc'),
                successful_send_count=verified.get('successful_send_count'))
    return result


def main():
    date = os.environ.get('MATRIX_EXPECTED_REPORT_DATE') or dt.datetime.now(preflight.LOCAL).date().isoformat()
    run_id = os.environ.get('MATRIX_PIPELINE_RESUME_RUN_ID') or 'daily-' + date.replace('-', '')
    api = DailyAPI(os.environ['MOI_API_KEY'])
    objects = preflight.Objects.from_workspace(api)
    key = 'receipts/' + date.replace('-', '') + '/pipeline-' + run_id + '/components/checkpoint.json'
    checkpoint = json.loads(objects.call('GET', key)[2])
    repositories = {}
    for name, saved in checkpoint.get('repositories', {}).items():
        pending = saved.get('manifest_upload_pending') or {}
        stages = {}
        for label, stage in saved.get('stages', {}).items():
            stages[label] = dict(status=stage.get('status'), cleanup=stage.get('cleanup', {}).get('status'))
        repositories[name] = dict(
            saved_keys=sorted(saved.keys()),
            manifest_count=len(saved.get('manifests', [])),
            manifest_import_complete=saved.get('manifest_import_complete') is True,
            pending_name=pending.get('name'), pending_path=pending.get('path'),
            pending_status=pending.get('status'),
            pending_has_file_id=bool(pending.get('file_id')),
            attach_attempted=bool(pending.get('attach_attempted')),
            accepted=saved.get('accepted') is True,
            content_accepted=saved.get('content_accepted') is True,
            stages=stages,
        )
    stages = {}
    for label, stage in checkpoint.get('stages', {}).items():
        stages[label] = dict(status=stage.get('status'), workflow_id=stage.get('workflow_id'),
                             execution_id=stage.get('execution_id'), lifecycle_version=stage.get('lifecycle_version'),
                             deployment_lookup_recovery=stage.get('deployment_lookup_recovery'),
                             result_read_recovery=stage.get('result_read_recovery'),
                             workflow_identity_recovery=stage.get('workflow_identity_recovery'),
                             output_cache_recovery=stage.get('output_cache_recovery'),
                             cleanup=stage.get('cleanup', {}).get('status'))
    upload_intents = {}
    for kind in ('queries', 'advisories'):
        base = 'receipts/' + date.replace('-', '') + '/pipeline-' + run_id + '/components/matrixflow-' + kind
        intent = optional_json(objects, base + '-upload-intent.json')
        artifact = optional_json(objects, base + '-upload-intent.json-artifact.json')
        upload_intents[kind] = dict(
            intent_exists=intent is not None,
            submission_attempted=(intent or {}).get('submission_attempted'),
            intent_name=(intent or {}).get('name'),
            artifact=artifact,
        )
    result = dict(date=date, run_id=run_id, checkpoint_scope=checkpoint.get('scope'),
                  checkpoint_keys=sorted(checkpoint.keys()),
                  published=checkpoint.get('published') is True,
                  publication_file_id=checkpoint.get('publication_file_id'),
                  content_recovery=checkpoint.get('content_recovery') is True,
                  ready=optional_json(objects, 'daily/' + date.replace('-', '') + '/ready.json'),
                  repositories=repositories, stages=stages, upload_intents=upload_intents,
                  sent=checkpoint.get('sent') is True)
    review = optional_json(objects, 'receipts/' + date.replace('-', '') + '/pipeline-' + run_id + '/reviews/checkpoint.json') or {}
    focus_tasks = {}
    for label, saved in (review.get('model_tasks') or {}).items():
        if 'component_focus' not in label:
            continue
        focus_tasks[label] = dict(status=saved.get('status'), task_id=saved.get('task_id'),
                                  attempts=[dict(number=a.get('number'), status=a.get('status'),
                                                 task_id=a.get('task_id'), retry_authorized=a.get('retry_authorized'),
                                                 recovery_reason=a.get('recovery_reason'), parser_error=a.get('parser_error'),
                                                 model_calls=[dict(model=c.get('model'), status=c.get('status'))
                                                              for c in llm_calls(api.rpc('tasks/get', {'id': a['task_id']}, str(__import__('uuid').uuid4())))],
                                                 observation=task_observation(api, a['task_id'])
                                            if a.get('task_id') else [])
                                            for a in saved.get('attempts', [])])
    result['focus_tasks'] = focus_tasks
    result['delivery'] = delivery_observation(api, objects, date)
    out = Path('out/manifest-checkpoint-status.json')
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(result, ensure_ascii=False), flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
