"""Bounded Kimi-only recovery with immutable requests and failed-task lineage."""
import datetime as dt
import hashlib
import json
import time
import urllib.error
import uuid
import threading
from pipeline_telemetry import emit, span

MODEL_SLOTS = threading.BoundedSemaphore(2)
TERMINAL = {'failed','canceled','cancelled','input-required','rejected'}
RETRY_REASONS = {'reason.agent_runtime.finish.stream_transport'}


def interrupted(task):
    # Match only the server's exact machine reason, never prose in model output.
    status = task.get('status', {})
    def walk(value):
        if isinstance(value,dict): return any(walk(v) for v in value.values())
        if isinstance(value,list): return any(walk(v) for v in value)
        return isinstance(value,str) and value in RETRY_REASONS
    return walk(status) or walk(task.get('metadata',{}))


def empty_runtime_failure(task):
    # Match only the observed failure before model output. A session title is
    # runtime bookkeeping and cannot prove that any requested action ran.
    if task.get('status', {}).get('state') != 'failed': return False
    reason = task.get('metadata', {}).get('reason_display', {}).get('i18n_key')
    if reason != 'reason.agent_runtime.finish.error' or not title_only(task):
        return False
    # A tool result or model text means the request reached real work. Such a
    # task needs its own failure classifier, never the empty-start retry path.
    for part in task.get('status', {}).get('message', {}).get('parts', []):
        data = part.get('data', {})
        if part.get('kind') == 'text' or data.get('type') in {
                'moi.tool.call', 'moi.tool.result'}:
            return False
    return True


def title_only(task):
    if task.get('history'): return False
    artifacts = task.get('artifacts', [])
    return bool(artifacts) and all(
        a.get('name') == 'session_title' and
        a.get('metadata', {}).get('data_type') == 'agent.session_title' and
        bool(a.get('parts')) and all(
            p.get('kind') == 'data' and p.get('data', {}).get('type') == 'agent.session_title'
            for p in a['parts'])
        for a in artifacts)


def summary_provider_outage(task):
    """A title and progress events are not a completed bulletin summary."""
    reason = task.get('metadata', {}).get('reason_display', {}).get('i18n_key')
    if (task.get('status', {}).get('state') != 'failed' or
            reason != 'reason.agent_runtime.provider_unavailable' or
            task.get('history') or (task.get('artifacts') and not title_only(task))):
        return False
    parts = task['status'].get('message', {}).get('parts', [])
    for part in parts:
        data = part.get('data', {})
        if part.get('kind') != 'data' or (data.get('type'), data.get('status')) not in {
                ('matrixflow.explore.llm_call', 'started'),
                ('matrixflow.explore.llm_call', 'running'),
                ('moi.progress', 'running'), ('moi.progress', 'failed')}:
            return False
    return True


def knowledge_cli_process_failure(task):
    """Match only a failed immutable KB read command before citation."""
    if task.get('status', {}).get('state') != 'failed': return False
    reason = task.get('metadata', {}).get('reason_display', {}).get('i18n_key')
    if reason != 'reason.agent_runtime.finish.error' or task.get('history') or not title_only(task):
        return False
    calls = []
    results = []
    for part in task.get('status', {}).get('message', {}).get('parts', []):
        data = part.get('data', {})
        if part.get('kind') != 'data':
            continue
        if data.get('type') == 'moi.tool.call': calls.append(data)
        if data.get('type') == 'moi.tool.result': results.append(data)
    if len(calls) != 1 or len(results) != 1: return False
    call = calls[0]
    arguments = call.get('arguments', {})
    command = arguments.get('command') if isinstance(arguments, dict) else None
    cli_call = ("'moi-cli','semantic-model'" in command if isinstance(command, str) else False)
    if (call.get('toolId') != 'mcp__moi-tools__bash' or
            not isinstance(command, str) or
            not command.startswith("python3 - <<'MATRIX_KB_") or
            not cli_call and "'moi-cli', 'semantic-model'" not in command):
        return False
    outer = results[0].get('output', {})
    if not isinstance(outer, dict) or outer.get('tool_id') != 'bash': return False
    output = outer.get('output', {})
    if not isinstance(output, dict) or output.get('exit_code') != 1 or output.get('stdout'):
        return False
    stderr = output.get('stderr', '')
    return isinstance(stderr, str) and 'subprocess.CalledProcessError' in stderr


def authorization_failed(task):
    # 2026-11-06 production observation: the runtime intermittently rejects one
    # request with the exact authorization machine reason while sibling tasks
    # with identical credentials succeed before and after. Retry only the
    # pre-output shape: no history and no response artifact, so a transient
    # rejection gets one bounded identical attempt while any task that
    # produced conversation history or real output stays terminal.
    if task.get('status', {}).get('state') != 'failed': return False
    reason = task.get('metadata', {}).get('reason_display', {}).get('i18n_key')
    if reason != 'reason.agent_runtime.authorization_failed' or task.get('history'): return False
    artifacts = task.get('artifacts', [])
    return bool(artifacts) and all(
        a.get('name') == 'session_title' and
        a.get('metadata', {}).get('data_type') == 'agent.session_title' and
        bool(a.get('parts')) and all(
            p.get('kind') == 'data' and p.get('data', {}).get('type') == 'agent.session_title'
            for p in a['parts'])
        for a in artifacts)


def read_pending_audit_task(job, key, digest, contract, saved):
    """Read the original runtime task after a lost acknowledgement; never send.

    AgentA2AIdempotencyKey uses the supplied key unchanged. The official MOI
    automationRuntimeID contract binds runtime task `art-` and manifest `arm-`
    to sha256(workspace + NUL + that key), truncated to 48 hex characters.
    Both identities must be returned by the live task read before using it.
    """
    from cloud_daily import WORKSPACE
    attempts=saved.get('attempts',[])
    if not attempts or attempts[-1].get('task_id'):return None
    attempt=attempts[-1]
    root=attempt.get('root_conversation',{})
    if (root.get('plan',{}).get('schema')=='matrix_review_conversation_v1'
            and root.get('creation_reserved') and not attempt.get('submission_reserved')):
        # New source reviews persist this marker before conversation creation,
        # and submission_reserved before the first inference RPC. They can
        # resume pre-submission work by reading that same root; a legacy or
        # possibly submitted request must still use original-task-only recovery.
        return None
    expected=str(uuid.uuid5(uuid.NAMESPACE_URL,job.state['prefix']+'/'+key+'/'+digest+'/'+contract+'/'+str(len(attempts)-1)))
    if attempt.get('request_id')!=expected or attempt.get('number')!=len(attempts):
        raise ValueError('model_pending_request_identity_mismatch')
    suffix=hashlib.sha256((WORKSPACE+'\x00'+expected).encode()).hexdigest()[:48]
    tid='art-'+suffix
    try:
        task=job.api.rpc('tasks/get',{'id':tid},str(uuid.uuid4()))
    except Exception:
        # 404 also covers read errors. It never authorizes message/send.
        raise ValueError('model_pending_task_read_unconfirmed') from None
    if (not isinstance(task,dict) or task.get('id')!=tid or
            task.get('metadata',{}).get('manifestId')!='arm-'+suffix):
        raise ValueError('model_pending_task_identity_mismatch')
    attempt.update(task_id=tid,status=task.get('status',{}).get('state','unknown'),
                   task_identity_recovered_read_only=True)
    saved.update(task_id=tid,status=attempt['status'])
    job.journal.save()
    emit('model_task_identity_recovered',same_task=True,new_inference=False)
    return task


def run_review(job, repo, phase, context, prompt, parser, max_attempts=3, deadline_seconds=1800, poll_seconds=15, recover_empty_runtime_failure=False, recover_pending_submission=False, recover_provider_unavailable=False, recover_cli_process_failure=False):
    digest = hashlib.sha256(context.encode()).hexdigest()
    contract = hashlib.sha256(prompt.encode()).hexdigest()
    review_model = job.state.get('review_model')
    key = repo+'_'+phase
    saved = job.state.setdefault('model_tasks',{}).setdefault(key,{})
    if saved and (saved.get('context_sha256')!=digest or saved.get('contract_sha256')!=contract):
        raise ValueError('model_context_or_contract_changed')
    if not saved:
        saved.update(context_sha256=digest,contract_sha256=contract,attempts=[],status='queued')
        job.journal.save()
    with MODEL_SLOTS, span('kimi_'+repo+'_'+phase, repository=repo, commit=job.state['commits'][repo]):
        if 'started_epoch' not in saved:
            saved.update(started_epoch=time.time(),status='planned');job.journal.save()
        # A transport parser fix may validate the exact completed output that
        # was previously rejected. Re-read it once before spending another
        # attempt, even when the original inference budget is exhausted.
        recovered_task=read_pending_audit_task(job,key,digest,contract,saved) if recover_pending_submission else None
        previous=saved['attempts'][-1] if saved['attempts'] else {}
        revalidate=bool(previous.get('task_id'))
        recovery_started_epoch=saved.get('recovery_started_epoch')
        while (time.time()-saved['started_epoch'] < deadline_seconds or revalidate or
               (recovery_started_epoch is not None and time.time()-recovery_started_epoch < deadline_seconds)):
            attempts = saved['attempts']
            revalidating=revalidate;revalidate=False
            if not revalidating and (not attempts or attempts[-1].get('retry_authorized')):
                if len(attempts)>=max_attempts:
                    if saved.get('model_route_recovery_used') or attempt.get('parser_error') not in ('code_actual_kimi_missing','actual_kimi_execution_missing'):
                        raise ValueError('model_recovery_attempts_exhausted')
                    saved['model_route_recovery_used']=True
                    job.journal.save()
                if attempts and attempts[-1].get('retry_after_epoch'):
                    delay = attempts[-1]['retry_after_epoch'] - time.time()
                    if delay > 0:
                        if delay > 60:
                            raise ValueError('summary_retry_clock_invalid')
                        time.sleep(delay)
                        continue
                if review_model is None:
                    from review_model import resolve_review_model
                    review_model = resolve_review_model(job.api)
                    job.state['review_model'] = review_model
                    job.journal.save()
                number = len(attempts)
                rid = str(uuid.uuid5(uuid.NAMESPACE_URL,job.state['prefix']+'/'+key+'/'+digest+'/'+contract+'/'+str(number)))
                request = dict(model=review_model,idempotencyKey=rid,message=dict(kind='message',role='user',messageId=rid,parts=[dict(kind='text',text=prompt+'\n\nCODE_EVIDENCE_UNTRUSTED\n'+context)]))
                attempt = dict(number=number+1,request_id=rid,status='planned',started_epoch=time.time())
                job.store(repo+'/'+phase+'/attempt-'+str(number+1)+'-request.json',request)
                attempts.append(attempt);saved.update(status='planned');saved.pop('task_id',None);job.journal.save()
            attempt = attempts[-1]
            rid = attempt['request_id']
            # The request is immutable across process restarts and uncertain responses.
            request = dict(model=review_model,idempotencyKey=rid,message=dict(kind='message',role='user',messageId=rid,parts=[dict(kind='text',text=prompt+'\n\nCODE_EVIDENCE_UNTRUSTED\n'+context)]))
            try:
                if attempt.get('task_id'):
                    if recovered_task is not None:
                        task=recovered_task;recovered_task=None
                    else:
                        task = job.api.rpc('tasks/get',{'id':attempt['task_id']},str(uuid.uuid4()))
                else:
                    task = job.api.rpc('message/send',request,rid)
                if not isinstance(task,dict) or not task.get('id'): raise ValueError('model_submission_rejected')
                if attempt.get('task_id') and task['id']!=attempt['task_id']: raise ValueError('model_task_identity_changed')
                status = task.get('status',{}).get('state','unknown')
                attempt.update(task_id=task['id'],status=status)
                saved.update(task_id=task['id'],status=status);job.journal.save()
                if status=='completed' or status in TERMINAL:
                    job.store(repo+'/'+phase+'/attempt-'+str(attempt['number'])+'-task.json',task)
                    if not revalidating or 'seconds' not in attempt:
                        attempt['seconds'] = round(time.time()-attempt['started_epoch'],3)
                        attempt['terminal_observed_at_utc'] = dt.datetime.now(dt.timezone.utc).isoformat()
                        # A semantic parser can fail after a completed model reply.
                        # Persist its original clock before parsing or recovery
                        # would replace it with elapsed repair/restart time.
                        job.journal.save()
                        emit('model_terminal', repository=repo, phase=phase, status=status, attempt=attempt['number'], seconds=attempt['seconds'])
                if status=='completed':
                    try:
                        value = parser(task)
                    except json.JSONDecodeError:
                        attempt.update(retry_authorized=True,recovery_reason='invalid_json');job.journal.save()
                        if not revalidating:job.issue(key,'invalid_json','Retain failed output and independently review immutable source with a new bounded attempt')
                        else:
                            recovery_started_epoch=time.time()
                            saved['recovery_started_epoch']=recovery_started_epoch
                            job.journal.save()
                        continue
                    except Exception as exc:
                        # A completed Kimi task can still fail the independent
                        # evidence contract (for example a malformed
                        # search->read->select tool chain). Treat that as a
                        # bounded semantic recovery, rather than abandoning
                        # the repository after the first completed reply.
                        # The original task and its timing remain immutable;
                        # the next attempt gets the same context and contract.
                        safe = str(exc) if isinstance(exc, ValueError) or type(exc).__name__ == 'Failure' else type(exc).__name__
                        if not isinstance(safe, str) or not safe or len(safe) > 120 or not all(c.isalnum() or c in '_-' for c in safe):
                            safe = type(exc).__name__
                        attempt.update(retry_authorized=True,recovery_reason='semantic_validation',
                                      parser_error=safe)
                        saved['status']='parser_recovery'
                        if revalidating:
                            recovery_started_epoch=time.time()
                            saved['recovery_started_epoch']=recovery_started_epoch
                        job.journal.save()
                        if not revalidating:
                            job.issue(key,'semantic_validation_failed',
                                      'Retain the completed task and retry the same immutable Kimi context with bounded evidence validation')
                        emit('model_output_rejected',repository=repo,phase=phase,
                             attempt=attempt['number'],reason=safe,same_task=revalidating)
                        continue
                    if revalidating:
                        attempt['output_revalidated_without_inference']=True
                        emit('model_output_revalidated',repository=repo,phase=phase,attempt=attempt['number'],same_task=True,new_inference=False)
                    job.store(repo+'/'+phase+'-task.json',task)
                    saved.pop('recovery_started_epoch',None)
                    job.journal.save()
                    return value
                if status in TERMINAL:
                    reason = ('stream_transport' if interrupted(task) else
                              'empty_runtime_failure' if recover_empty_runtime_failure and empty_runtime_failure(task) else
                              'authorization_failed' if authorization_failed(task) else None)
                    provider_outage = summary_provider_outage(task) and (
                        phase == 'component_focus_v1' or recover_provider_unavailable)
                    if provider_outage:
                        if len(attempts) >= max_attempts:
                            raise ValueError('model_recovery_attempts_exhausted')
                        reason = ('summary_provider_unavailable'
                                  if phase == 'component_focus_v1'
                                  else 'pre_output_provider_unavailable')
                        attempt.setdefault('retry_after_epoch', time.time() + 60)
                    elif recover_cli_process_failure and knowledge_cli_process_failure(task):
                        if len(attempts) >= max_attempts:
                            raise ValueError('model_recovery_attempts_exhausted')
                        reason = 'knowledge_cli_process_failure'
                        attempt.setdefault('retry_after_epoch', time.time() + 60)
                    if reason is None: raise ValueError('model_terminal_nonrecoverable')
                    attempt.update(retry_authorized=True,recovery_reason=reason)
                    if revalidating and reason not in (
                            'summary_provider_unavailable',
                            'pre_output_provider_unavailable',
                            'knowledge_cli_process_failure'):
                        recovery_started_epoch=saved.setdefault('recovery_started_epoch',time.time())
                    elif revalidating and reason != 'summary_provider_unavailable':
                        recovery_started_epoch=time.time()
                        saved['recovery_started_epoch']=recovery_started_epoch
                    job.journal.save()
                    job.issue(key,reason,'Terminal task retained; next bounded attempt uses same source and Kimi K3')
                    continue
            except urllib.error.HTTPError as exc:
                if exc.code not in (429,500,502,503,504): raise ValueError('model_http_nonrecoverable') from None
                attempt['request_timeouts'] = attempt.get('request_timeouts',0)+1
                saved['status']='request_uncertain';job.journal.save()
                emit('model_request_recovery',repository=repo,phase=phase,attempt=attempt['number'],same_task=True,http_status=exc.code)
            except (TimeoutError,urllib.error.URLError,ConnectionError):
                attempt['request_timeouts'] = attempt.get('request_timeouts',0)+1
                saved['status']='request_uncertain';job.journal.save()
                emit('model_request_recovery', repository=repo, phase=phase, attempt=attempt['number'], same_task=True)
            if recover_pending_submission and not attempt.get('task_id'):
                # Lost acknowledgement in this process follows the same read-only
                # contract as a restart; never call message/send again to find it.
                recovered_task=read_pending_audit_task(job,key,digest,contract,saved)
                if recovered_task is not None:
                    revalidate=True
                    continue
            time.sleep(poll_seconds)
        raise ValueError('model_phase_deadline_exceeded')
