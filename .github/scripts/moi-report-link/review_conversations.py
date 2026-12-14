"""New source reviews use explicit parentless conversations, never session forks.

Existing tasks remain immutable. Creation and inference have durable reservations;
an uncertain result is only read back. This is not an auth-failure retry path.
"""
import copy
import hashlib
import json
import time
import urllib.error
import uuid

from cloud_daily import AGENT, WORKSPACE
from kimi_recovery import run_review


def require(value, code):
    if not value:
        raise ValueError(code)


class ReviewAPI:
    def __init__(self, job, repo, phase):
        self.job, self.original = job, job.api
        self.repo, self.phase = repo, phase

    def __getattr__(self, name):
        return getattr(self.original, name)

    def conversation(self, attempt):
        from daily_delivery import create_once
        cid = str(uuid.uuid5(uuid.NAMESPACE_URL,
                            WORKSPACE + '/matrix-source-review/' + attempt['request_id']))
        plan = dict(schema='matrix_review_conversation_v1', date=self.job.state['date'],
                    prefix=self.job.state['prefix'], repository=self.repo, phase=self.phase,
                    request_id=attempt['request_id'], conversation_id=cid,
                    workspace_id=WORKSPACE, agent_workspace_id=WORKSPACE, agent_id=AGENT,
                    parent_conversation_id='')
        route = '/workspaces/' + WORKSPACE + '/conversations'
        if 'root_conversation' not in attempt:
            # Saving before the first possible write makes a restart read-only,
            # including a crash before/after either remote reservation or POST.
            attempt['root_conversation'] = dict(plan=plan, creation_reserved=True)
            self.job.journal.save()
            created, prior = create_once(self.job.objects,
                                         'recoveries/review-conversations/' + cid + '.json', plan)
            require(prior == plan, 'review_conversation_reservation_conflict')
            if created:
                try:
                    self.original.request(route, dict(id=cid, agent_workspace_id=WORKSPACE,
                        agent_id=AGENT, title=self.job.state['date'] + ' ' + self.repo + ' ' + self.phase),
                        method='POST', retry=False)
                except (TimeoutError, urllib.error.URLError, ConnectionError) as exc:
                    if isinstance(exc, urllib.error.HTTPError) and exc.code not in (408,429,500,502,503,504):
                        raise
                    attempt['root_conversation']['create_acknowledgement'] = type(exc).__name__
                    self.job.journal.save()
                    # One read of the original deterministic identity can prove
                    # a lost acknowledgement. It never permits another POST.
        saved = attempt['root_conversation']
        require(saved['plan'] == plan and saved.get('creation_reserved'),
                'review_conversation_identity_mismatch')
        value = self.original.data(self.original.request(route + '/' + cid +
            '?agent_id=' + AGENT + '&agent_workspace_id=' + WORKSPACE))
        require(value.get('id') == cid and value.get('workspace_id') == WORKSPACE and
                value.get('agent_workspace_id') == WORKSPACE and value.get('agent_id') == AGENT and
                not value.get('parent_conversation_id') and value.get('status') == 'active',
                'review_conversation_not_parentless_authorized')
        saved['verified'] = True
        self.job.journal.save()
        self.job.store(self.repo + '/' + self.phase + '/attempt-' + str(attempt['number']) +
                       '-conversation.json', value)
        return cid

    def rpc(self, method, params, rid):
        if method != 'message/send':
            return self.original.rpc(method, params, rid)
        expected_model = self.job.state.get('review_model')
        require(expected_model and params.get('model') == expected_model and params.get('idempotencyKey') == rid and
                params.get('message', {}).get('messageId') == rid and
                not params['message'].get('contextId') and not params['message'].get('taskId'),
                'review_new_request_identity_invalid')
        saved = self.job.state['model_tasks'][self.repo + '_' + self.phase]
        attempt = saved['attempts'][-1]
        require(attempt['request_id'] == rid and not attempt.get('task_id') and
                not attempt.get('submission_reserved'), 'review_submission_read_original_only')
        cid = self.conversation(attempt)
        request = copy.deepcopy(params)
        request['message']['contextId'] = cid
        self.job.store(self.repo + '/' + self.phase + '/attempt-' +
                       str(attempt['number']) + '-request.json', request)
        attempt['submission_reserved'] = True
        attempt['request_sha256'] = hashlib.sha256(
            json.dumps(request, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        self.job.journal.save()
        result = self.original.rpc(method, request, rid)
        suffix = hashlib.sha256((WORKSPACE + '\x00' + rid).encode()).hexdigest()[:48]
        require(result.get('id') == 'art-' + suffix and
                result.get('metadata', {}).get('manifestId') == 'arm-' + suffix,
                'review_created_task_identity_mismatch')
        return result


class ReviewJob:
    def __init__(self, job, repo, phase):
        self.original = job
        self.api = ReviewAPI(job, repo, phase)

    def __getattr__(self, name):
        return getattr(self.original, name)


def run_isolated_review(job, repo, phase, context, prompt, parser, **kwargs):
    # A legacy pending submission is recovered by its original request identity;
    # an existing failed auth task remains terminal and is never replaced here.
    kwargs['recover_pending_submission'] = True
    isolated = ReviewJob(job, repo, phase)
    restore_december_14_pre_submission_window(isolated, repo, phase, context, prompt,
                                              kwargs.get('deadline_seconds', 1800))
    return run_review(isolated, repo, phase, context, prompt, parser, **kwargs)


def restore_december_14_pre_submission_window(job, repo, phase, context, prompt, deadline_seconds):
    """Resume the one pre-submission TaaS checkpoint affected by a read 404."""
    state = job.state
    if (state.get('date'), state.get('run_id'), state.get('prefix'), repo, phase) != (
        '2026-12-14', 'daily-20261214', 'receipts/20261214/pipeline-daily-20261214/reviews',
        'taas', 'final_v2',
    ):
        return
    key = repo + '_' + phase
    review = state.get('model_tasks', {}).get(key, {})
    started = review.get('started_epoch')
    if (review.get('status') != 'planned' or review.get('task_id') or started is None
            or time.time() - started < deadline_seconds
            or 'december_14_pre_submission_recovery' in review
            or 'recovery_started_epoch' in review):
        return
    attempts = review.get('attempts', [])
    if len(attempts) != 1:
        return
    attempt = attempts[0]
    root = attempt.get('root_conversation', {})
    if (attempt.get('status') != 'planned' or attempt.get('task_id')
            or attempt.get('submission_reserved') or 'request_sha256' in attempt
            or root.get('creation_reserved') is not True):
        return

    context_sha = hashlib.sha256(context.encode()).hexdigest()
    contract_sha = hashlib.sha256(prompt.encode()).hexdigest()
    require((review.get('context_sha256'), review.get('contract_sha256')) ==
            (context_sha, contract_sha), 'model_context_or_contract_changed')
    request_id = str(uuid.uuid5(uuid.NAMESPACE_URL, '/'.join(
        (state['prefix'], key, context_sha, contract_sha, '0'))))
    require(attempt.get('number') == 1 and attempt.get('request_id') == request_id,
            'model_pending_request_identity_mismatch')

    from daily_delivery import read_json
    cid = str(uuid.uuid5(uuid.NAMESPACE_URL, WORKSPACE + '/matrix-source-review/' + request_id))
    reservation = read_json(job.objects, 'recoveries/review-conversations/' + cid + '.json')
    require(reservation == root.get('plan'), 'review_conversation_reservation_conflict')
    require(job.api.conversation(attempt) == cid, 'review_conversation_identity_mismatch')
    # Preserve the original deadline and arm a single bounded recovery window.
    # The regular submission path still reserves the immutable request before RPC.
    stamp = time.time()
    review['december_14_pre_submission_recovery'] = dict(
        request_id=request_id, conversation_id=cid, started_epoch=stamp)
    review['recovery_started_epoch'] = stamp
    job.journal.save()


def probe(api, objects, date, run_id):
    """Exercise the real code/API call sites on one already accepted snapshot.

    Separate maintenance journal; no new repository acquisition, daily pointer,
    publication, knowledge registration, or group send.
    """
    from concurrent.futures import ThreadPoolExecutor
    from pathlib import Path
    from cloud_daily import Journal
    from daily_delivery import read_json
    from api_port_review import Job, review_repository as api_review
    from source_code_review import review_repository as code_review
    import os
    from cloud_preflight import GitHub, REPOSITORIES
    github = GitHub(os.environ['SCAN_GITHUB_TOKEN'])
    access=[]
    for repo in REPOSITORIES:
        value=github.get(repo.owner+'/'+repo.name,'/branches/'+repo.branch)
        commit=value['commit']['sha']
        require(len(commit)==40 and all(c in '0123456789abcdef' for c in commit),
                'maintenance_github_branch_identity_invalid')
        access.append(repo.name)
    pointer = read_json(objects, 'daily/' + date.replace('-','') + '/ready.json', missing=True)
    if pointer is None:
        return dict(review_conversation_check_available=False, no_group_send=True)
    root = read_json(objects, pointer['prefix'] + '/checkpoint.json')
    require(root['date'] == date and root['commits'] == pointer['commits'],
            'maintenance_review_source_identity_mismatch')
    prefix = 'receipts/' + date.replace('-','') + '/review-conversation-check-' + run_id
    journal = Journal(objects, prefix + '/checkpoint.json',
        dict(date=date,scope='review-conversation-check',run_id=run_id,prefix=prefix,
             commits=root['commits'],issues=[]))
    job = Job(api, objects, journal, Path('out/review-conversation-maintenance'))
    proof = root['archives']['matrixone']
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(fn,job,'matrixone',proof) for fn in (code_review,api_review)]
        results = [f.result() for f in futures]
    roots=[]
    for value in journal.value['model_tasks'].values():
        require(value.get('status')=='completed', 'maintenance_review_task_incomplete')
        for attempt in value['attempts']:
            item=attempt.get('root_conversation',{})
            require(item.get('verified') and not item['plan']['parent_conversation_id']
                    and attempt.get('submission_reserved'), 'maintenance_review_root_not_verified')
            roots.append(item['plan']['conversation_id'])
    require(len(roots)>=4 and len(roots)==len(set(roots)), 'maintenance_review_roots_not_unique')
    require(all(v['commit']==proof['commit'] for v in results), 'maintenance_review_commit_mismatch')
    return dict(review_conversation_check_available=True, github_scan_token_repositories_verified=access,
                review_parentless_conversations_verified=True,
                review_conversation_count=len(roots), review_code_and_api_two_rounds_verified=True,
                review_conversation_check_prefix=prefix, original_daily_unchanged=True, no_group_send=True)
