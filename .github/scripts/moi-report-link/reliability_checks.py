"""No-send maintenance checks against the day's already accepted KB files."""
from pathlib import Path
import re
import time

from cloud_daily import Journal,require
from daily_delivery import read_json,checked_file
from api_port_review import Job
from knowledge_gate import audit,ensure_sources,execution_facts,execution_pages,EXECUTION_SUCCESS,KB_WORKFLOW_ID,WORKFLOWS,fact_timeout


def verify_single_file(job, fid, fact, actual, deadline):
    eid = fact.get('execution_id')
    source = actual.get('vars_payload', {}).get('source_ref', {})
    require(eid and all(row.get('execution_id') == eid and row.get('workflow_id') == KB_WORKFLOW_ID
                        and row.get('execution_mode') == 'one_shot' and row.get('status') in EXECUTION_SUCCESS
                        for row in (fact, actual))
            and actual.get('input_payload', {}).get('semantic_model_id') == 80001
            and actual.get('vars_payload', {}).get('knowledge_base_id') == 80001
            and source.get('volume_id') == 140002 and source.get('kind') == 'file'
            and source.get('resource_type') == 'file' and source.get('file_id') == fid
            and source.get('file_ids') == [fid], 'maintenance_single_file_input_mismatch')
    path = WORKFLOWS+'/'+KB_WORKFLOW_ID+'/executions/'+eid+'/result'
    result = job.api.data(job.api.request(path, timeout=fact_timeout(deadline), retry=False))['result']
    recorded = result.get('job_summary', {}).get('input', {})
    require(result.get('execution_id') == eid and result.get('workflow_id') == KB_WORKFLOW_ID
            and result.get('status') in EXECUTION_SUCCESS and recorded.get('file_id') == fid
            and recorded.get('volume_id') == 140002, 'maintenance_single_file_result_mismatch')


def observed_file_execution(job,fid,deadline):
    # This read-only smoke check needs one matching successful execution, not a
    # complete history of every file in the KB. It never authorizes a retry.
    facts = execution_facts(job, fid, deadline)
    if facts and facts[0].get('execution_mode') == 'one_shot':
        fact = facts[0]
        require(len(facts) == 1 and fact.get('status') in EXECUTION_SUCCESS
                and fact.get('execution_id'), 'maintenance_execution_not_successful')
        path = WORKFLOWS+'/'+KB_WORKFLOW_ID+'/executions/'+fact['execution_id']
        actual = job.api.data(job.api.request(path, timeout=fact_timeout(deadline), retry=False))['execution']
        verify_single_file(job, fid, fact, actual, deadline)
        return fact
    for values in execution_pages(job,deadline):
        selected=[v for v in values if v.get('file_id')==fid]
        if selected:
            value=selected[0]
            require(value.get('workflow_id')==KB_WORKFLOW_ID and value.get('file_id')==fid
                    and value.get('execution_mode') in ('volume_trigger','task_by_version')
                    and value.get('status') in EXECUTION_SUCCESS,'maintenance_execution_not_successful')
            # Manual native delivery has no volume-dispatch job ID. This is a
            # read-only proof; bind it to the actual original execution input
            # rather than requiring a correlation field belonging to another
            # scheduling mechanism.
            actual=job.api.data(job.api.request(WORKFLOWS+'/'+KB_WORKFLOW_ID+'/executions/'+value['execution_id'],timeout=min(15,fact_timeout(deadline)),retry=False))['execution']
            require(actual.get('execution_id')==value['execution_id']
                    and actual.get('workflow_id')==KB_WORKFLOW_ID
                    and actual.get('status') in EXECUTION_SUCCESS
                    and actual.get('input_payload',{}).get('file_id')==fid
                    and actual.get('input_payload',{}).get('volume_id')==140002,
                    'maintenance_execution_not_successful')
            if value.get('execution_mode')=='task_by_version':
                require(actual.get('execution_mode')=='task_by_version'
                        and actual.get('input_payload',{}).get('source_type')=='volume_trigger'
                        and actual.get('input_payload',{}).get('workflow_app_id')==KB_WORKFLOW_ID,
                        'maintenance_execution_not_successful')
            return value
    raise ValueError('maintenance_execution_not_found')


def knowledge_probe(api,objects,date,run_id):
    pointer=read_json(objects,'daily/'+date.replace('-','')+'/ready.json',missing=True)
    if pointer is None:
        return dict(kb_contract_check_available=False,kb_contract_check_reason='no_current_ready',no_group_send=True)
    require(pointer.get('date')==date and pointer.get('scope')=='three-repositories',
            'maintenance_ready_identity_mismatch')
    prefix=pointer.get('prefix','')
    require(re.fullmatch('receipts/'+date.replace('-','')+'/pipeline-[A-Za-z0-9_-]{1,80}',prefix),
            'maintenance_ready_identity_mismatch')
    components=read_json(objects,prefix+'/components/checkpoint.json')
    require(components['date']==date and components['run_id']==pointer['run_id']
            and components['commits']==pointer['commits'],'maintenance_component_identity_mismatch')
    repo='taas';saved=components['repositories'][repo]
    # A later KB repair must not change the already published report.
    recovered = (pointer.get('content_recovery') is True and saved.get('content_accepted') is True
                 and saved.get('result', {}).get('content_recovery') is True)
    require(saved.get('accepted') or recovered,'maintenance_component_not_accepted')
    artifacts=[saved['knowledge_index'],saved['artifacts']['employee']]
    targets=[dict(file_id=artifacts[0]['file_id'],marker=saved['marker']+'-DETAIL'),
             dict(file_id=artifacts[1]['file_id'],marker=saved['marker']+'-EMPLOYEE')]
    for item,target in zip(artifacts,targets):
        require(target['marker'].encode() in checked_file(api,item),'maintenance_marker_missing')
    check_prefix='receipts/'+date.replace('-','')+'/knowledge-contract-check-'+run_id
    journal=Journal(objects,check_prefix+'/checkpoint.json',dict(date=date,scope='knowledge-contract-check',
                    run_id=run_id,prefix=check_prefix,commits=pointer['commits']))
    job=Job(api,objects,journal,Path('out/knowledge-maintenance'))
    reads=[]
    for item in artifacts:
        start=time.monotonic();observed_file_execution(job,item['file_id'],time.time()+120)
        reads.append(round(time.monotonic()-start,3))
    if recovered:
        # Strictly read-only for these historical sources. No new registration.
        from knowledge_gate import rows, matching
        from knowledge_materialization import document_segments
        inventory = rows(api,time.time()+480)
        for target in targets:
            fid = target['file_id']
            matches = matching(inventory,fid)
            require(len(matches)==1 and matches[0].get('ingest_status')=='succeeded'
                    and matches[0].get('kb_file_id')==matches[0].get('source_file_id')==fid,
                    'maintenance_repaired_source_unconfirmed')
            segments, etag, _ = document_segments(
                lambda path: api.data(api.request(path,retry=False)), matches[0]['source_id'],fid)
            require(etag and any(s.get('enabled') and target['marker'] in s.get('content','')
                                for s in segments),'maintenance_repaired_document_unconfirmed')
    else:
        ensure_sources(job,artifacts,registration_volume_id=140002,targets=targets)
    proof=audit(job,targets,'maintenance_multifile')
    job.store('knowledge-proof.json',proof)
    return dict(kb_contract_check_available=True,kb_multifile_v3_verified=True,
                kb_observed_execution_verified=True,kb_execution_read_seconds=reads,
                original_daily_unchanged=True,no_group_send=True)
