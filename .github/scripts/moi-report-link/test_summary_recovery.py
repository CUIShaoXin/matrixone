import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from kimi_recovery import run_review, summary_provider_outage, knowledge_cli_process_failure
from native_upload import report_readback
from test_pipeline_recovery import Job, Model, task


def unavailable():
    result = task('failed', 'reason.agent_runtime.provider_unavailable')
    result['artifacts'] = [dict(name='session_title', metadata=dict(data_type='agent.session_title'),
                                parts=[dict(kind='data', data=dict(type='agent.session_title'))])]
    result['status']['message'] = dict(parts=[
        dict(kind='data', data=dict(type='moi.progress', status='failed'))])
    return result


def cli_failure():
    result = task('failed', 'reason.agent_runtime.finish.error')
    result['artifacts'] = [dict(name='session_title', metadata=dict(data_type='agent.session_title'),
                                parts=[dict(kind='data', data=dict(type='agent.session_title'))])]
    command = "python3 - <<'MATRIX_KB_FULL_READ_ONLY'\ninvoke(['moi-cli','semantic-model','search'])"
    result['status']['message'] = dict(parts=[
        dict(kind='text', text='command failed'),
        dict(kind='data', data=dict(type='moi.tool.call', toolId='mcp__moi-tools__bash',
                                    callId='call', arguments=dict(command=command))),
        dict(kind='data', data=dict(type='moi.tool.result', output=dict(
            call_id='call', tool_id='bash', output=dict(exit_code=1, stdout='',
                stderr="subprocess.CalledProcessError: Command '['moi-cli', 'semantic-model', 'search']'")))),
    ])
    return result


class SummaryRecovery(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.job = Job(Model([]))
        self.job.state['review_model'] = 'kimi-k3.1-pro'
        clock = patch('kimi_recovery.time.time', side_effect=lambda: self.now)
        wait = patch('kimi_recovery.time.sleep', side_effect=self.advance)
        clock.start()
        self.wait = wait.start()
        self.addCleanup(wait.stop)
        self.addCleanup(clock.stop)

    def advance(self, seconds):
        self.now += seconds

    def summary(self, phase='component_focus_v1', context='saved bulletin'):
        return run_review(self.job, 'repo', phase, context, 'summarize', lambda t: t['id'],
                          max_attempts=2, deadline_seconds=2400, recover_pending_submission=True)

    def test_outage_only_repeats_summary(self):
        self.job.api.replies = [unavailable(), task('completed', id='t2')]
        self.assertEqual(self.summary(), 't2')
        first, second = self.job.api.requests
        self.assertNotEqual(first[2], second[2])
        self.assertEqual(first[1]['message']['parts'], second[1]['message']['parts'])
        self.assertEqual(first[1]['model'], second[1]['model'])
        self.wait.assert_called_once_with(60)
        self.assertIn('repo/component_focus_v1/attempt-1-task.json', self.job.stored)
        self.job.api.replies = [task('completed', id='t2')]
        self.assertEqual(self.summary(), 't2')
        self.assertEqual(self.job.api.requests[-1][0], 'tasks/get')

    def test_restart_uses_remaining_delay_and_original_budget(self):
        self.job.api.replies = [unavailable(), unavailable(), task('completed', id='t2')]
        self.wait.side_effect = InterruptedError
        with self.assertRaises(InterruptedError):
            self.summary()
        self.advance(40)
        self.wait.side_effect = self.advance
        self.assertEqual(self.summary(), 't2')
        self.wait.assert_called_with(20)
        self.assertEqual([r[0] for r in self.job.api.requests], ['message/send','tasks/get','message/send'])

    def test_exhausted_stays_exhausted(self):
        self.job.api.replies = [unavailable(), dict(unavailable(), id='t2'), dict(unavailable(), id='t2')]
        for _ in range(2):
            with self.assertRaisesRegex(ValueError, 'attempts_exhausted'):
                self.summary()
        self.assertEqual(len([r for r in self.job.api.requests if r[0]=='message/send']), 2)

    def test_changed_input_and_expired_budget(self):
        self.job.api.replies = [unavailable(), unavailable()]
        self.wait.side_effect = InterruptedError
        with self.assertRaises(InterruptedError):
            self.summary()
        self.advance(2500)
        with self.assertRaisesRegex(ValueError, 'context_or_contract_changed'):
            self.summary(context='other')
        with self.assertRaisesRegex(ValueError, 'deadline_exceeded'):
            self.summary()
        self.assertEqual(self.job.api.requests[-1][0], 'tasks/get')

    def test_other_phase_and_ambiguous_evidence_stop(self):
        self.job.api.replies = [unavailable()]
        with self.assertRaisesRegex(ValueError, 'nonrecoverable'):
            self.summary('other')
        for extra in [dict(history=[{}]), dict(artifacts=[dict(name='output')]),
                      dict(metadata={}), dict(status=dict(state='working')),
                      dict(status=dict(state='failed',message=dict(parts=[dict(kind='text')])))]:
            self.assertFalse(summary_provider_outage(dict(unavailable(), **extra)))

    def test_provider_outage_recovery_is_opt_in_for_kb_audit(self):
        self.job.api.replies = [unavailable(), task('completed', id='t2')]
        result = run_review(self.job, 'repo', 'kb_files_scope_cli_full_v2', 'saved files',
                            'audit', lambda t: t['id'], max_attempts=2,
                            deadline_seconds=2400, recover_pending_submission=True,
                            recover_provider_unavailable=True)
        self.assertEqual(result, 't2')
        first, second = self.job.api.requests
        self.assertNotEqual(first[2], second[2])
        self.assertEqual(first[1]['message']['parts'], second[1]['message']['parts'])
        self.wait.assert_called_once_with(60)
        self.assertEqual(self.job.state['model_tasks']['repo_kb_files_scope_cli_full_v2']
                         ['attempts'][0]['recovery_reason'], 'pre_output_provider_unavailable')

    def test_kb_cli_process_failure_gets_bounded_retry(self):
        self.job.api.replies = [cli_failure(), task('completed', id='t2')]
        result = run_review(self.job, 'repo', 'kb_files_scope_cli_full_v2', 'saved files',
                            'audit', lambda t: t['id'], max_attempts=2,
                            deadline_seconds=2400, recover_pending_submission=True,
                            recover_cli_process_failure=True)
        self.assertEqual(result, 't2')
        self.wait.assert_called_once_with(60)
        self.assertEqual(self.job.state['model_tasks']['repo_kb_files_scope_cli_full_v2']
                         ['attempts'][0]['recovery_reason'], 'knowledge_cli_process_failure')

    def test_cli_failure_requires_exact_pre_citation_shape(self):
        self.assertTrue(knowledge_cli_process_failure(cli_failure()))
        spaced = cli_failure()
        spaced['status']['message']['parts'][1]['data']['arguments']['command'] = (
            "python3 - <<'MATRIX_KB_FULL_READ_ONLY'\ninvoke(['moi-cli', 'semantic-model', 'search'])")
        self.assertTrue(knowledge_cli_process_failure(spaced))
        for mutate in (lambda t: t['status'].update(state='completed'),
                       lambda t: t.update(history=[{}]),
                       lambda t: t['artifacts'].append(dict(name='output')),
                       lambda t: t['status']['message']['parts'].append(dict(kind='data', data=dict(
                           type='moi.tool.call', toolId='mcp__moi-tools__select_final_sources'))),
                       lambda t: t['status']['message']['parts'][2]['data']['output']['output'].update(exit_code=0),
                       lambda t: t['status']['message']['parts'][2]['data']['output']['output'].update(stdout='proof'),
                       lambda t: t['status']['message']['parts'][2]['data']['output']['output'].update(stderr='AssertionError')):
            with self.subTest(mutate=mutate):
                value = cli_failure()
                mutate(value)
                self.assertFalse(knowledge_cli_process_failure(value))

    def test_lost_ack_only_reads(self):
        self.job.api.replies = [TimeoutError(), TimeoutError()]
        with self.assertRaisesRegex(ValueError, 'pending_task_read_unconfirmed'):
            self.summary()
        self.assertEqual([r[0] for r in self.job.api.requests], ['message/send','tasks/get'])

    def test_report_404_reads_original_file_only(self):
        from unittest.mock import Mock
        api = Mock()
        missing = HTTPError('https://example.invalid',404,'missing',{},None)
        api.file.side_effect = [missing, missing, b'original']
        self.assertEqual(report_readback(api,'matrix-same-batch-source-test','fid'),b'original')
        self.assertEqual([c.args for c in api.file.call_args_list],[('fid',)]*3)
        api.upload.assert_not_called()
        for code, name, count in [(404,'other',1),(403,'matrix-api-port-publication-test',1),
                                  (404,'matrix-api-port-publication-test',4)]:
            api.reset_mock()
            api.file.side_effect = HTTPError('https://example.invalid',code,'error',{},None)
            with self.assertRaises(HTTPError):
                report_readback(api,name,'fid')
            self.assertEqual(api.file.call_count,count)


class LateReport(unittest.TestCase):
    def setUp(self):
        import datetime as dt
        from daily_delivery import LOCAL
        self.now = dt.datetime(2026,12,23,10,0,tzinfo=LOCAL)
        self.status = dict(date='2026-12-23',run_id='daily-20261223',mode='full',
                           status='passed',sent=False,publication_file_id='fid',
                           content_recovery_ready=True,daily_delivery_readiness_verified=True)

    def test_release_and_day_boundaries(self):
        from late_report import eligible
        self.assertTrue(eligible(self.status,self.now))
        self.assertTrue(eligible(dict(self.status,content_recovery_ready=False,
                                      same_batch_end_to_end_passed=True),self.now.replace(hour=22)))
        for now in (self.now.replace(hour=9,minute=59),self.now.replace(day=24)):
            self.assertFalse(eligible(self.status,now))
        for changes in (dict(mode='preview'),dict(mode='maintenance'),dict(status='failed'),
                        dict(run_id='manual'),dict(daily_delivery_readiness_verified=False),
                        dict(content_recovery_ready=False),dict(sent=True)):
            self.assertFalse(eligible(dict(self.status,**changes),self.now))

    def test_handoff_only_to_existing_sender_for_same_publication(self):
        import os
        from late_report import handoff
        with patch.dict(os.environ,MOI_API_KEY='test'), patch('late_report.delivery.DailyAPI'), \
                patch('late_report.delivery.Objects.from_workspace'), \
                patch('late_report.delivery.read_json') as read, \
                patch('late_report.supervisor.supervise',return_value={'status':'passed'}) as send:
            read.return_value = dict(self.status,publication_file_id='different')
            with self.assertRaisesRegex(Exception,'late_report_pointer_mismatch'):
                handoff(self.status,self.now)
            send.assert_not_called()
            read.return_value = self.status
            self.assertEqual(handoff(self.status,self.now),0)
            send.assert_called_once()
            self.assertEqual(send.call_args.args, ('deliver',))
            with self.assertRaisesRegex(ValueError,'late_report_day_changed'):
                send.call_args.kwargs['run']('deliver',{'MATRIX_EXPECTED_REPORT_DATE':'2026-12-24'},10,None)

    def test_late_history_change_retries_delivery_only(self):
        import os
        import tempfile
        from late_report import handoff
        from daily_supervisor import supervise
        calls = []
        def invoke(kind, env, timeout, out):
            calls.append((kind, env['MATRIX_EXPECTED_REPORT_DATE']))
            if len(calls) == 1:
                return dict(status='failed', safe_code='delivery_history_pagination_changed')
            return dict(status='sent_verified')
        with tempfile.TemporaryDirectory() as out, patch.dict(os.environ,MOI_API_KEY='test'), \
                patch('late_report.delivery.DailyAPI'), patch('late_report.delivery.Objects.from_workspace'), \
                patch('late_report.delivery.read_json',return_value=self.status), \
                patch('late_report.supervisor.invoke',side_effect=invoke), \
                patch('late_report.supervisor.supervise', side_effect=lambda *a,**kw: supervise(
                    *a, **kw, now=lambda:self.now, sleep=lambda _:None, out=out)):
            self.assertEqual(handoff(self.status,self.now),0)
        self.assertEqual(calls,[('deliver','2026-12-23')]*2)
