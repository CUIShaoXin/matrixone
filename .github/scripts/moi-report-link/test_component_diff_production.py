import unittest
from unittest.mock import Mock, patch

import component_vulnerability_diff as diff
import daily_delivery as delivery
import daily_pipeline as pipeline
from test_component_vulnerability_diff import MemoryObjects, advisory, day, row
from test_component_vulnerability_message import bundle as message_bundle


class ProductionBindingTests(unittest.TestCase):
    def setUp(self):
        self.objects = MemoryObjects()
        first, files1 = day('2026-11-01', [row('x', ['A', 'B', 'C', 'D'])], {
            'A': advisory('A', severity='CRITICAL'), 'B': advisory('B'),
            'C': advisory('C'), 'D': advisory('D')})
        diff.compare_and_store(self.objects, first, files1, '2026-11-01')
        self.second, self.files2 = day('2026-11-10', [row('x', ['A', 'B', 'C', 'E', 'F'])], {
            'A': advisory('A', severity='CRITICAL'), 'B': advisory('B'), 'C': advisory('C'),
            'E': advisory('E', severity='MODERATE'), 'F': advisory('F')})
        self.daily = diff.compare_and_store(self.objects, self.second, self.files2, '2026-11-10')

    def test_delivery_proof_binds_accepted_scan_and_actual_ledger(self):
        source = dict(component_vulnerability_diff=diff.source_summary(self.daily),
                      source_acceptance=self.second)
        proof = diff.delivery_proof(Mock(), self.objects, source, '2026-11-10', self.files2)
        self.assertEqual(proof, self.daily)
        source['component_vulnerability_diff']['stats']['new'] += 1
        with self.assertRaisesRegex(ValueError, 'daily_mismatch'):
            diff.delivery_proof(Mock(), self.objects, source, '2026-11-10', self.files2)

    def test_delivery_proof_rejects_unapproved_storage_or_input(self):
        source = dict(component_vulnerability_diff=diff.source_summary(self.daily),
                      source_acceptance=self.second)
        source['component_vulnerability_diff']['storage_prefix'] = 'component-vulnerability-ledger-isolated/test'
        with self.assertRaisesRegex(ValueError, 'identity'):
            diff.delivery_proof(Mock(), self.objects, source, '2026-11-10', self.files2)

    def test_production_message_has_comparison_only_when_bound(self):
        bundle = message_bundle()
        original = delivery.compose(bundle, '2026-11-10')
        self.assertNotIn('组件统计', original)
        bundle['source']['component_vulnerability_diff'] = diff.source_summary(self.daily)
        bundle['component_diff'] = self.daily
        content = delivery.compose(bundle, '2026-11-10')
        self.assertIn('组件统计：新增 2 · 持续未修 3 · 不再匹配 1 · 重新出现 0', content)
        self.assertEqual(content.count('持续匹配 10 天'), 3)
        self.assertLessEqual(len(content.encode()), 4096)

    def test_ready_identity_binds_the_same_comparison_summary(self):
        summary = diff.source_summary(self.daily)
        bundle = dict(root=dict(run_id='daily-20261110', publication_file_id='file', commits={}),
                      source=dict(component_vulnerability_diff=summary),
                      publication_sha256='hash', content_recovery=False,
                      component_diff=self.daily)
        with patch.object(delivery, 'check_bundle', return_value=bundle), \
             patch.object(delivery, 'create_once', side_effect=lambda _o, _k, value: (True, value)):
            pointer = delivery.export_ready(Mock(), Mock(), 'receipts/20261110/pipeline-daily-20261110', '2026-11-10')
        self.assertEqual(pointer['component_vulnerability_diff'], summary)
        self.assertEqual(delivery.report_identity(pointer)['component_vulnerability_diff'], summary)

    def test_baseline_mode_only_allows_initial_or_identical_baseline_history(self):
        self.assertTrue(pipeline.baseline_history_allowed(None, '2026-11-10'))
        previous = dict(last_comparison=dict(baseline=True, date='2026-11-10', ledger_revision=1))
        self.assertTrue(pipeline.baseline_history_allowed(previous, '2026-11-10'))
        previous['last_comparison']['ledger_revision'] = 2
        self.assertFalse(pipeline.baseline_history_allowed(previous, '2026-11-10'))
        previous['last_comparison']['date'] = '2026-11-11'
        self.assertFalse(pipeline.baseline_history_allowed(previous, '2026-11-10'))


if __name__ == '__main__':
    unittest.main()
