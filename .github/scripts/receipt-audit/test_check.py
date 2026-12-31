import datetime
import unittest

from check import assess


class AuditTest(unittest.TestCase):
    day = datetime.date(2026, 12, 31)
    report = dict(date=str(day), status="passed", content_recovery=False,
                  same_batch_end_to_end_passed=True, knowledge_ingestion_verified=True,
                  kb_verified=True, daily_delivery_readiness_verified=True)
    receipt = dict(date=str(day), status="sent_verified", sent=True, successful_send_count=1,
                   sent_at_utc="2026-12-31T02:02:51.123456789Z", tool_call_id="one",
                   task_id="task", receipt_file_id="file")

    def verify(self, report, *receipts):
        rows = [("scan", report)] + [("delivery", item) for item in receipts]
        return assess(self.day, rows)[0]

    def test_single_send_multiple_readbacks(self):
        self.assertTrue(self.verify(self.report, self.receipt, dict(self.receipt, status="already_sent")))

    def test_distinct_sends(self):
        self.assertFalse(self.verify(self.report, self.receipt, dict(self.receipt, tool_call_id="two")))

    def test_missing_receipt(self):
        self.assertFalse(self.verify(self.report))
        self.assertFalse(self.verify(self.report, dict(self.receipt, receipt_file_id="")))

    def test_recovery_or_missing_kb(self):
        for patch in [dict(content_recovery=True), dict(kb_verified=False),
                      dict(knowledge_ingestion_verified=False), dict(status="failed")]:
            self.assertFalse(self.verify(dict(self.report, **patch), self.receipt))

    def test_business_day(self):
        self.assertFalse(self.verify(self.report, dict(self.receipt, date="2026-12-30")))
        self.assertFalse(self.verify(self.report, dict(self.receipt, sent_at_utc="2026-12-30T10:00:00Z")))
        self.assertTrue(self.verify(self.report, dict(self.receipt, sent_at_utc="2026-12-30T16:01:00Z")))
