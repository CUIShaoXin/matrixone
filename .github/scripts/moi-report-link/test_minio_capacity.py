import unittest

import minio_capacity as capacity


def page(rows, token=None):
    contents = ''.join('<Contents><Key>%s</Key><Size>%d</Size><LastModified>%s</LastModified></Contents>'
                       % (key, size, modified) for key, size, modified in rows)
    truncated = 'true' if token else 'false'
    next_token = '<NextContinuationToken>%s</NextContinuationToken>' % token if token else ''
    return ('<ListBucketResult><IsTruncated>%s</IsTruncated>%s%s</ListBucketResult>'
            % (truncated, next_token, contents)).encode()


class ListingObjects:
    def __init__(self, pages):
        self.pages = list(pages)
        self.calls = []

    def call(self, method, key, **kwargs):
        self.calls.append((method, key, kwargs.get('query')))
        if not self.pages:
            raise AssertionError('unexpected extra page')
        return 200, {}, self.pages.pop(0)


class CapacityTests(unittest.TestCase):
    def test_pagination_classification_and_read_only_statistics(self):
        objects = ListingObjects([
            page([('snapshots/a.zip', 1000, '2026-01-01T00:00:00Z'),
                  ('reports/a.html', 100, '2026-01-02T00:00:00Z')], 'next'),
            page([('receipts/a.json', 10, '2026-01-03T00:00:00Z'),
                  ('daily/ready.json', 5, '2026-01-04T00:00:00Z'),
                  ('misc/a', 1, '2026-01-05T00:00:00Z')]),
        ])
        report = capacity.capacity_report(objects)
        self.assertEqual(report['total_objects'], 5)
        self.assertEqual(report['total_bytes'], 1116)
        self.assertEqual(report['categories']['repository_archives']['bytes'], 1000)
        self.assertEqual(report['categories']['other']['bytes'], 1)
        self.assertTrue(report['read_only'])
        self.assertTrue(report['delete_executed'] is False)
        self.assertTrue(all(method == 'GET' for method, _, _ in objects.calls))
        self.assertEqual(objects.calls[1][2]['continuation-token'], 'next')
        text = capacity.markdown(report)
        self.assertIn('后续清理建议', text)
        self.assertIn('未删除任何数据', text)

    def test_missing_continuation_token_blocks_incomplete_statistics(self):
        objects = ListingObjects([b'<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>'])
        with self.assertRaisesRegex(ValueError, 'pagination_incomplete'):
            capacity.capacity_report(objects)

    def test_empty_bucket_is_valid_and_has_no_cleanup_work(self):
        report = capacity.capacity_report(ListingObjects([page([])]))
        self.assertEqual(report['total_objects'], 0)
        self.assertEqual(capacity.cleanup_suggestions(report), [])


if __name__ == '__main__':
    unittest.main()
