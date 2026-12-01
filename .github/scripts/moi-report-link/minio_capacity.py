"""Read-only MinIO capacity classification and cleanup suggestions."""
import datetime as dt
import xml.etree.ElementTree as ET


CATEGORIES = (
    ('snapshots/', 'repository_archives'),
    ('reports/', 'html_reports'),
    ('receipts/', 'scan_receipts_and_checkpoints'),
    ('daily/', 'delivery_state'),
    ('recoveries/', 'recovery_journals'),
    ('component-vulnerability-ledger/', 'vulnerability_ledger'),
)


def category(key):
    for prefix, name in CATEGORIES:
        if key.startswith(prefix):
            return name
    return 'other'


def xml_text(element, name):
    value = next((node.text for node in element.iter() if node.tag.rsplit('}', 1)[-1] == name), None)
    return value


def human_bytes(value):
    size = float(value)
    for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB'):
        if size < 1024 or unit == 'TiB':
            return ('%.2f %s' if unit != 'B' else '%d %s') % (size, unit)
        size /= 1024


def capacity_report(objects, prefix='', max_pages=10000):
    """List object metadata only. No object body, credential, or delete call."""
    groups = {}
    token = None
    for page in range(1, max_pages + 1):
        query = {'list-type': '2', 'prefix': prefix, 'max-keys': '1000'}
        if token:
            query['continuation-token'] = token
        status, _, raw = objects.call('GET', '', query=query, retry=False)
        if status != 200:
            raise ValueError('minio_capacity_list_failed')
        root = ET.fromstring(raw)
        for item in [node for node in root if node.tag.rsplit('}', 1)[-1] == 'Contents']:
            key = xml_text(item, 'Key') or ''
            size = int(xml_text(item, 'Size') or '-1')
            if not key or size < 0:
                raise ValueError('minio_capacity_object_invalid')
            name = category(key)
            value = groups.setdefault(name, dict(objects=0, bytes=0,
                                                  oldest_last_modified=None, newest_last_modified=None))
            modified = xml_text(item, 'LastModified')
            value['objects'] += 1
            value['bytes'] += size
            if modified:
                value['oldest_last_modified'] = min(value['oldest_last_modified'] or modified, modified)
                value['newest_last_modified'] = max(value['newest_last_modified'] or modified, modified)
        truncated = (xml_text(root, 'IsTruncated') or '').lower() == 'true'
        if not truncated:
            token = None
            break
        token = xml_text(root, 'NextContinuationToken')
        if not token:
            raise ValueError('minio_capacity_pagination_incomplete')
    if token:
        raise ValueError('minio_capacity_page_limit')
    for value in groups.values():
        value['human_bytes'] = human_bytes(value['bytes'])
    return dict(schema='matrix_minio_capacity_v1', generated_at_utc=dt.datetime.now(dt.timezone.utc).isoformat(),
                prefix=prefix, total_objects=sum(row['objects'] for row in groups.values()),
                total_bytes=sum(row['bytes'] for row in groups.values()),
                human_total_bytes=human_bytes(sum(row['bytes'] for row in groups.values())),
                categories=dict(sorted(groups.items())), read_only=True, delete_executed=False)


def cleanup_suggestions(report):
    """Recommend a later review, never an automatic deletion."""
    counts = report['categories']
    suggestions = []
    options = (
        ('repository_archives', '源码 ZIP 通常占主要容量。后续先按业务日保留 30–90 天，并逐批确认 checkpoint 不再引用后再评估清理。'),
        ('scan_receipts_and_checkpoints', '扫描中间结果按日期和批次复核；后续可优先评估早期失败批次的大型临时产物，保留成功批次必要证据。'),
        ('html_reports', 'HTML 通常较小，可保留 90–180 天。签名 URL 到期与对象删除是两件事，不能为了续期重复发日报。'),
        ('delivery_state', 'ready、claim 和发送回执涉及防重，暂不清理；如需归档必须先做同批身份核验。'),
        ('recovery_journals', '恢复记录涉及不确定写入追踪，暂按证据保留，不能按名称批量删除。'),
        ('vulnerability_ledger', '漏洞台账与每日对比属于长期历史基线，不建议清理；未来如需压缩，应先做版本化迁移和回读。'),
        ('other', '其他对象需要先按真实前缀细分，确认 owner、引用与保留期限后再讨论清理。'),
    )
    for name, text in options:
        if counts.get(name, {}).get('objects'):
            suggestions.append(dict(category=name, **counts[name], recommendation=text))
    return suggestions


def markdown(report):
    lines = ['# MinIO 容量分类（只读）', '',
             '对象总数：%s；总容量：%s（%d 字节）。未读取对象正文，未删除任何数据。'
             % (report['total_objects'], report['human_total_bytes'], report['total_bytes']), '',
             '| 分类 | 对象数 | 容量 |', '| --- | ---: | ---: |']
    for name, value in report['categories'].items():
        lines.append('| %s | %d | %s |' % (name, value['objects'], value['human_bytes']))
    lines += ['', '## 后续清理建议', '']
    for row in cleanup_suggestions(report):
        lines.append('- **%s**：%s' % (row['category'], row['recommendation']))
    return '\n'.join(lines) + '\n'
