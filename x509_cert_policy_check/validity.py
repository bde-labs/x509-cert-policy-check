from __future__ import annotations

import re
from datetime import datetime, timezone


def parse_time(node, report, index):
    try:
        text = node.content.decode('ascii')
        if node.tag == 0x17 and re.fullmatch(r'[0-9]{12}Z', text):
            year = int(text[:2]) + (1900 if int(text[:2]) >= 50 else 2000)
            return datetime.strptime(str(year) + text[2:], '%Y%m%d%H%M%SZ').replace(tzinfo=timezone.utc)
        if node.tag == 0x18 and re.fullmatch(r'[0-9]{14}Z', text):
            value = datetime.strptime(text, '%Y%m%d%H%M%SZ').replace(tzinfo=timezone.utc)
            if value.year <= 2049:
                report.add(index, 'error', 'x509_time_encoding_cutoff', 'validity', 'years through 2049 require UTCTime')
            return value
    except (ValueError, UnicodeDecodeError):
        pass
    report.add(index, 'error', 'x509_invalid_time', 'validity', 'invalid certificate time')
    return None


def check(before, after, is_ca, as_of, report, index):
    if before is None or after is None:
        return None
    if as_of is not None and as_of < before:
        report.add(index, 'error', 'cert_not_yet_valid', 'validity', 'certificate is not yet valid')
    if as_of is not None and as_of > after:
        report.add(index, 'error', 'cert_expired', 'validity', 'certificate has expired')
    if before > after:
        report.add(index, 'error', 'x509_validity_inverted', 'validity', 'notBefore is after notAfter')
        return None
    seconds = int((after - before).total_seconds()) + 1
    days = seconds / 86400
    if not is_ca:
        tiers = [(datetime(2026, 3, 15, tzinfo=timezone.utc), 397, 398), (datetime(2027, 3, 15, tzinfo=timezone.utc), 199, 200), (datetime(2029, 3, 15, tzinfo=timezone.utc), 99, 100)]
        should, must = 46, 47
        for cutoff, s, m in tiers:
            if before < cutoff:
                should, must = s, m
                break
        if seconds > must * 86400:
            report.add(index, 'error', 'cab_validity_exceeds_max', 'validity', 'subscriber validity %.1f days exceeds CA/B BR limit of %d days' % (days, must))
        elif seconds > should * 86400:
            report.add(index, 'warning', 'cab_validity_exceeds_recommended', 'validity', 'subscriber validity %.1f days exceeds recommended %d days' % (days, should))
    return days
