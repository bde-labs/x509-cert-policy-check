from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from .auditor import audit
from .der import ParseError
from .pem import load


def main(argv=None):
    parser = argparse.ArgumentParser(description='Audit X.509 certificates and PKCS#10 requests offline.')
    parser.add_argument('path')
    parser.add_argument('--format', choices=('auto', 'pem', 'der'), default='auto')
    parser.add_argument('--kind', choices=('auto', 'cert', 'csr'), default='auto')
    parser.add_argument('--profile', choices=('cab-br', 'p384-strict'), default='cab-br')
    parser.add_argument('--min-rsa-bits', type=int, default=2048)
    parser.add_argument('--min-ecc-bits', type=int)
    parser.add_argument('--as-of')
    parser.add_argument('--strict-warnings', action='store_true')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    if args.min_rsa_bits < 512 or args.min_rsa_bits % 8:
        parser.error('--min-rsa-bits must be at least 512 and divisible by 8')
    if args.min_ecc_bits is not None and args.min_ecc_bits < 1:
        parser.error('--min-ecc-bits must be positive')
    min_ecc = args.min_ecc_bits if args.min_ecc_bits is not None else (384 if args.profile == 'p384-strict' else 256)
    as_of = None
    if args.as_of is not None:
        try:
            if not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', args.as_of):
                raise ValueError()
            as_of = datetime.strptime(args.as_of, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
        except ValueError:
            parser.error('invalid --as-of')
    try:
        if args.path == '-':
            data = sys.stdin.buffer.read()
        else:
            with open(args.path, 'rb') as source:
                data = source.read()
        entries = load(data, args.format, args.kind)
        report = audit(entries, args.min_rsa_bits, min_ecc, as_of)
    except (ParseError, OSError, IndexError) as exc:
        print('ERROR: ' + str(exc), file=sys.stderr)
        return 2
    errors = sum(f['severity'] == 'error' for f in report.findings)
    warnings = sum(f['severity'] == 'warning' for f in report.findings)
    failed = bool(errors or (args.strict_warnings and warnings))
    result = dict(verdict='FAIL' if failed else 'PASS', profile=args.profile, min_rsa_bits=args.min_rsa_bits, min_ecc_bits=min_ecc, as_of=args.as_of, artifact_count=len(report.artifacts), error_count=errors, warning_count=warnings, artifacts=report.artifacts, findings=report.findings)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print('%s: %d artifact(s), %d error(s), %d warning(s)' % (result['verdict'], len(report.artifacts), errors, warnings))
        for finding in report.findings:
            print('%s: %s: %s' % (finding['severity'].upper(), finding['code'], finding['message']))
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
