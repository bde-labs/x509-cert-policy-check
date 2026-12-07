from __future__ import annotations

import base64
import binascii
import re
from typing import List, Tuple
from .der import ParseError


def load(data: bytes, fmt: str = 'auto', kind: str = 'auto') -> List[Tuple[str, bytes]]:
    if not data:
        raise ParseError('empty input')
    if fmt == 'auto':
        fmt = 'pem' if b'-----BEGIN ' in data else 'der'
    if fmt == 'der':
        return [(kind, data)]
    try:
        text = data.decode('ascii')
        if '\r' in text.replace('\r\n', ''):
            raise ParseError('invalid PEM line ending')
        lines = text.replace('\r\n', '\n').split('\n')
    except UnicodeDecodeError:
        raise ParseError('PEM must be ASCII')
    entries = []
    label = None
    body = []
    labels = {'CERTIFICATE': 'cert', 'CERTIFICATE REQUEST': 'csr', 'NEW CERTIFICATE REQUEST': 'csr'}
    for line in lines:
        if label is None:
            if not line.strip():
                continue
            match = re.fullmatch(r'-----BEGIN (.+)-----', line)
            if not match:
                raise ParseError('stray text outside PEM block')
            label = match.group(1)
            if 'PRIVATE KEY' in label:
                raise ParseError('private keys are disallowed')
            if label not in labels:
                raise ParseError('unsupported PEM label: ' + label)
            if kind != 'auto' and kind != labels[label]:
                raise ParseError('PEM label does not match requested kind')
            body = []
        elif line.startswith('-----END '):
            if line != '-----END ' + label + '-----' or not body:
                raise ParseError('invalid PEM end or empty body')
            try:
                decoded = base64.b64decode(''.join(body), validate=True)
            except (binascii.Error, ValueError):
                raise ParseError('invalid PEM base64')
            if not decoded:
                raise ParseError('empty PEM body')
            entries.append((labels[label], decoded))
            label = None
        elif not re.fullmatch(r'[A-Za-z0-9+/=]+', line):
            raise ParseError('invalid PEM body')
        else:
            body.append(line)
    if label is not None or not entries:
        raise ParseError('unclosed or missing PEM block')
    return entries
