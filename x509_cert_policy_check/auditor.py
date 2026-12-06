from __future__ import annotations

from .der import DerViolation, ParseError, decode_oid, parse_der_exact, validate_bitstring, validate_set_order, violation
from .extensions import certificate_rules, extensions, valid_name
from .key_policy import expect, signature, spki
from .model import Report
from .validity import check, parse_time


def audit(entries, min_rsa=2048, min_ecc=256, as_of=None):
    report = Report()
    for index, (kind, data) in enumerate(entries):
        try:
            root = expect(parse_der_exact(data), 0x30)
            if len(root.children) != 3 or root.children[0].tag != 0x30:
                raise ParseError('invalid certificate or CSR structure')
            info, sigalg, sig = root.children
            expect(sig, 3)
            if kind == 'auto':
                kind = 'csr' if [n.tag for n in info.children] == [2, 0x30, 0x30, 0xa0] else 'cert'
            artifact = {'index': index, 'kind': kind}
            report.artifacts.append(artifact)
            sig_name = signature(sigalg, report, index)
            if kind == 'cert':
                cert(info, sigalg, artifact, report, index, min_rsa, min_ecc, as_of)
            else:
                csr(info, artifact, report, index, min_rsa, min_ecc)
            artifact['signature_algorithm'] = sig_name
        except DerViolation as exc:
            if len(report.artifacts) <= index:
                report.artifacts.append({'index': index, 'kind': kind})
            report.add(index, 'error', exc.code, exc.field, exc.message)
    return report


def cert(info, sigalg, out, report, index, min_rsa, min_ecc, as_of):
    parts = info.children
    pos = 0
    version = 0
    add = lambda code, field, msg: report.add(index, 'error', code, field, msg)
    if parts and parts[0].tag == 0xa0:
        if len(parts[0].children) != 1:
            raise ParseError('invalid certificate version')
        version = int.from_bytes(expect(parts[0].children[0], 2).content, 'big', signed=True)
        if version == 0:
            violation('der_default_value_encoded', 'version', 'default version is encoded')
        pos += 1
    if version not in (0, 1, 2):
        add('x509_invalid_version', 'version', 'invalid certificate version')
    out['version'] = version + 1
    if len(parts) < pos + 6:
        raise ParseError('truncated certificate fields')
    serial, inner_sig, issuer, validity, subject, key = parts[pos:pos + 6]
    expect(serial, 2)
    if int.from_bytes(serial.content, 'big', signed=True) <= 0:
        add('x509_serial_not_positive', 'serialNumber', 'serial number must be positive')
    if len(serial.content) > 20:
        add('x509_serial_too_long', 'serialNumber', 'serial number exceeds 20 octets')
    if inner_sig.raw != sigalg.raw:
        add('x509_signature_alg_mismatch', 'signatureAlgorithm', 'signature algorithms differ')
    expect(issuer, 0x30)
    expect(subject, 0x30)
    if not valid_name(issuer) or not valid_name(subject):
        raise ParseError('invalid issuer or subject Name')
    if not issuer.children:
        add('x509_empty_issuer', 'issuer', 'issuer must not be empty')
    expect(validity, 0x30)
    if len(validity.children) != 2:
        raise ParseError('invalid validity')
    before, after = [parse_time(n, report, index) for n in validity.children]
    key_info = spki(key, report, index, min_rsa, min_ecc)
    state = {'is_ca': False, 'sans': [], 'san_present': False, 'san_critical': False, 'eku': None}
    last_optional = 0x80
    for optional in parts[pos + 6:]:
        if optional.tag not in (0x81, 0x82, 0xa3) or optional.tag <= last_optional:
            raise ParseError('duplicate or out-of-order optional certificate field')
        last_optional = optional.tag
        if optional.tag in (0x81, 0x82):
            validate_bitstring(optional.content, 'uniqueID')
            if version == 0:
                add('x509_v1_unique_id_forbidden', 'uniqueID', 'v1 certificate cannot contain unique IDs')
        elif optional.tag == 0xa3:
            if len(optional.children) != 1:
                raise ParseError('invalid extensions wrapper')
            if version != 2:
                add('x509_extensions_require_v3', 'extensions', 'extensions require v3')
            state = extensions(optional.children[0], report, index)
        else:
            raise ParseError('invalid optional certificate field')
    out['is_ca'] = state['is_ca']
    if not state['is_ca'] and version != 2:
        add('cab_subscriber_requires_v3', 'version', 'subscriber certificate must be v3')
    out.update(key_info)
    certificate_rules(state, report, index, not subject.children)
    days = check(before, after, state['is_ca'], as_of, report, index)
    fmt = lambda d: d.strftime('%Y-%m-%dT%H:%M:%SZ') if d else None
    out.update(not_before=fmt(before), not_after=fmt(after), validity_days=round(days, 1) if days is not None else None, sans=state['sans'])


def csr(info, out, report, index, min_rsa, min_ecc):
    parts = info.children
    if len(parts) != 4 or [n.tag for n in parts] != [2, 0x30, 0x30, 0xa0]:
        raise ParseError('invalid CSR information')
    if not valid_name(parts[1]):
        raise ParseError('invalid CSR subject Name')
    version = int.from_bytes(parts[0].content, 'big', signed=True)
    out['version'] = version
    if version != 0:
        report.add(index, 'error', 'csr_invalid_version', 'version', 'CSR version must be 0')
    out.update(spki(parts[2], report, index, min_rsa, min_ecc))
    validate_set_order(parts[3].children, 'attributes')
    requests = 0
    for attr in parts[3].children:
        expect(attr, 0x30)
        if len(attr.children) != 2:
            raise ParseError('invalid CSR attribute')
        ident = decode_oid(expect(attr.children[0], 6).content)
        values = expect(attr.children[1], 0x31)
        if ident == '1.2.840.113549.1.9.14':
            requests += 1
            if requests > 1:
                report.add(index, 'error', 'csr_duplicate_extension_request', 'attributes', 'duplicate extensionRequest')
            if len(values.children) != 1:
                report.add(index, 'error', 'csr_invalid_extension_request', 'attributes', 'extensionRequest must contain one value')
            else:
                state = extensions(values.children[0], report, index, csr=True)
                out['sans'] = state['sans']
