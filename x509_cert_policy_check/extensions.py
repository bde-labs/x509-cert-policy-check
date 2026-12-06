from __future__ import annotations

import ipaddress
from .der import DerViolation, ParseError, decode_oid, parse_der_exact, violation
from .key_policy import expect
from .oid import ANY_EKU, SERVER_AUTH


def valid_name(node):
    """Validate the RDNSequence and its AttributeTypeAndValue entries."""
    if node.tag != 0x30:
        return False
    for rdn in node.children:
        if rdn.tag != 0x31 or not rdn.children:
            return False
        for attribute in rdn.children:
            if (attribute.tag != 0x30 or len(attribute.children) != 2
                    or attribute.children[0].tag != 6):
                return False
    return True


def valid_general_name(name):
    tag, children = name.tag, name.children
    if tag in (0x81, 0x82, 0x86):
        return bool(name.content) and all(33 <= b <= 126 for b in name.content)
    if tag == 0x87:
        return len(name.content) in (4, 16)
    if tag == 0x88:
        try:
            decode_oid(name.content, 'subjectAltName')
            return True
        except DerViolation:
            return False
    if tag == 0xa0:  # otherName: OID and explicitly tagged value
        return (len(children) == 2 and children[0].tag == 6
                and children[1].tag == 0xa0 and len(children[1].children) == 1)
    if tag == 0xa4:  # directoryName: explicitly tagged Name
        return len(children) == 1 and valid_name(children[0])
    if tag == 0xa5:  # ediPartyName: optional nameAssigner, required partyName
        tags = [child.tag for child in children]
        if tags not in ([0xa1], [0xa0, 0xa1]):
            return False
        return all(len(child.children) == 1 and child.children[0].tag in
                   (0x0c, 0x13, 0x14, 0x1c, 0x1e) and child.children[0].content
                   for child in children)
    if tag == 0xa3:  # x400Address: ORAddress with required standard attributes
        tags = [child.tag for child in children]
        if tags not in ([0x30], [0x30, 0x30], [0x30, 0x31], [0x30, 0x30, 0x31]):
            return False
        standard = children[0].children
        allowed = (0x61, 0x62, 0xa0, 0xa1, 0x82, 0x83, 0xa4, 0x85, 0xa6)
        positions = [allowed.index(item.tag) if item.tag in allowed else -1 for item in standard]
        if -1 in positions or positions != sorted(set(positions)):
            return False
        for item in standard:
            if not item.content:
                return False
        for item in children[1:]:
            if not item.children:
                return False
            if item.tag == 0x30:
                if any(entry.tag != 0x30 or len(entry.children) != 2 or
                       any(part.tag != 0x13 or not part.content for part in entry.children)
                       for entry in item.children):
                    return False
            elif any(entry.tag != 0x30 or len(entry.children) != 2 or
                     entry.children[0].tag != 0x80 or entry.children[1].tag != 0xa1 or
                     len(entry.children[1].children) != 1 for entry in item.children):
                return False
        return True
    return False


def extensions(node, report, index, subject_empty=False, csr=False):
    expect(node, 0x30)
    state = {'is_ca': False, 'sans': [], 'san_present': False, 'san_critical': False, 'eku': None}
    add = lambda code, field, msg, severity='error': report.add(index, severity, code, field, msg)
    if not node.children:
        add('x509_empty_extensions', 'extensions', 'extensions must not be empty')
    seen = set()
    usage = []
    for ext in node.children:
        expect(ext, 0x30)
        items = ext.children
        if len(items) not in (2, 3):
            raise ParseError('invalid extension')
        ident = decode_oid(expect(items[0], 6).content)
        if ident in seen:
            add('x509_duplicate_extension', 'extensions', 'duplicate extension ' + ident)
        seen.add(ident)
        critical = False
        if len(items) == 3:
            critical = expect(items[1], 1).content == b'\xff'
            if not critical:
                violation('der_default_value_encoded', 'extensions.critical', 'default FALSE is encoded')
        raw = expect(items[-1], 4).content
        inner = parse_der_exact(raw, 'extnValue')
        if ident == '2.5.29.19':
            expect(inner, 0x30)
            parts = inner.children
            if parts and parts[0].tag == 1:
                state['is_ca'] = parts[0].content == b'\xff'
                if not state['is_ca']:
                    violation('der_default_value_encoded', 'basicConstraints.cA', 'default FALSE is encoded')
                parts = parts[1:]
            if len(parts) > 1:
                raise ParseError('invalid BasicConstraints')
            if parts:
                path = int.from_bytes(expect(parts[0], 2).content, 'big', signed=True)
                if not state['is_ca']:
                    add('x509_pathlen_without_ca', 'basicConstraints', 'path length requires CA')
                if path < 0:
                    add('x509_negative_pathlen', 'basicConstraints', 'negative path length')
            if state['is_ca'] and not critical:
                add('x509_ca_basic_constraints_not_critical', 'basicConstraints', 'CA BasicConstraints must be critical')
            if csr and state['is_ca']:
                add('csr_requests_ca', 'basicConstraints', 'CSR requests CA status', 'warning')
        elif ident == '2.5.29.15':
            expect(inner, 3)
            unused, data = inner.content[0], inner.content[1:]
            usage = [i for i in range(len(data) * 8 - unused) if data[i // 8] & (0x80 >> (i % 8))]
            if not usage:
                add('x509_key_usage_empty', 'keyUsage', 'KeyUsage is empty')
            elif usage[-1] != len(data) * 8 - unused - 1:
                add('der_bitstring_trailing_zero_bits', 'keyUsage', 'NamedBitList has trailing zero bits')
            if any(i >= 9 for i in usage):
                add('x509_key_usage_unknown_bit', 'keyUsage', 'unknown KeyUsage bit')
            if (7 in usage or 8 in usage) and 4 not in usage:
                add('x509_key_usage_agreement_required', 'keyUsage', 'encipherOnly and decipherOnly require keyAgreement')
        elif ident == '2.5.29.17':
            state['san_present'], state['san_critical'] = True, critical
            expect(inner, 0x30)
            if not inner.children:
                add('x509_san_empty', 'subjectAltName', 'GeneralNames is empty')
            for name in inner.children:
                tag = name.tag
                valid = valid_general_name(name)
                if valid and tag == 0x82:
                    state['sans'].append('DNS:' + name.content.decode('ascii'))
                elif valid and tag == 0x87:
                    state['sans'].append('IP:' + str(ipaddress.ip_address(name.content)))
                if not valid:
                    add('x509_san_invalid_general_name', 'subjectAltName', 'invalid GeneralName')
        elif ident == '2.5.29.37':
            expect(inner, 0x30)
            eku = [decode_oid(expect(n, 6).content) for n in inner.children]
            state['eku'] = eku
            if not eku:
                add('x509_eku_empty', 'extendedKeyUsage', 'ExtendedKeyUsage is empty')
            if len(set(eku)) != len(eku):
                add('x509_eku_duplicate_oid', 'extendedKeyUsage', 'duplicate ExtendedKeyUsage OID')
    if 5 in usage and not state['is_ca']:
        add('x509_key_cert_sign_without_ca', 'keyUsage', 'keyCertSign requires CA status')
    if not state['is_ca'] and state['eku'] is not None and ANY_EKU in state['eku']:
        add('x509_any_eku_warning', 'extendedKeyUsage', 'anyExtendedKeyUsage on subscriber', 'warning')
    return state


def certificate_rules(state, report, index, subject_empty):
    add = lambda code, field, msg: report.add(index, 'error', code, field, msg)
    if subject_empty and state['is_ca']:
        add('x509_ca_empty_subject', 'subject', 'CA subject must not be empty')
    if subject_empty and not state['is_ca'] and not (state['san_present'] and state['san_critical']):
        add('x509_empty_subject_requires_critical_san', 'subjectAltName', 'empty subject requires critical SAN')
    if not state['is_ca'] and (state['eku'] is None or SERVER_AUTH in state['eku'] or ANY_EKU in state['eku']) and not state['san_present']:
        add('x509_server_missing_san', 'subjectAltName', 'TLS server subscriber certificate requires SubjectAlternativeName')
