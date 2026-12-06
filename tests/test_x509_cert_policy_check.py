from __future__ import annotations

import json
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from x509_cert_policy_check.auditor import audit
from x509_cert_policy_check.der import DerViolation, ParseError, parse_der_exact
from x509_cert_policy_check.model import Report
from x509_cert_policy_check.extensions import extensions, certificate_rules
from x509_cert_policy_check.key_policy import spki, signature
from x509_cert_policy_check.pem import load
from x509_cert_policy_check.validity import check

SAMPLES = Path(__file__).resolve().parent.parent / 'samples'


def run(*args, data=None):
    return subprocess.run([sys.executable, '-B', '-m', 'x509_cert_policy_check', *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)


def codes(report):
    return [x['code'] for x in report.findings]

def tlv(tag, content):
    length = len(content)
    encoded = bytes([length]) if length < 128 else (b'\x81' + bytes([length]) if length < 256 else b'\x82' + length.to_bytes(2, 'big'))
    return bytes([tag]) + encoded + content


def sequence(*parts):
    return tlv(0x30, b''.join(parts))


def integer(value):
    return tlv(2, value.to_bytes(1, 'big', signed=True))


def oid_bytes(value):
    components = [int(x) for x in value.split('.')]
    values = [components[0] * 40 + components[1]] + components[2:]
    content = b''
    for number in values:
        encoded = [number & 127]
        number >>= 7
        while number:
            encoded.insert(0, 128 | (number & 127))
            number >>= 7
        content += bytes(encoded)
    return tlv(6, content)


def extension(ident, inner):
    return sequence(oid_bytes(ident), tlv(4, inner))


def sample_node():
    return parse_der_exact(load((SAMPLES / 'valid_p384_server.pem').read_bytes())[0][1])


def cert_with_fields(root, fields):
    return sequence(sequence(*fields), root.children[1].raw, root.children[2].raw)



class AuditorTests(unittest.TestCase):
    def test_valid_single_pem_cert_passes(self):
        result = run(str(SAMPLES / 'valid_p384_server.pem'), '--profile', 'p384-strict', '--as-of', '2026-06-01T00:00:00Z', '--json')
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual((data['verdict'], data['artifacts'][0]['validity_days'], data['artifacts'][0]['sans']), ('PASS', 199.0, ['DNS:api.example.com']))

    def test_valid_multi_cert_pem_bundle_passes(self):
        result = run(str(SAMPLES / 'valid_bundle.pem'), '--json')
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout)['artifact_count'], 2)

    def test_valid_raw_der_cert_auto_kind_passes(self):
        der = load((SAMPLES / 'valid_p384_server.pem').read_bytes())[0][1]
        self.assertEqual(run('-', '--json', data=der).returncode, 0)

    def test_valid_pkcs10_csr_both_pem_labels_pass(self):
        data = (SAMPLES / 'valid_p384_csr.pem').read_bytes()
        for candidate in (data, data.replace(b'CERTIFICATE REQUEST', b'NEW CERTIFICATE REQUEST')):
            result = run('-', '--json', data=candidate)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout)['artifacts'][0]['kind'], 'csr')

    def test_valid_raw_der_csr_auto_kind_passes(self):
        der = load((SAMPLES / 'valid_p384_csr.pem').read_bytes())[0][1]
        self.assertEqual(json.loads(run('-', '--json', data=der).stdout)['artifacts'][0]['kind'], 'csr')

    def test_stdin_dash_reads_raw_der_and_pem(self):
        pem = (SAMPLES / 'valid_p384_server.pem').read_bytes()
        for data in (pem, load(pem)[0][1]):
            self.assertEqual(run('-', data=data).returncode, 0)

    def test_pem_rejects_private_key_and_unknown_labels_exit_2(self):
        for label in ('PRIVATE KEY', 'SOMETHING-PRIVATE KEY', 'SOMETHING ELSE', 'UNKNOWN-LABEL'):
            result = run('-', data=('-----BEGIN %s-----\nAA==\n-----END %s-----\n' % (label, label)).encode())
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b'')
            self.assertIn(b'private keys are disallowed' if 'PRIVATE KEY' in label else b'unsupported PEM label', result.stderr)

    def test_pem_rejects_malformed_base64_unclosed_and_stray_text_exit_2(self):
        for data in (b'-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----', b'-----BEGIN CERTIFICATE-----\nAA==', b'stray\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----', b'-----BEGIN CERTIFICATE-----\rAA==\r-----END CERTIFICATE-----'):
            self.assertEqual(run('-', data=data).returncode, 2)

    def assert_der_code(self, data, code):
        with self.assertRaises(DerViolation) as caught:
            parse_der_exact(data)
        self.assertEqual(caught.exception.code, code)

    def test_der_rejects_indefinite_and_non_minimal_lengths(self):
        for data, code in ((b'\x30\x80', 'der_indefinite_length'), (b'\x30\x81\x00', 'der_non_minimal_length'), (b'\x30\xff', 'der_non_minimal_length')):
            self.assert_der_code(data, code)

    def test_der_rejects_non_minimal_integer_and_bad_boolean_null_oid(self):
        for data, code in ((b'\x02\x02\x00\x01', 'der_non_minimal_integer'), (b'\x01\x01\x01', 'der_non_canonical_boolean'), (b'\x05\x01\x00', 'der_invalid_null'), (b'\x06\x01\x80', 'der_invalid_oid')):
            self.assert_der_code(data, code)

    def test_der_rejects_bad_bitstring_unused_bits_and_nonzero_padding(self):
        self.assert_der_code(b'\x03\x01\x08', 'der_bitstring_invalid_unused_bits')
        self.assert_der_code(b'\x03\x02\x01\x01', 'der_bitstring_nonzero_padding')

    def test_der_rejects_trailing_bytes_and_invalid_tag_form(self):
        self.assert_der_code(b'\x30\x00\x00', 'der_trailing_bytes')
        self.assert_der_code(b'\x10\x00', 'der_invalid_tag_form')
        self.assert_der_code(sequence(b'\x00\x00'), 'der_invalid_tag_form')
        cert = sample_node()
        fields = [n.raw for n in cert.children[0].children]
        fields[3] = sequence(b'\x00\x00')
        self.assertIn('der_invalid_tag_form', codes(audit([('cert', cert_with_fields(cert, fields))])))
        for constructed_string in (tlv(0x2c, tlv(0x0c, b'Example')), tlv(0x34, tlv(0x14, b'Example')), tlv(0x3e, tlv(0x1e, b'\x00A'))):
            self.assert_der_code(constructed_string, 'der_invalid_tag_form')
        fields = [n.raw for n in cert.children[0].children]
        fields[5] = sequence(tlv(0x31, sequence(oid_bytes('2.5.4.3'), tlv(0x2c, tlv(0x0c, b'Example')))))
        self.assertIn('der_invalid_tag_form', codes(audit([('cert', cert_with_fields(cert, fields))])))
        self.assert_der_code(tlv(0x31, integer(2) + integer(1)), 'der_set_order')
        cert = sample_node()
        fields = [n.raw for n in cert.children[0].children]
        fields[3] = sequence(tlv(0x31, sequence(oid_bytes('2.5.4.6'), tlv(19, b'Z')) + sequence(oid_bytes('2.5.4.3'), tlv(19, b'A'))))
        self.assertIn('der_set_order', codes(audit([('cert', cert_with_fields(cert, fields))])))
        root = parse_der_exact(load((SAMPLES / 'valid_p384_csr.pem').read_bytes())[0][1])
        parts = [n.raw for n in root.children[0].children]
        attrs = [sequence(oid_bytes('1.2.3.5'), tlv(0x31, integer(1))), sequence(oid_bytes('1.2.3.4'), tlv(0x31, integer(1)))]
        parts[3] = tlv(0xa0, b''.join(attrs))
        self.assertIn('der_set_order', codes(audit([('csr', sequence(sequence(*parts), root.children[1].raw, root.children[2].raw))])))

    def test_der_truncated_binary_exits_2(self):
        self.assertEqual(run('-', data=b'\x30\x02\x02').returncode, 2)
        data = b'\x05\x00'
        for _ in range(1100):
            data = sequence(data)
        result = run('-', data=data)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b'')
        self.assertNotIn(b'Traceback', result.stderr)

    def test_profile_p384_strict_and_min_ecc_bits_override(self):
        path = str(SAMPLES / 'failing_p256_policy.pem')
        strict = json.loads(run(path, '--profile', 'p384-strict', '--json').stdout)
        override = json.loads(run(path, '--profile', 'p384-strict', '--min-ecc-bits', '256', '--json').stdout)
        self.assertIn('key_ec_curve_below_min_bits', [x['code'] for x in strict['findings']])
        self.assertNotIn('key_ec_curve_below_min_bits', [x['code'] for x in override['findings']])

    def test_cab_br_validity_step_down_tiers_398_200_100_47_and_warnings(self):
        for year, month, day, should, must in ((2025, 1, 1, 397, 398), (2026, 3, 15, 199, 200), (2027, 3, 15, 99, 100), (2029, 3, 15, 46, 47)):
            before = datetime(year, month, day, tzinfo=timezone.utc)
            for seconds, expected in ((should * 86400, []), (must * 86400, ['cab_validity_exceeds_recommended']), (must * 86400 + 1, ['cab_validity_exceeds_max'])):
                report = Report()
                check(before, before + timedelta(seconds=seconds - 1), False, None, report, 0)
                self.assertEqual(codes(report), expected)

    def test_ca_cert_exempt_from_cab_br_subscriber_validity_cap(self):
        report = Report()
        before = datetime(2029, 4, 1, tzinfo=timezone.utc)
        check(before, before + timedelta(days=500), True, None, report, 0)
        self.assertEqual(codes(report), [])

    def test_as_of_not_yet_valid_expired_and_csr_noop(self):
        cert = str(SAMPLES / 'valid_p384_server.pem')
        for date, code in (('2026-01-01T00:00:00Z', 'cert_not_yet_valid'), ('2027-01-01T00:00:00Z', 'cert_expired')):
            result = json.loads(run(cert, '--as-of', date, '--json').stdout)
            self.assertIn(code, [x['code'] for x in result['findings']])
            self.assertEqual(run(str(SAMPLES / 'valid_p384_csr.pem'), '--as-of', date).returncode, 0)

    def test_cli_missing_and_invalid_options_exit_2(self):
        for args in ((), ('missing-file',), ('--bad',), ('-', '--as-of', 'bad'), ('-', '--as-of', ''), ('-', '--min-rsa-bits', '513'), ('-', '--min-ecc-bits', '0'), (str(SAMPLES / 'valid_p384_csr.pem'), '--kind', 'cert')):
            self.assertEqual(run(*args, data=b'').returncode, 2)

    def test_bundled_samples_cli_and_json_output(self):
        result = run(str(SAMPLES / 'failing_p256_policy.pem'), '--profile', 'p384-strict', '--as-of', '2026-06-01T00:00:00Z', '--json')
        self.assertEqual(result.returncode, 1)
        self.assertEqual([f['code'] for f in json.loads(result.stdout)['findings']], ['sig_alg_weak', 'key_ec_curve_below_min_bits', 'x509_server_missing_san', 'cab_validity_exceeds_max'])

    def test_der_rejects_encoded_default_values(self):
        ext = sequence(oid_bytes('2.5.29.19'), b'\x01\x01\x00', tlv(4, sequence()))
        with self.assertRaises(DerViolation) as caught:
            extensions(parse_der_exact(sequence(ext)), Report(), 0)
        self.assertEqual(caught.exception.code, 'der_default_value_encoded')
        ext = extension('2.5.29.19', sequence(b'\x01\x01\x00'))
        with self.assertRaises(DerViolation):
            extensions(parse_der_exact(sequence(ext)), Report(), 0)
        sha256 = sequence(oid_bytes('2.16.840.1.101.3.4.2.1'), b'\x05\x00')
        sha1 = sequence(oid_bytes('1.3.14.3.2.26'), b'\x05\x00')
        mgf = oid_bytes('1.2.840.113549.1.1.8')
        for pss_parts in (
            [tlv(0xa0, sha1)],
            [tlv(0xa0, sha256), tlv(0xa1, sequence(mgf, sha1))],
            [tlv(0xa0, sha256), tlv(0xa1, sequence(mgf, sha256)), tlv(0xa2, integer(20))],
            [tlv(0xa0, sha256), tlv(0xa1, sequence(mgf, sha256)), tlv(0xa2, integer(32)), tlv(0xa3, integer(1))],
        ):
            with self.subTest(pss_parts=pss_parts), self.assertRaises(DerViolation) as caught:
                signature(parse_der_exact(sequence(oid_bytes('1.2.840.113549.1.1.10'), sequence(*pss_parts))), Report(), 0)
            self.assertEqual(caught.exception.code, 'der_default_value_encoded')

    def test_x509_version_and_unique_id_rules(self):
        cert = sample_node()
        info = cert.children[0]
        fields = [n.raw for n in info.children]
        fields[0] = tlv(0xa0, integer(4))
        report = audit([('cert', cert_with_fields(cert, fields))])
        self.assertIn('x509_invalid_version', codes(report))
        fields = [n.raw for n in info.children][1:]
        fields.insert(-1, tlv(0x81, b'\x00\x80'))
        report = audit([('cert', cert_with_fields(cert, fields))])
        self.assertIn('x509_v1_unique_id_forbidden', codes(report))
        self.assertIn('x509_extensions_require_v3', codes(report))
        self.assertIn('cab_subscriber_requires_v3', codes(report))
        base = [n.raw for n in info.children]
        uid1, uid2 = tlv(0x81, b'\x00\x80'), tlv(0x82, b'\x00\x80')
        for suffix in ([uid1, uid1], [uid2, uid1], [base[-1], uid1], [base[-1], base[-1]]):
            with self.subTest(suffix=suffix), self.assertRaises(ParseError):
                audit([('cert', cert_with_fields(cert, base[:-1] + suffix))])

    def test_x509_serial_non_positive_and_over_20_octets(self):
        cert = sample_node()
        fields = [n.raw for n in cert.children[0].children]
        fields[1] = integer(0)
        self.assertIn('x509_serial_not_positive', codes(audit([('cert', cert_with_fields(cert, fields))])))
        fields[1] = tlv(2, b'\x01' * 21)
        self.assertIn('x509_serial_too_long', codes(audit([('cert', cert_with_fields(cert, fields))])))

    def test_x509_signature_alg_mismatch_and_empty_issuer(self):
        cert = sample_node()
        fields = [n.raw for n in cert.children[0].children]
        fields[2] = sequence(oid_bytes('1.2.840.10045.4.1'))
        fields[3] = sequence()
        report = audit([('cert', cert_with_fields(cert, fields))])
        self.assertIn('x509_signature_alg_mismatch', codes(report))
        self.assertIn('x509_empty_issuer', codes(report))
        for position in (3, 5):
            for bad in (sequence(integer(1)), sequence(tlv(0x31, b'')), sequence(tlv(0x31, sequence(integer(1), integer(2))))):
                fields = [n.raw for n in cert.children[0].children]
                fields[position] = bad
                with self.subTest(position=position, bad=bad), self.assertRaises(ParseError):
                    audit([('cert', cert_with_fields(cert, fields))])

    def test_x509_time_cutoff_utctime_vs_generalizedtime_and_inverted_validity(self):
        cert = sample_node()
        fields = [n.raw for n in cert.children[0].children]
        fields[4] = sequence(tlv(24, b'20260101000000Z'), tlv(23, b'250101000000Z'))
        report = audit([('cert', cert_with_fields(cert, fields))])
        self.assertIn('x509_time_encoding_cutoff', codes(report))
        self.assertIn('x509_validity_inverted', codes(report))
        for date, expected in ((datetime(2024, 1, 1, tzinfo=timezone.utc), {'cert_not_yet_valid'}), (datetime(2027, 1, 1, tzinfo=timezone.utc), {'cert_expired'}), (datetime(2025, 6, 1, tzinfo=timezone.utc), {'cert_not_yet_valid', 'cert_expired'})):
            report = audit([('cert', cert_with_fields(cert, fields))], as_of=date)
            self.assertTrue(expected.issubset(codes(report)))

    def test_x509_duplicate_and_empty_extensions(self):
        report = Report()
        extensions(parse_der_exact(sequence()), report, 0)
        self.assertIn('x509_empty_extensions', codes(report))
        ext = extension('2.5.29.17', sequence(tlv(0x82, b'example.com')))
        report = Report()
        extensions(parse_der_exact(sequence(ext, ext)), report, 0)
        self.assertIn('x509_duplicate_extension', codes(report))

    def test_basic_constraints_and_key_usage_consistency(self):
        report = Report()
        constraints = extension('2.5.29.19', sequence(integer(-1)))
        usage = extension('2.5.29.15', tlv(3, b'\x02\x04'))
        extensions(parse_der_exact(sequence(constraints, usage)), report, 0)
        self.assertTrue({'x509_negative_pathlen', 'x509_pathlen_without_ca', 'x509_key_cert_sign_without_ca'}.issubset(codes(report)))

    def test_key_usage_empty_trailing_zeros_unknown_bit_and_agreement_rule(self):
        for value, code in ((b'\x00', 'x509_key_usage_empty'), (b'\x00\x80', 'der_bitstring_trailing_zero_bits'), (b'\x06\x00\x40', 'x509_key_usage_unknown_bit'), (b'\x00\x01', 'x509_key_usage_agreement_required')):
            report = Report()
            extensions(parse_der_exact(sequence(extension('2.5.29.15', tlv(3, value)))), report, 0)
            self.assertIn(code, codes(report))

    def test_san_empty_subject_criticality_server_requirement_and_general_names(self):
        report = Report()
        state = extensions(parse_der_exact(sequence(extension('2.5.29.17', sequence(tlv(0x82, b'bad name'), tlv(0x87, b'bad'))))), report, 0)
        certificate_rules(state, report, 0, True)
        self.assertIn('x509_san_invalid_general_name', codes(report))
        self.assertIn('x509_empty_subject_requires_critical_san', codes(report))
        report = Report()
        state = extensions(parse_der_exact(sequence(extension('2.5.29.17', sequence()))), report, 0)
        self.assertIn('x509_san_empty', codes(report))
        for name in (tlv(0xa0, b''), tlv(0x81, b''), tlv(0xa3, b''), tlv(0xa4, b''), tlv(0xa4, sequence(integer(1))), tlv(0xa5, b''), tlv(0x86, b'bad name'), tlv(0x88, b'\x80')):
            report = Report()
            extensions(parse_der_exact(sequence(extension('2.5.29.17', sequence(name)))), report, 0)
            self.assertIn('x509_san_invalid_general_name', codes(report))
        report = Report()
        valid_names = (tlv(0xa0, oid_bytes('1.2.3') + tlv(0xa0, integer(1))), tlv(0x81, b'user' + bytes([64]) + b'example.com'), tlv(0xa3, sequence()), tlv(0xa4, sequence()), tlv(0xa5, tlv(0xa1, tlv(0x0c, b'Party'))), tlv(0x86, b'https://example.com'), tlv(0x88, b'\x2a\x03'))
        extensions(parse_der_exact(sequence(extension('2.5.29.17', sequence(*valid_names)))), report, 0)
        self.assertNotIn('x509_san_invalid_general_name', codes(report))
        state['san_present'] = False
        certificate_rules(state, report, 0, False)
        self.assertIn('x509_server_missing_san', codes(report))

    def test_eku_empty_duplicate_and_any_eku_warning(self):
        for inner, expected in ((sequence(), 'x509_eku_empty'), (sequence(oid_bytes('2.5.29.37.0'), oid_bytes('2.5.29.37.0')), 'x509_eku_duplicate_oid')):
            report = Report()
            extensions(parse_der_exact(sequence(extension('2.5.29.37', inner))), report, 0)
            self.assertIn(expected, codes(report))
            if expected.endswith('duplicate_oid'):
                self.assertIn('x509_any_eku_warning', codes(report))

    def test_csr_invalid_version_and_extension_request_rules(self):
        root = parse_der_exact(load((SAMPLES / 'valid_p384_csr.pem').read_bytes())[0][1])
        parts = [n.raw for n in root.children[0].children]
        parts[0] = integer(1)
        attr = root.children[0].children[3].children[0].raw
        parts[3] = tlv(0xa0, attr + attr)
        report = audit([('csr', sequence(sequence(*parts), root.children[1].raw, root.children[2].raw))])
        self.assertIn('csr_invalid_version', codes(report))
        self.assertIn('csr_duplicate_extension_request', codes(report))
        parts[3] = tlv(0xa0, sequence(oid_bytes('1.2.840.113549.1.9.14'), tlv(0x31, b'')))
        report = audit([('csr', sequence(sequence(*parts), root.children[1].raw, root.children[2].raw))])
        self.assertIn('csr_invalid_extension_request', codes(report))

    def test_rsa_spki_params_pss_forbidden_modulus_bits_div8_and_exponent(self):
        report = Report()
        node = parse_der_exact(sequence(sequence(oid_bytes('1.2.840.113549.1.1.1')), tlv(3, b'\x00' + sequence(integer(3), integer(2)))))
        spki(node, report, 0, 2048, 256)
        self.assertTrue({'key_rsa_params_must_be_null', 'key_rsa_modulus_too_small', 'key_rsa_modulus_not_div8', 'key_rsa_exponent_invalid'}.issubset(codes(report)))
        report = Report()
        node = parse_der_exact(sequence(sequence(oid_bytes('1.2.840.113549.1.1.10')), tlv(3, b'\x00')))
        spki(node, report, 0, 2048, 256)
        self.assertIn('key_rsa_pss_spki_forbidden', codes(report))

    def test_ec_spki_named_curve_allowlist_explicit_reject_and_point_encoding(self):
        for params, key, expected in ((b'', b'', 'key_ec_explicit_or_missing_curve'), (oid_bytes('1.3.132.0.33'), b'', 'key_ec_disallowed_curve'), (oid_bytes('1.3.132.0.34'), b'bad', 'key_ec_invalid_point_encoding')):
            report = Report()
            node = parse_der_exact(sequence(sequence(oid_bytes('1.2.840.10045.2.1'), params), tlv(3, b'\x00' + key)))
            spki(node, report, 0, 2048, 256)
            self.assertIn(expected, codes(report))

    def test_rfc8410_keys_absent_params_lengths_and_min_ecc_bits(self):
        report = Report()
        node = parse_der_exact(sequence(sequence(oid_bytes('1.3.101.112'), b'\x05\x00'), tlv(3, b'\x00x')))
        spki(node, report, 0, 2048, 384)
        self.assertTrue({'key_rfc8410_params_must_be_absent', 'key_rfc8410_invalid_key_length', 'key_ec_curve_below_min_bits'}.issubset(codes(report)))

    def test_signature_algorithms_weak_unsupported_and_rsassa_pss_params(self):
        for raw, code in ((sequence(oid_bytes('1.2.840.10045.4.1')), 'sig_alg_weak'), (sequence(oid_bytes('1.2.3.4')), 'sig_alg_unsupported'), (sequence(oid_bytes('1.2.840.113549.1.1.10'), sequence()), 'sig_alg_weak')):
            report = Report()
            signature(parse_der_exact(raw), report, 0)
            self.assertIn(code, codes(report))

        sha = oid_bytes('2.16.840.1.101.3.4.2.1')
        sha384 = oid_bytes('2.16.840.1.101.3.4.2.2')
        valid_hash = sequence(sha, b'\x05\x00')
        valid_sha384 = sequence(sha384, b'\x05\x00')
        mgf = oid_bytes('1.2.840.113549.1.1.8')
        for parts in (
            [tlv(0xa0, valid_hash)],
            [tlv(0xa0, valid_hash), tlv(0xa1, sequence(mgf, sequence(oid_bytes('1.3.14.3.2.26'))))],
        ):
            report = Report()
            signature(parse_der_exact(sequence(oid_bytes('1.2.840.113549.1.1.10'), sequence(*parts))), report, 0)
            self.assertIn('sig_alg_weak', codes(report))
        for parts in (
            [tlv(0xa0, sequence(sha, integer(1)))],
            [tlv(0xa0, b'')],
            [tlv(0xa0, valid_hash), tlv(0xa1, sequence(mgf, sequence(sha, integer(1))))],
            [tlv(0xa0, valid_hash), tlv(0xa1, sequence(mgf, valid_sha384))],
            [tlv(0xa0, valid_hash), tlv(0xa1, sequence(mgf, valid_hash))],
            [tlv(0xa0, valid_hash), tlv(0xa1, sequence(mgf, valid_hash)), tlv(0xa2, integer(0))],
            [tlv(0xa0, valid_hash), tlv(0xa1, sequence(mgf, valid_hash)), tlv(0xa2, integer(48))],
            [tlv(0xa0, valid_hash), tlv(0xa2, b'\x05\x00')],
            [tlv(0xa0, valid_hash), tlv(0xa2, integer(-1))],
            [tlv(0xa0, valid_hash), tlv(0xa3, integer(2))],
        ):
            report = Report()
            signature(parse_der_exact(sequence(oid_bytes('1.2.840.113549.1.1.10'), sequence(*parts))), report, 0)
            self.assertIn('sig_alg_invalid_params', codes(report))
        report = Report()
        signature(parse_der_exact(sequence(oid_bytes('1.2.840.113549.1.1.10'), sequence(tlv(0xa0, valid_hash), tlv(0xa1, sequence(mgf, valid_hash)), tlv(0xa2, integer(32))))), report, 0)
        self.assertEqual(codes(report), [])
        cert = sample_node()
        for default_part in (tlv(0xa2, integer(20)), tlv(0xa3, integer(1))):
            pss_alg = sequence(oid_bytes('1.2.840.113549.1.1.10'), sequence(tlv(0xa0, valid_hash), tlv(0xa1, sequence(mgf, valid_hash)), default_part))
            fields = [n.raw for n in cert.children[0].children]
            fields[2] = pss_alg
            self.assertIn('der_default_value_encoded', codes(audit([('cert', sequence(sequence(*fields), pss_alg, cert.children[2].raw))])))

    def test_strict_warnings_promotes_warning_to_exit_1(self):
        cert = sample_node()
        fields = [n.raw for n in cert.children[0].children]
        fields[4] = sequence(tlv(23, b'260401000000Z'), tlv(23, b'261017235959Z'))
        data = cert_with_fields(cert, fields)
        self.assertEqual(run('-', data=data).returncode, 0)
        self.assertEqual(run('-', '--strict-warnings', data=data).returncode, 1)

    def test_bundle_exit_code_precedence_2_over_1_over_0(self):
        bad = (SAMPLES / 'failing_p256_policy.pem').read_bytes()
        good = (SAMPLES / 'valid_p384_server.pem').read_bytes()
        self.assertEqual(run('-', data=good + bad).returncode, 1)
        self.assertEqual(run('-', data=bad + b'-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n').returncode, 2)


if __name__ == '__main__':
    unittest.main()
