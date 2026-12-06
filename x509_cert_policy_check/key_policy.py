from __future__ import annotations

from . import oid
from .der import Node, ParseError, decode_oid, parse_der_exact, violation


def expect(node: Node, tag: int) -> Node:
    if node.tag != tag:
        raise ParseError('unexpected DER tag')
    return node


def algorithm(node: Node):
    expect(node, 0x30)
    if not 1 <= len(node.children) <= 2:
        raise ParseError('invalid AlgorithmIdentifier')
    return decode_oid(expect(node.children[0], 6).content), node.children[1:]


def signature(node, report, index):
    ident, params = algorithm(node)
    name, rule = oid.SIGNATURES.get(ident, (ident, 'unsupported'))
    add = lambda code, msg: report.add(index, 'error', code, 'signatureAlgorithm', msg)
    if rule == 'weak':
        add('sig_alg_weak', 'weak signature algorithm %s (%s)' % (name, ident))
    elif rule == 'unsupported':
        add('sig_alg_unsupported', 'unsupported signature algorithm ' + ident)
    elif rule == 'null' and (len(params) != 1 or params[0].tag != 5):
        add('sig_alg_invalid_params', 'signature algorithm requires NULL parameters')
    elif rule == 'absent' and params:
        add('sig_alg_invalid_params', 'signature algorithm requires absent parameters')
    elif rule == 'pss':
        if len(params) != 1 or params[0].tag != 0x30:
            add('sig_alg_invalid_params', 'PSS requires parameters')
        else:
            sha = {'2.16.840.1.101.3.4.2.1': 32, '2.16.840.1.101.3.4.2.2': 48, '2.16.840.1.101.3.4.2.3': 64}
            parts = params[0].children
            tags = [p.tag for p in parts]
            if any(tag not in (0xa0, 0xa1, 0xa2, 0xa3) for tag in tags) or tags != sorted(set(tags)):
                add('sig_alg_invalid_params', 'invalid PSS parameter fields')
            def hash_algorithm(node):
                ident, hash_params = algorithm(node)
                if hash_params and (len(hash_params) != 1 or hash_params[0].tag != 5):
                    raise ValueError('invalid hash parameters')
                return ident, bool(hash_params)

            hashes = [p for p in parts if p.tag == 0xa0]
            hash_oid = None
            if not hashes:
                add('sig_alg_weak', 'PSS default SHA-1 is weak')
            else:
                try:
                    if len(hashes[0].children) != 1:
                        raise ValueError()
                    hash_oid, has_null = hash_algorithm(hashes[0].children[0])
                except (ValueError, ParseError):
                    add('sig_alg_invalid_params', 'invalid PSS hash algorithm')
                else:
                    if hash_oid == '1.3.14.3.2.26' and has_null:
                        violation('der_default_value_encoded', 'signatureAlgorithm.hashAlgorithm', 'PSS default hashAlgorithm is encoded')
                    if hash_oid not in sha:
                        add('sig_alg_weak', 'PSS requires SHA-256 or stronger')
            mgfs = [p for p in parts if p.tag == 0xa1]
            if not mgfs:
                add('sig_alg_weak', 'PSS default MGF1-SHA-1 is weak')
            else:
                try:
                    if len(mgfs[0].children) != 1:
                        raise ValueError()
                    mgf, p = algorithm(mgfs[0].children[0])
                    if mgf != '1.2.840.113549.1.1.8' or len(p) != 1:
                        raise ValueError()
                    mgf_hash_oid, mgf_has_null = hash_algorithm(p[0])
                except (ValueError, ParseError):
                    add('sig_alg_invalid_params', 'invalid PSS mask generation algorithm')
                else:
                    if mgf_hash_oid == '1.3.14.3.2.26' and mgf_has_null:
                        violation('der_default_value_encoded', 'signatureAlgorithm.maskGenAlgorithm', 'PSS default maskGenAlgorithm is encoded')
                    if mgf_hash_oid in {'1.3.14.3.2.26', '1.2.840.113549.2.5'}:
                        add('sig_alg_weak', 'PSS MGF1 requires SHA-256 or stronger')
                    elif mgf_hash_oid not in sha:
                        add('sig_alg_invalid_params', 'invalid PSS mask generation algorithm')
                    elif hash_oid in sha and mgf_hash_oid != hash_oid:
                        add('sig_alg_invalid_params', 'PSS MGF1 hash must match PSS hashAlgorithm')
            salts = [p for p in parts if p.tag == 0xa2]
            if not salts and hash_oid in sha:
                add('sig_alg_invalid_params', 'PSS saltLength must match hash digest length')
            for part in parts:
                if part.tag in (0xa2, 0xa3):
                    if len(part.children) != 1 or part.children[0].tag != 2:
                        add('sig_alg_invalid_params', 'invalid PSS integer parameter')
                        continue
                    value = int.from_bytes(part.children[0].content, 'big', signed=True)
                    if part.tag == 0xa2:
                        if value == 20:
                            violation('der_default_value_encoded', 'signatureAlgorithm.saltLength', 'PSS default saltLength 20 is encoded')
                        elif value < 0 or (hash_oid in sha and value != sha[hash_oid]):
                            add('sig_alg_invalid_params', 'PSS saltLength must match hash digest length')
                    elif value == 1:
                        violation('der_default_value_encoded', 'signatureAlgorithm.trailerField', 'PSS default trailerField 1 is encoded')
                    else:
                        add('sig_alg_invalid_params', 'invalid PSS integer parameter')
    return name


def spki(node, report, index, min_rsa, min_ecc):
    expect(node, 0x30)
    if len(node.children) != 2:
        raise ParseError('invalid SubjectPublicKeyInfo')
    ident, params = algorithm(node.children[0])
    bits_node = expect(node.children[1], 3)
    if bits_node.content[0] != 0:
        raise ParseError('subject public key has unused bits')
    key = bits_node.content[1:]
    result = {'key_algorithm': None, 'key_curve': None, 'key_bits': None}
    def add(code, field, message, severity='error'):
        report.add(index, severity, code, field, message)
    if ident == oid.PSS:
        add('key_rsa_pss_spki_forbidden', 'spki.algorithm', 'RSA-PSS public keys are forbidden')
    elif ident == oid.RSA:
        result['key_algorithm'] = 'RSA'
        if len(params) != 1 or params[0].tag != 5:
            add('key_rsa_params_must_be_null', 'spki.algorithm', 'RSA parameters must be NULL')
        pub = expect(parse_der_exact(key, 'spki.publicKey'), 0x30)
        if len(pub.children) != 2:
            raise ParseError('invalid RSA public key')
        modulus, exponent = [int.from_bytes(expect(n, 2).content, 'big', signed=True) for n in pub.children]
        bits = modulus.bit_length() if modulus > 0 else 0
        result['key_bits'] = bits
        if modulus <= 0 or bits < min_rsa:
            add('key_rsa_modulus_too_small', 'spki.modulus', 'RSA modulus is too small')
        if bits % 8:
            add('key_rsa_modulus_not_div8', 'spki.modulus', 'RSA modulus bit length is not divisible by 8')
        if exponent < 3 or exponent % 2 == 0:
            add('key_rsa_exponent_invalid', 'spki.exponent', 'invalid RSA exponent')
        elif exponent < 65537:
            add('key_rsa_exponent_below_65537', 'spki.exponent', 'RSA exponent is below 65537', 'warning')
    elif ident == oid.EC:
        result['key_algorithm'] = 'EC'
        if len(params) != 1 or params[0].tag != 6:
            add('key_ec_explicit_or_missing_curve', 'spki.algorithm.namedCurve', 'EC requires a named curve')
        else:
            curve_oid = decode_oid(params[0].content)
            if curve_oid not in oid.CURVES:
                add('key_ec_disallowed_curve', 'spki.algorithm.namedCurve', 'disallowed EC curve ' + curve_oid)
            else:
                name, bits, size = oid.CURVES[curve_oid]
                result.update(key_curve=name, key_bits=bits)
                if bits < min_ecc:
                    add('key_ec_curve_below_min_bits', 'spki.algorithm.namedCurve', 'EC curve %s (%d bits) < minimum %d bits' % (name, bits, min_ecc))
                if len(key) != size or key[:1] != b'\x04':
                    add('key_ec_invalid_point_encoding', 'spki.publicKey', 'invalid EC point encoding')
    elif ident in oid.RFC8410:
        name, bits, size = oid.RFC8410[ident]
        result.update(key_algorithm=name, key_bits=bits)
        if params:
            add('key_rfc8410_params_must_be_absent', 'spki.algorithm', 'parameters must be absent')
        if len(key) != size:
            add('key_rfc8410_invalid_key_length', 'spki.publicKey', 'invalid key length')
        if bits < min_ecc:
            add('key_ec_curve_below_min_bits', 'spki.algorithm', 'key is below minimum ECC bits')
    else:
        add('key_unsupported_algorithm', 'spki.algorithm', 'unsupported public key algorithm ' + ident)
    return result
