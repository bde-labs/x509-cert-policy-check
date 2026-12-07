# x509-cert-policy-check

Audit saved X.509 certificates and PKCS#10 requests for DER encoding and key policy offline.

[![Checks](https://github.com/bde-labs/x509-cert-policy-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/x509-cert-policy-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-green) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

From a checkout containing the samples:

```sh
uvx --from git+https://github.com/bde-labs/x509-cert-policy-check x509-cert-policy-check samples/valid_p384_server.pem
pipx install git+https://github.com/bde-labs/x509-cert-policy-check
python3 -B -m x509_cert_policy_check.cli samples/valid_p384_server.pem
```

```text
PASS: 1 artifact(s), 0 error(s), 0 warning(s)
```

```sh
python3 -B -m x509_cert_policy_check.cli samples/failing_p256_policy.pem --profile p384-strict --as-of 2026-06-01T00:00:00Z
```

```text
FAIL: 1 artifact(s), 4 error(s), 0 warning(s)
ERROR: sig_alg_weak: weak signature algorithm ecdsa-with-SHA1 (1.2.840.10045.4.1)
ERROR: key_ec_curve_below_min_bits: EC curve secp256r1 (256 bits) < minimum 384 bits
ERROR: x509_server_missing_san: TLS server subscriber certificate requires SubjectAlternativeName
ERROR: cab_validity_exceeds_max: subscriber validity 250.0 days exceeds CA/B BR limit of 200 days
```

Use `--json` for structured output, `--strict-warnings` to fail on warnings, and `-` to read standard input. The program returns 0 for a pass, 1 for policy or DER violations, and 2 for invalid input or usage.

## What it checks

The auditor reads PEM bundles or DER certificates and requests. It checks DER encoding, certificate fields and selected extensions, key algorithms and sizes, signature algorithm policy, and subscriber validity limits. The `p384-strict` profile raises the default ECC minimum to 384 bits. `--as-of` checks whether a certificate is valid at a supplied UTC time.

## Scope and non-goals

This is a static policy auditor. It does not verify signatures, build trust chains, check revocation, validate DNS ownership, or test whether an EC point lies on its curve. Synthetic samples contain dummy signatures. A pass is not a substitute for certificate path validation.

## Contributing

Issues, synthetic fixtures, and pull requests are welcome. Run `bash check` before submitting changes.

Report bugs or request checks at https://github.com/bde-labs/x509-cert-policy-check/issues. Ask questions and share fixtures at https://github.com/bde-labs/x509-cert-policy-check/discussions.
