from __future__ import annotations

RSA = '1.2.840.113549.1.1.1'
PSS = '1.2.840.113549.1.1.10'
EC = '1.2.840.10045.2.1'
SERVER_AUTH = '1.3.6.1.5.5.7.3.1'
ANY_EKU = '2.5.29.37.0'
CURVES = {'1.2.840.10045.3.1.7': ('secp256r1', 256, 65), '1.3.132.0.34': ('secp384r1', 384, 97), '1.3.132.0.35': ('secp521r1', 521, 133)}
RFC8410 = {'1.3.101.110': ('X25519', 256, 32), '1.3.101.111': ('X448', 448, 56), '1.3.101.112': ('Ed25519', 256, 32), '1.3.101.113': ('Ed448', 448, 57)}
SIGNATURES = {'1.2.840.113549.1.1.4': ('md5WithRSAEncryption', 'weak'), '1.2.840.113549.1.1.5': ('sha1WithRSAEncryption', 'weak'), '1.2.840.10045.4.1': ('ecdsa-with-SHA1', 'weak'), '1.2.840.10040.4.3': ('dsa-with-sha1', 'weak'), '1.2.840.113549.1.1.11': ('sha256WithRSAEncryption', 'null'), '1.2.840.113549.1.1.12': ('sha384WithRSAEncryption', 'null'), '1.2.840.113549.1.1.13': ('sha512WithRSAEncryption', 'null'), '1.2.840.10045.4.3.2': ('ecdsa-with-SHA256', 'absent'), '1.2.840.10045.4.3.3': ('ecdsa-with-SHA384', 'absent'), '1.2.840.10045.4.3.4': ('ecdsa-with-SHA512', 'absent'), '1.3.101.112': ('Ed25519', 'absent'), '1.3.101.113': ('Ed448', 'absent'), PSS: ('RSASSA-PSS', 'pss')}
