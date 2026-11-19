"""Exercise the in-house Linux release verifier with keys generated in the test."""

import base64
import hashlib
import secrets
import unittest

if __package__:
    from .linux import verified_install as verifier
else:
    from linux import verified_install as verifier


# RFC 8032 section 7.1 tests 1, 2 and 3: secret seed, public key, message, signature.
RFC8032 = (
    ('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
     'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', '',
     'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'),
    ('4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
     '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c', '72',
     '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'),
    ('c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
     'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025', 'af82',
     '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a'),
)
NOW = 1_800_000_000
DAY = 86400


def _encode(point):
    inverse = pow(point[2], verifier._P - 2, verifier._P)
    x, y = point[0] * inverse % verifier._P, point[1] * inverse % verifier._P
    return (y | (x & 1) << 255).to_bytes(32, 'little')


def _scalar(seed):
    digest = hashlib.sha512(seed).digest()
    return (int.from_bytes(digest[:32], 'little') & ((1 << 254) - 8)) | 1 << 254, digest[32:]


def ed25519_public(seed):
    return _encode(verifier._point_mul(_scalar(seed)[0], verifier._BASE))


def ed25519_sign(seed, message):
    scalar, prefix = _scalar(seed)
    public = ed25519_public(seed)
    nonce = int.from_bytes(hashlib.sha512(prefix + message).digest(), 'little') % verifier._L
    r = _encode(verifier._point_mul(nonce, verifier._BASE))
    k = int.from_bytes(hashlib.sha512(r + public + message).digest(), 'little') % verifier._L
    return r + ((nonce + k * scalar) % verifier._L).to_bytes(32, 'little')


def _mpi(raw):
    raw = raw.lstrip(b'\0')
    bits = (len(raw) - 1) * 8 + raw[0].bit_length() if raw else 0
    return bits.to_bytes(2, 'big') + raw


def packet(tag, body):
    return bytes([0xc0 | tag, 0xff]) + len(body).to_bytes(4, 'big') + body


def subpacket(kind, data):
    return bytes([len(data) + 1, kind]) + data


def armor(raw):
    text = base64.b64encode(raw).decode()
    crc = base64.b64encode(verifier._crc24(raw).to_bytes(3, 'big')).decode()
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return ('-----BEGIN PGP SIGNATURE-----\n\n' + '\n'.join(lines) + f'\n={crc}\n'
            '-----END PGP SIGNATURE-----\n').encode()


class TestKey:
    """A disposable v4 Ed25519 OpenPGP key generated for one test."""

    def __init__(self, *, created=NOW - DAY, key_expires=0, flags=b'\x03'):
        self.seed, self.created = secrets.token_bytes(32), created
        self.body = (b'\x04' + created.to_bytes(4, 'big') + bytes([22, 9]) + verifier._ED25519_OID
                     + _mpi(b'\x40' + ed25519_public(self.seed)))
        self.framed = b'\x99' + len(self.body).to_bytes(2, 'big') + self.body
        self.fingerprint = hashlib.sha1(self.framed).hexdigest().upper()
        user_id = b'OA test release key'
        extra = subpacket(27, flags) + (subpacket(9, key_expires.to_bytes(4, 'big')) if key_expires else b'')
        certification = self.signature(0x13, self.framed + b'\xb4' + len(user_id).to_bytes(4, 'big') + user_id,
                                       extra=extra)
        self.keyring = packet(6, self.body) + packet(13, user_id) + packet(2, certification)

    def signature(self, kind, signed, *, created=None, extra=b'', hash_algorithm=10, tweak=None):
        created = self.created if created is None else created
        hashed = subpacket(33, b'\x04' + bytes.fromhex(self.fingerprint)) + subpacket(2, created.to_bytes(4, 'big')) + extra
        prefix = bytes([4, kind, 22, hash_algorithm]) + len(hashed).to_bytes(2, 'big') + hashed
        hasher = {2: hashlib.sha1, 8: hashlib.sha256, 10: hashlib.sha512}[hash_algorithm]
        digest = hasher(signed + prefix + b'\x04\xff' + len(prefix).to_bytes(4, 'big')).digest()
        value = ed25519_sign(self.seed, digest)
        value = tweak(value) if tweak else value
        unhashed = subpacket(16, bytes.fromhex(self.fingerprint)[-8:])
        return (prefix + len(unhashed).to_bytes(2, 'big') + unhashed + digest[:2]
                + _mpi(value[:32]) + _mpi(value[32:]))

    def add_signing_subkey(self, *, consent=True):
        subkey = TestKey()
        signed = self.framed + subkey.framed
        back = subpacket(32, subkey.signature(0x19, signed)) if consent else b''
        self.keyring += packet(14, subkey.body) + packet(2, self.signature(0x18, signed, extra=subpacket(27, b'') + back))
        return subkey

    def detached(self, data, **options):
        return armor(packet(2, self.signature(0x00, data, created=NOW - 60, **options)))


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_vectors_verify_and_tampering_is_refused(self):
        for seed, public, message, signature in RFC8032:
            seed, public, message, signature = map(bytes.fromhex, (seed, public, message, signature))
            with self.subTest(public=public.hex()[:8]):
                self.assertEqual(ed25519_public(seed), public)
                self.assertEqual(ed25519_sign(seed, message), signature)
                self.assertTrue(verifier.ed25519_verify(public, message, signature))
                self.assertFalse(verifier.ed25519_verify(public, message + b'x', signature))
                for index in (0, 31, 32, 63):
                    altered = bytearray(signature)
                    altered[index] ^= 1
                    self.assertFalse(verifier.ed25519_verify(public, message, bytes(altered)))
                other = bytearray(public)
                other[0] ^= 1
                self.assertFalse(verifier.ed25519_verify(bytes(other), message, signature))
                # S + L verifies under a lax reduction; RFC 8032 requires S < L.
                s = int.from_bytes(signature[32:], 'little') + verifier._L
                self.assertFalse(verifier.ed25519_verify(public, message, signature[:32] + s.to_bytes(32, 'little')))

    def test_small_order_and_noncanonical_points_are_refused(self):
        identity = (1).to_bytes(32, 'little')
        order_two = (verifier._P - 1).to_bytes(32, 'little')
        not_canonical = (verifier._P + 1).to_bytes(32, 'little')  # y = 1 encoded above p
        zero_scalar = bytes(32)
        for point in (identity, order_two, not_canonical):
            with self.subTest(point=point.hex()[:8]):
                self.assertIsNone(verifier._decode_point(point))
                # A small-order key with R = identity and S = 0 satisfies the
                # cofactorless equation for every message unless refused.
                self.assertFalse(verifier.ed25519_verify(point, b'any', identity + zero_scalar))
        public = bytes.fromhex(RFC8032[0][1])
        self.assertFalse(verifier.ed25519_verify(public, b'', identity + zero_scalar))


class OpenPGPTests(unittest.TestCase):
    def setUp(self):
        self.key = TestKey()
        self.sums = verifier.canonical_checksums({verifier.ARCHIVE: 'a' * 64})

    def verify(self, signature, *, key=None, data=None, now=NOW):
        key = key or self.key
        return verifier.verify_openpgp(self.sums if data is None else data, signature, key.keyring,
                                       key.fingerprint, now=now)

    def test_signature_by_the_pinned_key_verifies_in_armor_and_binary(self):
        signature = self.key.detached(self.sums)
        self.assertEqual(self.verify(signature), self.key.fingerprint)
        self.assertEqual(self.verify(verifier._dearmor(signature)), self.key.fingerprint)

    def test_changed_bytes_other_keys_and_other_shapes_are_refused(self):
        other = TestKey()
        good = self.key.detached(self.sums)
        corrupt = bytearray(good)
        corrupt[good.index(b'\n\n') + 40] ^= 0x01
        cases = {
            'changed checksums': dict(signature=good, data=self.sums + b'\n'),
            'another key': dict(signature=other.detached(self.sums)),
            'another pinned primary': dict(signature=good, key=other),
            'text signature': dict(signature=armor(packet(2, self.key.signature(0x01, self.sums)))),
            'SHA-1': dict(signature=self.key.detached(self.sums, hash_algorithm=2)),
            'S plus L': dict(signature=self.key.detached(self.sums, tweak=lambda value: value[:32] + (
                int.from_bytes(value[32:], 'little') + verifier._L).to_bytes(32, 'little'))),
            'unknown critical subpacket': dict(signature=self.key.detached(self.sums, extra=bytes([2, 0x80 | 100, 0]))),
            'armor checksum': dict(signature=bytes(corrupt)),
            'two signatures': dict(signature=armor(verifier._dearmor(good) * 2)),
            'empty': dict(signature=b''),
            'expired key': dict(signature=good, key=TestKey(key_expires=DAY // 2)),
            'certified only to certify': dict(signature=good, key=TestKey(flags=b'\x01')),
        }
        for name, case in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                self.verify(case['signature'], key=case.get('key'), data=case.get('data'))

    def test_bound_signing_subkey_verifies_only_with_its_consent(self):
        subkey = self.key.add_signing_subkey()
        self.assertEqual(self.verify(subkey.detached(self.sums)), subkey.fingerprint)
        self.assertEqual(self.verify(self.key.detached(self.sums)), self.key.fingerprint)
        adopted = TestKey()
        adopted.add_signing_subkey(consent=False)
        with self.assertRaisesRegex(ValueError, 'primary key binding'):
            self.verify(adopted.detached(self.sums), key=adopted)

    def test_newer_binding_without_signing_flag_retires_the_signing_subkey(self):
        subkey = self.key.add_signing_subkey()
        signed = self.key.framed + subkey.framed
        rebound = self.key.signature(0x18, signed, created=self.key.created + 1, extra=subpacket(27, b'\x0c'))
        self.key.keyring += packet(2, rebound)
        with self.assertRaisesRegex(ValueError, 'does not verify'):
            self.verify(subkey.detached(self.sums))
        self.assertEqual(self.verify(self.key.detached(self.sums)), self.key.fingerprint)

    def test_keyring_with_extra_packets_is_refused(self):
        signature = self.key.detached(self.sums)
        subkey = packet(13, b'late user ID')
        for keyring in (self.key.keyring + packet(14, TestKey().body) + subkey, TestKey().keyring + self.key.keyring, self.key.keyring[:-1]):
            with self.subTest(size=len(keyring)), self.assertRaises(ValueError):
                verifier.verify_openpgp(self.sums, signature, keyring, self.key.fingerprint, now=NOW)

    def test_shipped_release_keyring_self_certification_verifies(self):
        approved = verifier.APPROVED_KEY
        signers = verifier._approved_keys(approved.keyring.read_bytes(), approved.primary, NOW)
        self.assertEqual(list(signers), ['E8FFC69027CE1B87A27E45F2FD8E120B98954D8E'])
        self.assertGreater(signers[approved.primary][1], 0)


if __name__ == '__main__':
    unittest.main()
