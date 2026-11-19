#!/usr/bin/env python3
"""Independently obtained Linux archive installer and its in-house OpenPGP verifier."""

import argparse
import base64
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import NamedTuple


ARCHIVE = 'openabstractions-0.9.0-linux-x64.tar.gz'
CHECKSUM_LIMIT = 4 << 20
SIGNATURE_LIMIT = 64 << 10
KEYRING_LIMIT = 1 << 20
SHA = re.compile(r'[0-9a-f]{64}\Z')
SUMS = 'SHA256SUMS'
SIGNATURE = 'SHA256SUMS.asc'
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,199}\Z')
FINGERPRINT = re.compile(rb'(?:[0-9A-F]{40}|[0-9A-F]{64})\Z')
STATUS_PREFIX = b'[GNUPG:] '
STATUS_EVIDENCE = (b'NEWSIG', b'GOODSIG', b'VALIDSIG')
STATUS_AUXILIARY = (b'KEY_CONSIDERED', b'SIG_ID', b'TRUST_UNDEFINED')
STATUS_LIMIT = 64 << 10


class ApprovedKey(NamedTuple):
    primary: str
    keyring: Path
    keyring_sha256: str


# The owner-approved public keyring lives beside the trusted bootstrap.
APPROVED_KEY = ApprovedKey(
    'E8FFC69027CE1B87A27E45F2FD8E120B98954D8E',
    Path(__file__).resolve().with_name('release-key.gpg'),
    'd5bc54032438aa9bcbdb8aa5967db44267f8ba54a3eb16530e46a061dac3d834',
)


def check_names(assets):
    if (not isinstance(assets, dict) or not 1 <= len(assets) <= 10000
            or any(not isinstance(name, str) or not NAME.fullmatch(name) for name in assets)
            or len({name.casefold() for name in assets}) != len(assets)):
        raise ValueError('final release asset roster is empty or ambiguous')


def canonical_checksums(checksums):
    """Render the exact sorted, LF-terminated bytes to be signed."""
    check_names(checksums)
    if any(name.casefold() in ('sha256sums', 'sha256sums.asc')
           or not isinstance(digest, str) or not SHA.fullmatch(digest)
           for name, digest in checksums.items()):
        raise ValueError('invalid member or digest in final SHA256SUMS roster')
    return ''.join(f'{checksums[name]}  {name}\n' for name in sorted(checksums)).encode('ascii')


def parse_status(status, *, expected_primary):
    """Return the reported signing fingerprint from externally owned status bytes."""
    if (not isinstance(expected_primary, str) or not expected_primary.isascii()
            or not FINGERPRINT.fullmatch(expected_primary.encode())):
        raise ValueError('an expected full OpenPGP primary fingerprint is required')
    if not isinstance(status, bytes) or len(status) > STATUS_LIMIT or not status.endswith(b'\n'):
        raise ValueError('malformed OpenPGP verification status')
    evidence = []
    for line in status.splitlines():
        if not line.startswith(STATUS_PREFIX):
            raise ValueError('malformed OpenPGP verification status')
        kind, _, fields = line[len(STATUS_PREFIX):].partition(b' ')
        if kind in STATUS_EVIDENCE:
            evidence.append((kind, fields))
        elif kind not in STATUS_AUXILIARY:
            raise ValueError('OpenPGP verification reported a refused status')
    if tuple(kind for kind, _ in evidence) != STATUS_EVIDENCE:
        raise ValueError('OpenPGP verification requires one complete signature')
    valid = evidence[2][1].split()
    good = evidence[1][1].split(maxsplit=1)
    if len(valid) != 10 or not good or not all(FINGERPRINT.fullmatch(valid[index]) for index in (0, 9)):
        raise ValueError('OpenPGP verification lacks full signing and primary fingerprints')
    signing, primary = valid[0], valid[9]
    # Only a binary-document signature proves the literal checksum bytes.
    if valid[8] != b'00' or primary != expected_primary.encode():
        raise ValueError('OpenPGP signature kind or expected primary fingerprint differs')
    key_id = signing[-16:] if len(signing) == 40 else signing[:16]
    if good[0] not in (key_id, signing):
        raise ValueError('OpenPGP good signature and full signing fingerprint differ')
    return signing.decode('ascii')


# In-house OpenPGP verification of the detached SHA256SUMS signature.
#
# The bootstrap accepts exactly one shape: a v4 binary-document signature
# (RFC 4880 section 5.2.3) made by the pinned v4 Ed25519 primary key, whose
# keyring holds only that key, its user IDs and its own certifications.
# Every other packet, algorithm or critical subpacket is refused.

_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_IDENTITY = (0, 1, 1, 0)
_ED25519_OID = bytes.fromhex('2b06010401da470f01')
_EDDSA_LEGACY, _ED25519 = 22, 27
_HASHES = {8: hashlib.sha256, 9: hashlib.sha384, 10: hashlib.sha512}
_CERTIFICATIONS = (0x10, 0x11, 0x12, 0x13)
# Creation time, signature and key expiry, key flags, issuer fingerprint, embedded signature.
_KNOWN_SUBPACKETS = (2, 3, 9, 27, 32, 33)
_ARMOR_BEGIN, _ARMOR_END = '-----BEGIN PGP SIGNATURE-----', '-----END PGP SIGNATURE-----'


def _point_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = 2 * p[3] * q[3] * _D % _P
    d = 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % _P, g * h % _P, f * g % _P, e * h % _P


def _point_mul(scalar, point):
    result = _IDENTITY
    while scalar:
        if scalar & 1:
            result = _point_add(result, point)
        point = _point_add(point, point)
        scalar >>= 1
    return result


def _point_equal(p, q):
    return (p[0] * q[2] - q[0] * p[2]) % _P == 0 and (p[1] * q[2] - q[1] * p[2]) % _P == 0


def _recover_x(y, sign):
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P:
        return None
    return _P - x if x & 1 != sign else x


_BASE_Y = 4 * pow(5, _P - 2, _P) % _P
_BASE = (_recover_x(_BASE_Y, 0), _BASE_Y, 1, _recover_x(_BASE_Y, 0) * _BASE_Y % _P)


def _decode_point(raw):
    """Decode a canonical point of large order, or return None."""
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, 'little')
    sign, y = y >> 255, y & ((1 << 255) - 1)
    if y >= _P:
        return None
    x = _recover_x(y, sign)
    if x is None:
        return None
    point = (x, y, 1, x * y % _P)
    # Points of order 1, 2, 4 or 8 let a forged signature verify for many keys.
    if _point_equal(_point_mul(8, point), _IDENTITY):
        return None
    return point


def ed25519_verify(public, message, signature):
    """Return whether signature is a valid RFC 8032 Ed25519 signature."""
    if not isinstance(public, bytes) or not isinstance(signature, bytes) or len(signature) != 64:
        return False
    a, r = _decode_point(public), _decode_point(signature[:32])
    s = int.from_bytes(signature[32:], 'little')
    if a is None or r is None or s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), 'little') % _L
    return _point_equal(_point_mul(s, _BASE), _point_add(r, _point_mul(h, a)))


class _Reader:
    def __init__(self, raw):
        self.raw, self.at = raw, 0

    def take(self, count):
        if count < 0 or self.at + count > len(self.raw):
            raise ValueError('truncated OpenPGP data')
        self.at += count
        return self.raw[self.at - count:self.at]

    def number(self, count):
        return int.from_bytes(self.take(count), 'big')

    def done(self):
        return self.at == len(self.raw)


def _packets(raw):
    reader, packets = _Reader(raw), []
    while not reader.done():
        ctb = reader.number(1)
        if not ctb & 0x80:
            raise ValueError('invalid OpenPGP packet header')
        if ctb & 0x40:
            tag, first = ctb & 0x3f, reader.number(1)
            if first < 192:
                length = first
            elif first < 224:
                length = ((first - 192) << 8) + reader.number(1) + 192
            elif first == 255:
                length = reader.number(4)
            else:
                raise ValueError('partial OpenPGP packet lengths are refused')
        else:
            tag, kind = (ctb >> 2) & 0x0f, ctb & 3
            if kind == 3:
                raise ValueError('indeterminate OpenPGP packet lengths are refused')
            length = reader.number(1 << kind)
        packets.append((tag, reader.take(length)))
    return packets


def _mpi(reader):
    bits = reader.number(2)
    raw = reader.take((bits + 7) // 8)
    if bits and (not raw or raw[0] >> ((bits - 1) % 8) != 1):
        raise ValueError('non-minimal OpenPGP integer')
    return raw


class _Key(NamedTuple):
    body: bytes
    created: int
    public: bytes
    fingerprint: str


def _parse_key(body):
    reader = _Reader(body)
    if reader.number(1) != 4:
        raise ValueError('only v4 OpenPGP keys are accepted')
    created, algorithm = reader.number(4), reader.number(1)
    if algorithm == _EDDSA_LEGACY:
        oid = reader.take(reader.number(1))
        point = _mpi(reader)
        if oid != _ED25519_OID or len(point) != 33 or point[0] != 0x40:
            raise ValueError('only Ed25519 OpenPGP keys are accepted')
        public = point[1:]
    elif algorithm == _ED25519:
        public = reader.take(32)
    else:
        raise ValueError('only Ed25519 OpenPGP keys are accepted')
    if not reader.done() or _decode_point(public) is None:
        raise ValueError('invalid Ed25519 OpenPGP key')
    prefix = b'\x99' + len(body).to_bytes(2, 'big')
    return _Key(body, created, public, hashlib.sha1(prefix + body).hexdigest().upper())


class _Signature(NamedTuple):
    kind: int
    hash_prefix: bytes
    hash_algorithm: int
    left16: bytes
    value: bytes
    created: int
    expires: int
    key_expires: int
    key_flags: int | None
    issuer: str | None
    embedded: bytes | None


def _subpackets(raw, *, hashed):
    reader, fields = _Reader(raw), {}
    while not reader.done():
        first = reader.number(1)
        if first < 192:
            length = first
        elif first < 255:
            length = ((first - 192) << 8) + reader.number(1) + 192
        else:
            length = reader.number(4)
        if length < 1:
            raise ValueError('empty OpenPGP signature subpacket')
        kind = reader.number(1)
        critical, kind = kind & 0x80, kind & 0x7f
        data = reader.take(length - 1)
        if critical and not hashed:
            raise ValueError('critical unhashed OpenPGP signature subpacket')
        if not hashed:
            continue
        if kind in fields and kind in _KNOWN_SUBPACKETS:
            raise ValueError('repeated OpenPGP signature subpacket')
        if kind in (2, 3, 9) and len(data) != 4 or kind == 33 and len(data) != 21 or kind == 27 and not data:
            raise ValueError('malformed OpenPGP signature subpacket')
        if critical and kind not in _KNOWN_SUBPACKETS:
            raise ValueError('unknown critical OpenPGP signature subpacket')
        fields[kind] = data
    return fields


def _parse_signature(body):
    reader = _Reader(body)
    if reader.number(1) != 4:
        raise ValueError('only v4 OpenPGP signatures are accepted')
    kind, algorithm, hash_algorithm = reader.number(1), reader.number(1), reader.number(1)
    hashed = reader.take(reader.number(2))
    hash_prefix = body[:reader.at]
    _subpackets(reader.take(reader.number(2)), hashed=False)
    fields = _subpackets(hashed, hashed=True)
    left16 = reader.take(2)
    if hash_algorithm not in _HASHES:
        raise ValueError('OpenPGP signature hash algorithm is refused')
    if algorithm == _EDDSA_LEGACY:
        r, s = _mpi(reader), _mpi(reader)
        if len(r) > 32 or len(s) > 32:
            raise ValueError('malformed EdDSA OpenPGP signature')
        value = r.rjust(32, b'\0') + s.rjust(32, b'\0')
    elif algorithm == _ED25519:
        value = reader.take(64)
    else:
        raise ValueError('only Ed25519 OpenPGP signatures are accepted')
    if not reader.done() or 2 not in fields:
        raise ValueError('malformed OpenPGP signature')
    issuer = fields.get(33)
    if issuer is not None and issuer[0] != 4:
        raise ValueError('OpenPGP issuer fingerprint version differs')
    flags = fields.get(27)
    number = lambda key: int.from_bytes(fields.get(key, b''), 'big')
    return _Signature(kind, hash_prefix, hash_algorithm, left16, value, number(2), number(3), number(9),
                      flags[0] if flags else None, issuer[1:].hex().upper() if issuer else None, fields.get(32))


def _signature_valid(signature, key, signed):
    if signature.issuer not in (None, key.fingerprint) or signature.created < key.created:
        return False
    digest = _HASHES[signature.hash_algorithm](signed + signature.hash_prefix + b'\x04\xff'
                                               + len(signature.hash_prefix).to_bytes(4, 'big')).digest()
    return digest[:2] == signature.left16 and ed25519_verify(key.public, digest, signature.value)


def _framed(key):
    return b'\x99' + len(key.body).to_bytes(2, 'big') + key.body


def _live(signature, key, now):
    """Return whether a self-signature and the key it binds are unexpired."""
    return ((not signature.expires or now < signature.created + signature.expires)
            and (not signature.key_expires or now < key.created + signature.key_expires))


def _signs(signature):
    return signature.key_flags is not None and bool(signature.key_flags & 0x02)


def _approved_keys(keyring, primary, now):
    """Return the signing-capable keys of the pinned primary, by fingerprint."""
    packets = _packets(keyring)
    if not packets or packets[0][0] != 6:
        raise ValueError('the release keyring must start with its primary key')
    key = _parse_key(packets[0][1])
    if key.fingerprint != primary:
        raise ValueError('the release keyring primary differs from its pinned fingerprint')
    user_id = subkey = certification = None
    bindings, revoked = {}, set()
    for tag, body in packets[1:]:
        if tag == 13 and not bindings:
            user_id = b'\xb4' + len(body).to_bytes(4, 'big') + body
        elif tag == 14:
            subkey = _parse_key(body)
            if subkey.fingerprint == key.fingerprint or subkey.fingerprint in bindings:
                raise ValueError('the release keyring repeats a key')
            bindings[subkey.fingerprint] = (subkey, None)
        elif tag == 2:
            signature = _parse_signature(body)
            if subkey is not None:
                signed, allowed = _framed(key) + _framed(subkey), (0x18, 0x28)
            elif user_id is not None:
                signed, allowed = _framed(key) + user_id, _CERTIFICATIONS
            else:
                signed, allowed = _framed(key), (0x20,)
            if signature.kind not in allowed or not _signature_valid(signature, key, signed):
                raise ValueError('the release keyring holds an unexpected or invalid self-signature')
            if signature.kind in (0x20, 0x28):
                revoked.add(subkey.fingerprint if subkey else key.fingerprint)
            elif subkey is None:
                if certification is None or signature.created > certification.created:
                    certification = signature
            else:
                if _signs(signature):
                    # A signing subkey consents to its binding with an embedded 0x19 signature.
                    back = _parse_signature(signature.embedded) if signature.embedded else None
                    if back is None or back.kind != 0x19 or not _signature_valid(back, subkey, signed):
                        raise ValueError('the release signing subkey lacks a valid primary key binding')
                # The newest binding sets the subkey's flags and expiry.
                current = bindings[subkey.fingerprint][1]
                if current is None or signature.created > current.created:
                    bindings[subkey.fingerprint] = (subkey, signature)
        else:
            raise ValueError('the release keyring holds an unexpected OpenPGP packet')
    if key.fingerprint in revoked or certification is None or not _live(certification, key, now):
        raise ValueError('the release key is revoked, expired or lacks a self-certification')
    signers = {fingerprint: (subkey, binding.key_expires) for fingerprint, (subkey, binding) in bindings.items()
               if binding is not None and _signs(binding) and fingerprint not in revoked
               and _live(binding, subkey, now)}
    if _signs(certification):
        signers[key.fingerprint] = (key, certification.key_expires)
    if not signers:
        raise ValueError('the release key has no key certified for signing')
    return signers


def verify_openpgp(data, signature, keyring, primary, *, now=None):
    """Verify a detached binary-document signature over data; return the signing fingerprint."""
    if (not isinstance(data, bytes) or not isinstance(signature, bytes) or not isinstance(keyring, bytes)
            or not isinstance(primary, str) or not FINGERPRINT.fullmatch(primary.encode('ascii', 'replace'))):
        raise ValueError('OpenPGP verification needs exact bytes and a full primary fingerprint')
    now = int(time.time()) if now is None else now
    signers = _approved_keys(keyring, primary, now)
    packets = _packets(_dearmor(signature))
    if len(packets) != 1 or packets[0][0] != 2:
        raise ValueError('SHA256SUMS.asc must hold exactly one signature')
    parsed = _parse_signature(packets[0][1])
    if parsed.kind != 0x00:
        raise ValueError('SHA256SUMS.asc must be a binary-document signature')
    if parsed.issuer is None and len(signers) != 1:
        raise ValueError('SHA256SUMS.asc must name its issuer fingerprint')
    key, key_expires = signers.get(parsed.issuer or next(iter(signers)), (None, 0))
    if key is None:
        raise ValueError('the SHA256SUMS signature does not verify with the release key')
    if key_expires and parsed.created >= key.created + key_expires:
        raise ValueError('the release key had expired')
    if parsed.expires and now >= parsed.created + parsed.expires:
        raise ValueError('the SHA256SUMS signature has expired')
    if not _signature_valid(parsed, key, data):
        raise ValueError('the SHA256SUMS signature does not verify with the release key')
    return key.fingerprint


def _crc24(raw):
    crc = 0xB704CE
    for byte in raw:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def _dearmor(raw):
    """Return binary packets from an ASCII-armored or binary signature."""
    if not raw or raw[0] & 0x80:
        return raw
    try:
        lines = raw.decode('ascii').strip().splitlines()
    except UnicodeDecodeError:
        lines = []
    if len(lines) < 3 or lines[0].rstrip() != _ARMOR_BEGIN or lines[-1].rstrip() != _ARMOR_END:
        raise ValueError('SHA256SUMS.asc is not an OpenPGP signature')
    body = lines[1:-1]
    while body and body[0].strip():
        if ': ' not in body[0]:
            raise ValueError('invalid OpenPGP armor header')
        body = body[1:]
    body = [line.strip() for line in body[1:]]
    checksum = body.pop()[1:] if body and body[-1].startswith('=') else None
    try:
        packets = base64.b64decode(''.join(body), validate=True)
        expected = base64.b64decode(checksum, validate=True) if checksum is not None else None
    except ValueError as error:
        raise ValueError('invalid OpenPGP armor') from error
    if not packets or (expected is not None and expected != _crc24(packets).to_bytes(3, 'big')):
        raise ValueError('invalid OpenPGP armor checksum')
    return packets


def parse_checksums(raw):
    """Read exact canonical checksum bytes without supplying an asset policy."""
    if not isinstance(raw, bytes) or len(raw) > CHECKSUM_LIMIT:
        raise ValueError('invalid SHA256SUMS bytes')
    try:
        rows = [line.split('  ', 1) for line in raw.decode('ascii').splitlines()]
        checksums = {name: digest for digest, name in rows}
        if len(checksums) == len(rows) and canonical_checksums(checksums) == raw:
            return checksums
    except ValueError:
        pass
    raise ValueError('SHA256SUMS differs from the canonical roster')


def _archive_checksum(raw):
    try:
        return parse_checksums(raw)[ARCHIVE]
    except (ValueError, KeyError):
        pass
    raise ValueError('SHA256SUMS must name the exact Linux archive in the canonical roster')


def _copy_input(source, target, limit=None):
    initial = source.lstat()
    if not stat.S_ISREG(initial.st_mode):
        raise ValueError(f'{source.name} must be an ordinary file')
    flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0)
    flags |= getattr(os, 'O_BINARY', 0)
    digest = hashlib.sha256()
    with os.fdopen(os.open(source, flags), 'rb') as incoming:
        opened = os.fstat(incoming.fileno())
        if (not stat.S_ISREG(opened.st_mode) or not os.path.samestat(initial, opened)
                or opened.st_size < 1 or (limit is not None and opened.st_size > limit)):
            raise ValueError(f'{source.name} is changed, empty, or too large')
        remaining = opened.st_size
        with target.open('xb') as snapshot:
            while remaining:
                block = incoming.read(min(remaining, 1 << 20))
                if not block:
                    raise ValueError(f'{source.name} changed while reading')
                snapshot.write(block)
                digest.update(block)
                remaining -= len(block)
        if incoming.read(1):
            raise ValueError(f'{source.name} changed while reading')
    return digest.hexdigest()


def _protected_executable(path):
    protected = path.resolve(strict=True)
    for entry in (protected, *protected.parents):
        info = entry.stat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('gpg is outside a protected system location')
    if not protected.is_file() or not os.access(protected, os.X_OK):
        raise ValueError('system gpg is not an executable file')
    return protected


def _temp_parent():
    parent = Path('/tmp')
    info = parent.lstat()
    # A root-owned sticky system temporary directory protects the private
    # work directory from rename by another local user. Ignore ambient TMPDIR.
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or not info.st_mode & stat.S_ISVTX:
        raise ValueError('the Linux archive bootstrap needs a protected system temporary directory')
    return parent


def _verify_signature(gpg, folder, primary):
    with tempfile.TemporaryFile(dir=folder) as status:
        result = subprocess.run([
            str(gpg), '--no-options', '--homedir', str(folder), '--batch', '--no-tty',
            '--no-autostart', '--no-auto-key-retrieve', '--no-auto-key-import',
            '--auto-key-locate', 'clear', '--no-default-keyring',
            '--keyring', str(folder / 'release-key.gpg'), '--status-fd', '1',
            '--verify', str(folder / SIGNATURE), str(folder / SUMS),
        ], env={'HOME': str(folder), 'LANG': 'C', 'PATH': os.defpath},
            stdin=subprocess.DEVNULL, stdout=status, stderr=subprocess.DEVNULL, timeout=60)
        if result.returncode:
            raise ValueError('gpg rejected the release checksum signature')
        status.seek(0)
        raw = status.read(STATUS_LIMIT + 1)
        return parse_status(raw, expected_primary=primary), raw


def _extract_installer(archive, folder):
    top = ARCHIVE.removesuffix('.tar.gz')
    installer = f'{top}/install.sh'
    payload = f'{top}/payload/'
    inventory = f'{payload}.local/share/openabstractions/FEATURES'
    members = {}
    with tarfile.open(archive, 'r|gz') as tar:
        for member in tar:
            parts = member.name.split('/')
            if (any(part in ('', '.', '..') for part in parts)
                    or member.name in members or '\\' in member.name
                    or not (member.isdir() or member.type in (tarfile.REGTYPE, tarfile.AREGTYPE))
                    or not (member.name.startswith(payload)
                            or (member.name == installer and member.isfile()))):
                raise ValueError('invalid member in the Linux archive')
            members[member.name] = member.isfile()
            tar.extract(member, path=folder, filter='data')
    if not members.get(installer) or not members.get(inventory):
        raise ValueError('Linux archive lacks its installer or feature inventory')
    return folder / installer


def _install_archive(archive, installer_args, approved):
    if (not isinstance(approved, ApprovedKey) or not isinstance(approved.primary, str)
            or not approved.primary.isascii() or not FINGERPRINT.fullmatch(approved.primary.encode())
            or not isinstance(approved.keyring, Path) or not approved.keyring.is_absolute()
            or not isinstance(approved.keyring_sha256, str) or not SHA.fullmatch(approved.keyring_sha256)):
        raise ValueError('no approved OpenAbstractions Linux release key is configured')
    if archive.name != ARCHIVE:
        raise ValueError(f'expected {ARCHIVE}')
    with tempfile.TemporaryDirectory(prefix='openabstractions-install-', dir=_temp_parent()) as work:
        folder = Path(work)
        if _copy_input(approved.keyring, folder / 'release-key.gpg', KEYRING_LIMIT) != approved.keyring_sha256:
            raise ValueError('release public keyring differs from its approved digest')
        _copy_input(archive.with_name(SUMS), folder / SUMS, CHECKSUM_LIMIT)
        _copy_input(archive.with_name(SIGNATURE), folder / SIGNATURE, SIGNATURE_LIMIT)
        checksums = (folder / SUMS).read_bytes()
        verify_openpgp(checksums, (folder / SIGNATURE).read_bytes(), (folder / 'release-key.gpg').read_bytes(),
                       approved.primary)
        expected = _archive_checksum(checksums)
        snapshot = folder / ARCHIVE
        if _copy_input(archive, snapshot) != expected:
            raise ValueError('Linux archive differs from SHA256SUMS')
        installer = _extract_installer(snapshot, folder)
        return subprocess.run(['/bin/sh', str(installer), *installer_args]).returncode


def main(argv=None):
    parser = argparse.ArgumentParser(description='Install from a verified OpenAbstractions Linux archive')
    parser.add_argument('archive', type=Path)
    parser.add_argument('installer_args', nargs=argparse.REMAINDER, help='arguments for the archive installer')
    args = parser.parse_args(argv)
    try:
        if sys.platform != 'linux':
            raise ValueError('the archive installer requires Linux')
        if os.geteuid() == 0:
            raise ValueError('run the Linux archive installer as your regular user')
        return _install_archive(args.archive, args.installer_args, APPROVED_KEY)
    except (OSError, ValueError, tarfile.TarError, subprocess.TimeoutExpired) as exc:
        print(f'install.sh: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
