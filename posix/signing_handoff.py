"""Canonical public envelope for the protected Redist signing inputs."""

import hashlib
import json
import re
from typing import NamedTuple


ENVELOPE_PATH = 'release/signing-input.json'
RUN_CLAIM_PATH = 'release/signing-claim.json'
SIGNATURE_PROOF = 'verification.json'
LINUX_OWNER = '.github/workflows/linux-signing.yml'
REDIST = 'openabstractions/redist'
ENVELOPE_LIMIT = 4 << 20
RUN_CLAIM_LIMIT = 1024
COMMIT = re.compile(r'[0-9a-f]{40}\Z')
CLAIM = re.compile(r'[0-9a-f]{32}\Z')
SHA256 = re.compile(r'[0-9a-f]{64}\Z')
OWNER = re.compile(r'\.github/workflows/[a-z][a-z0-9-]*\.yml\Z')
REF = re.compile(r'refs/heads/release/[0-9]+\.[0-9]+\.[0-9]+\Z')
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,199}\Z')
DEVICE = re.compile(r'(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])\Z', re.IGNORECASE)


class FilePin(NamedTuple):
    bytes: int
    sha256: str


class Envelope(NamedTuple):
    redist_commit: str
    owner: str
    claim_id: str
    files: dict[str, FilePin]


class StagedInput(NamedTuple):
    ref: str
    source_commit: str
    stage_commit: str
    owner: str
    claim_id: str
    envelope_sha256: str


class RunClaim(NamedTuple):
    stage_commit: str
    owner: str
    claim_id: str
    run_id: int
    run_attempt: int = 1


def _match(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def encode(*, redist_commit, owner, claim_id, files):
    """Render the selected Redist source parent and flat public file pins."""
    if (not _match(COMMIT, redist_commit) or not _match(OWNER, owner)
            or not _match(CLAIM, claim_id) or not isinstance(files, dict) or not 1 <= len(files) <= 10_000):
        raise ValueError('invalid Redist signing input identity')
    names = set()
    for name, pin in files.items():
        if (not _match(NAME, name) or name.endswith('.') or DEVICE.fullmatch(name.split('.')[0])
                or name.casefold() in names or not isinstance(pin, dict) or set(pin) != {'bytes', 'sha256'}
                or type(pin['bytes']) is not int or not 0 < pin['bytes'] < 1 << 63 or not _match(SHA256, pin['sha256'])):
            raise ValueError('invalid or ambiguous Redist signing file pin')
        names.add(name.casefold())
    raw = json.dumps(dict(redist_commit=redist_commit, owner=owner, claim_id=claim_id, files=files),
                     sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii') + b'\n'
    if len(raw) > ENVELOPE_LIMIT:
        raise ValueError('Redist signing input exceeds the envelope limit')
    return raw


def _unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError('duplicate Redist signing input field')
        fields[key] = value
    return fields


def decode(raw, *, commit, owner):
    """Bind canonical bytes to the separately proved source parent and owner."""
    if not isinstance(raw, bytes) or not 1 <= len(raw) <= ENVELOPE_LIMIT or not raw.isascii():
        raise ValueError('invalid Redist signing input bytes')
    try:
        fields = json.loads(raw, object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError):
        raise ValueError('invalid Redist signing input JSON') from None
    if (not isinstance(fields, dict) or set(fields) != {'redist_commit', 'owner', 'claim_id', 'files'}
            or fields['redist_commit'] != commit or fields['owner'] != owner or encode(**fields) != raw):
        raise ValueError('Redist signing input differs from its exact source or owner binding')
    return Envelope(commit, owner, fields['claim_id'],
                    {name: FilePin(**pin) for name, pin in fields['files'].items()})


def _read_added_blob(git, *, parent, child, observed, name, limit):
    if not _match(COMMIT, parent) or not _match(COMMIT, child) or observed != child:
        raise ValueError('Redist staging tip differs from the admitted commit')
    def command(*argv):
        return git('--no-replace-objects', *argv)

    if command('rev-list', '--parents', '-n', '1', child).split() != [child.encode('ascii'), parent.encode('ascii')]:
        raise ValueError('Redist signing stage differs from the qualified source parent')
    change = command('diff-tree', '--no-commit-id', '--no-renames', '--ignore-submodules=none',
                     '--no-abbrev', '--raw', '-r', '-z', parent, child, '--')
    match = re.fullmatch(rb':000000 100644 0{40} ([0-9a-f]{40}) A\0' +
                         re.escape(name.encode('ascii')) + rb'\0', change)
    if not match:
        raise ValueError('Redist signing stage differs from the admitted single-file child')
    blob = match[1].decode('ascii')
    size = command('cat-file', '-s', blob).strip()
    if not re.fullmatch(rb'[1-9][0-9]{0,6}', size) or int(size) > limit:
        raise ValueError('invalid Redist signing input blob size')
    raw = command('cat-file', 'blob', blob)
    if len(raw) != int(size):
        raise ValueError('Redist signing input blob size differs')
    return raw


def read_staged(git, *, source_commit, stage_commit, observed_commit, owner):
    """Read the exact ordinary envelope blob from authenticated staging objects."""
    raw = _read_added_blob(git, parent=source_commit, child=stage_commit, observed=observed_commit,
                          name=ENVELOPE_PATH, limit=ENVELOPE_LIMIT)
    return decode(raw, commit=source_commit, owner=owner), raw


def staged_identity(ref, stage_commit, envelope, raw):
    if not _match(REF, ref) or not _match(COMMIT, stage_commit):
        raise ValueError('invalid native Redist signing stage identity')
    return StagedInput(ref, envelope.redist_commit, stage_commit, envelope.owner, envelope.claim_id,
                       hashlib.sha256(raw).hexdigest())


def ref_tip(response, *, ref):
    target = response.get('object') if isinstance(response, dict) else None
    if (not _match(REF, ref) or not isinstance(target, dict) or response.get('ref') != ref
            or target.get('type') != 'commit' or not _match(COMMIT, target.get('sha'))):
        raise ValueError('authenticated Redist staging ref readback differs')
    return target['sha']


def _run_id(value):
    return type(value) is int and 0 < value < 1 << 63


def linux_run_name(ref, claim_id):
    if not _match(REF, ref) or not _match(CLAIM, claim_id):
        raise ValueError('invalid Linux signing workflow inputs')
    return 'Linux checksums v' + ref.removeprefix('refs/heads/release/') + ' [oa-job:' + claim_id + ']'


def check_run(stage, observed, *, run_id, actor, display_name):
    """Join authoritative Actions run metadata to the native stage, owner and first attempt."""
    if (not _run_id(run_id) or not isinstance(observed, dict) or type(observed.get('id')) is not int
            or observed['id'] != run_id or type(observed.get('run_attempt')) is not int or observed['run_attempt'] != 1
            or observed.get('event') != 'workflow_dispatch' or observed.get('head_sha') != stage.stage_commit
            or observed.get('head_branch') != stage.ref.removeprefix('refs/heads/') or observed.get('path') != stage.owner
            or observed.get('display_title') != display_name):
        raise ValueError('Redist workflow run differs from the native signing stage and first attempt')
    for key in ('repository', 'head_repository'):
        repository = observed.get(key)
        if not isinstance(repository, dict) or repository.get('full_name') != REDIST:
            raise ValueError('signing run belongs to a different Redist repository')
    for key in ('actor', 'triggering_actor'):
        identity = observed.get(key)
        if (not isinstance(identity, dict) or not isinstance(actor, dict) or not _run_id(actor.get('id'))
                or not isinstance(actor.get('login'), str) or not actor['login']
                or any(identity.get(field) != actor[field] for field in ('id', 'login'))):
            raise ValueError('Redist signing run does not belong to the approved dispatch owner')
    return RunClaim(stage.stage_commit, stage.owner, stage.claim_id, run_id)


def encode_run_claim(run):
    if (not isinstance(run, RunClaim) or not _match(COMMIT, run.stage_commit) or not _match(OWNER, run.owner)
            or not _match(CLAIM, run.claim_id) or not _run_id(run.run_id)
            or type(run.run_attempt) is not int or run.run_attempt != 1):
        raise ValueError('invalid Redist signing run claim')
    return json.dumps(run._asdict(), sort_keys=True, separators=(',', ':')).encode('ascii') + b'\n'


def read_run_claim(git, *, claim_commit, observed_commit, run):
    """Require the acknowledged exact commit to claim this one first attempt."""
    raw = _read_added_blob(git, parent=run.stage_commit, child=claim_commit, observed=observed_commit,
                          name=RUN_CLAIM_PATH, limit=RUN_CLAIM_LIMIT)
    if raw != encode_run_claim(run):
        raise ValueError('Redist staging claim differs from the admitted exact run')
    return raw


def verify_member(stream, pin):
    """Check the exact bytes of one independently opened input occurrence."""
    digest = hashlib.sha256()
    remaining = pin.bytes
    while remaining:
        data = stream.read(min(remaining, 1 << 20))
        if not isinstance(data, bytes) or not data or len(data) > remaining:
            raise ValueError('Redist signing file size differs')
        digest.update(data)
        remaining -= len(data)
    if stream.read(1) or digest.hexdigest() != pin.sha256:
        raise ValueError('Redist signing file size or digest differs')
