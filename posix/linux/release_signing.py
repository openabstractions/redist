"""Linux signing and detached verification for an approved release worker.

The caller approves the runner image and its tool dependencies, the frozen
checksum digest, and the signer policy independently of any producer output.
Signing uses the worker's already provisioned GPG home and a passphrase pipe.
Verification uses a separate fresh home containing only the pinned public key.
"""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
from typing import NamedTuple

from . import verified_install as archive

if __package__ == 'linux':
    import signing_handoff
else:
    from ... import signing_handoff

class GpgTool(NamedTuple):
    executable: Path
    sha256: str


class Verification(NamedTuple):
    primary: str
    signer: str
    sums_sha256: str
    signature_sha256: str
    keyring_sha256: str
    tool_sha256: str
    status: bytes


class HostedSigningPolicy(NamedTuple):
    tool: GpgTool
    agent: GpgTool
    control: GpgTool
    actor: str
    signer: str
    actor_id: int | None = None
    git: GpgTool | None = None
    gh: GpgTool | None = None
    environment_id: int | None = None


# Runner/tool and key approval are owned source, independent of dispatch inputs.
APPROVED_HOSTED_SIGNING: HostedSigningPolicy | None = None
KEY_SECRET = 'OA_RELEASE_OPENPGP_KEY'
PASSPHRASE_SECRET = 'OA_RELEASE_OPENPGP_PASSPHRASE'
OUTPUT_DIRECTORY = 'oa-linux-detached-signature'
CLAIM_WAIT_SECONDS = 180
CLAIM_POLL_SECONDS = 5


def _fingerprint(value):
    if not isinstance(value, str) or not value.isascii() or not archive.FINGERPRINT.fullmatch(value.encode()):
        raise ValueError('the OpenPGP worker needs an approved full fingerprint')
    return value


def _approved_tool(tool):
    if sys.platform != 'linux' or os.geteuid() == 0:
        raise ValueError('the OpenPGP worker requires an unprivileged Linux process')
    if (not isinstance(tool, GpgTool) or not isinstance(tool.executable, Path) or not tool.executable.is_absolute()
            or not isinstance(tool.sha256, str) or not archive.SHA.fullmatch(tool.sha256)):
        raise ValueError('the OpenPGP worker needs an exact system GPG pin')
    executable = archive._protected_executable(tool.executable)
    if executable != tool.executable:
        raise ValueError('the OpenPGP worker needs the exact canonical GPG executable path')
    # The approved image and its protected root own replacement and all dynamic
    # dependencies. The checked path has no write access for this worker.
    with executable.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != tool.sha256:
            raise ValueError('the system GPG executable differs from its approved digest')
    return executable


def _signing_home(home):
    uid = os.geteuid()
    if not isinstance(home, Path) or not home.is_absolute() or home.resolve(strict=True) != home:
        raise ValueError('signing needs the canonical private GPG home')
    info = home.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
        raise ValueError('signing needs a worker-owned private GPG home')
    for parent in home.parents:
        info = parent.stat()
        if info.st_uid not in (0, uid) or (info.st_mode & 0o022 and parent != archive._temp_parent()):
            raise ValueError('the private GPG home has a writable or unowned parent')
    return home


def _checksum_input(sums, expected_sum_sha256):
    archive.parse_checksums(sums)
    if (not isinstance(expected_sum_sha256, str) or not archive.SHA.fullmatch(expected_sum_sha256)
            or hashlib.sha256(sums).hexdigest() != expected_sum_sha256):
        raise ValueError('SHA256SUMS differs from the frozen release checksum digest')
    return expected_sum_sha256


def sign_detached(sums, *, expected_sum_sha256, tool, signing_home, signer, passphrase):
    """Return a binary-document detached signature from the exact selected key."""
    _checksum_input(sums, expected_sum_sha256)
    signer = _fingerprint(signer)
    executable = _approved_tool(tool)
    home = _signing_home(signing_home)
    if not stat.S_ISFIFO(os.fstat(passphrase.fileno()).st_mode):
        raise ValueError('the signing passphrase must arrive through a private pipe')
    with tempfile.TemporaryDirectory(prefix='oa-release-sign-', dir=archive._temp_parent()) as directory:
        folder = Path(directory)
        checksum_file, signature_file = folder / archive.SUMS, folder / archive.SIGNATURE
        checksum_file.write_bytes(sums)
        result = subprocess.run([
            str(executable), '--no-options', '--homedir', str(home), '--batch', '--no-tty', '--no-autostart',
            '--no-auto-key-retrieve', '--no-auto-key-import', '--auto-key-locate', 'clear',
            '--pinentry-mode', 'loopback', '--passphrase-fd', '0', '--local-user', signer + '!',
            '--digest-algo', 'SHA256', '--armor', '--output', str(signature_file), '--detach-sign', str(checksum_file),
        ], stdin=passphrase, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60,
            env={'HOME': str(folder), 'LANG': 'C', 'PATH': os.defpath})
        if result.returncode:
            raise ValueError('the selected GPG signing operation failed')
        with signature_file.open('rb') as stream:
            signature = stream.read(archive.SIGNATURE_LIMIT + 1)
        if not signature or len(signature) > archive.SIGNATURE_LIMIT:
            raise ValueError('GPG produced an empty or oversized detached signature')
        return signature


def verify_detached(sums, signature, *, expected_sum_sha256, tool, approved, signer):
    """Verify exact bytes independently using only a pinned public keyring."""
    sums_sha256 = _checksum_input(sums, expected_sum_sha256)
    if not isinstance(signature, bytes) or not 1 <= len(signature) <= archive.SIGNATURE_LIMIT:
        raise ValueError('invalid detached signature bytes')
    signer = _fingerprint(signer)
    executable = _approved_tool(tool)
    if (not isinstance(approved, archive.ApprovedKey) or not isinstance(approved.keyring, Path)
            or not approved.keyring.is_absolute() or not isinstance(approved.keyring_sha256, str)
            or not archive.SHA.fullmatch(approved.keyring_sha256)):
        raise ValueError('detached verification requires an approved public keyring pin')
    primary = _fingerprint(approved.primary)
    with tempfile.TemporaryDirectory(prefix='oa-release-verify-', dir=archive._temp_parent()) as directory:
        folder = Path(directory)
        if archive._copy_input(approved.keyring, folder / 'release-key.gpg', archive.KEYRING_LIMIT) != approved.keyring_sha256:
            raise ValueError('release public keyring differs from its approved digest')
        (folder / archive.SUMS).write_bytes(sums)
        (folder / archive.SIGNATURE).write_bytes(signature)
        actual_signer, status = archive._verify_signature(executable, folder, primary)
        if actual_signer != signer:
            raise ValueError('OpenPGP signature differs from the approved signing fingerprint')
        # The release accepts only a signature the installer's in-house verifier accepts.
        keyring = (folder / 'release-key.gpg').read_bytes()
        if archive.verify_openpgp(sums, signature, keyring, primary) != actual_signer:
            raise ValueError('the in-house verifier names another signing fingerprint')
        return Verification(primary, actual_signer, sums_sha256, hashlib.sha256(signature).hexdigest(),
                            approved.keyring_sha256, tool.sha256, status)


def _hosted_policy():
    policy, key = APPROVED_HOSTED_SIGNING, archive.APPROVED_KEY
    if not isinstance(policy, HostedSigningPolicy) or not isinstance(key, archive.ApprovedKey):
        raise ValueError('hosted Linux signing awaits the approved signer, public keyring and runner tools')
    _fingerprint(key.primary)
    _fingerprint(policy.signer)
    if (not isinstance(key.keyring, Path) or not key.keyring.is_absolute()
            or not isinstance(key.keyring_sha256, str) or not archive.SHA.fullmatch(key.keyring_sha256)
            or not isinstance(policy.actor, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]*', policy.actor)
            or type(policy.actor_id) is not int or not 0 < policy.actor_id < 1 << 63
            or type(policy.environment_id) is not int or not 0 < policy.environment_id < 1 << 63
            or not isinstance(policy.git, GpgTool) or not isinstance(policy.gh, GpgTool)):
        raise ValueError('hosted Linux signing needs exact checked source policy')
    return policy, key


def _hosted_input(env, actor):
    version = env.get('RELEASE_VERSION', '')
    if (env.get('GITHUB_ACTIONS') != 'true' or env.get('GITHUB_REPOSITORY') != 'openabstractions/redist'
            or env.get('GITHUB_EVENT_NAME') != 'workflow_dispatch'
            or env.get('GITHUB_ACTOR') != actor or env.get('GITHUB_TRIGGERING_ACTOR') != actor
            or (env.get('RUNNER_ENVIRONMENT'), env.get('RUNNER_OS'), env.get('RUNNER_ARCH')) != ('github-hosted', 'Linux', 'X64')
            or version != 'v' + archive.ARCHIVE.split('-')[1]
            or env.get('GITHUB_REF') != 'refs/heads/release/' + version[1:]
            or not re.fullmatch(r'[0-9a-f]{40}', env.get('GITHUB_SHA', ''))
            or not re.fullmatch(r'[0-9a-f]{40}', env.get('RELEASE_CANDIDATE', ''))
            or env.get('GITHUB_SHA') == env.get('RELEASE_CANDIDATE')
            or not re.fullmatch(r'[0-9a-f]{32}', env.get('RELEASE_CLAIM', ''))
            or not re.fullmatch(r'[1-9][0-9]{0,18}', env.get('GITHUB_RUN_ID', ''))
            or env.get('GITHUB_RUN_ATTEMPT') != '1' or env.get('GITHUB_JOB') != 'linux-signing'
            or env.get('GITHUB_WORKFLOW_SHA') != env.get('GITHUB_SHA')
            or env.get('GITHUB_WORKFLOW_REF') != ('openabstractions/redist/.github/workflows/linux-signing.yml@'
                                                   + env.get('GITHUB_REF', ''))):
        raise ValueError('hosted Linux signing requires the approved exact Redist release dispatch')
    return version


def _hosted_outbox(env):
    runner_temp = Path(env.get('RUNNER_TEMP', ''))
    if not runner_temp.is_absolute() or runner_temp.resolve(strict=True) != runner_temp:
        raise ValueError('hosted Linux signing requires an owned runner outbox')
    info = runner_temp.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError('hosted Linux signing requires an owned runner outbox')
    out = runner_temp / OUTPUT_DIRECTORY
    if os.path.lexists(out):
        raise ValueError('hosted Linux signing outbox already exists')
    return out


def _check_release_roster(version, sums):
    names = archive.parse_checksums(sums)
    package = f'openabstractions-{version[1:]}-linux-x64.tar.gz'
    linux = [name for name in names if '-linux-' in name.lower() and name.lower().endswith('.tar.gz')]
    if package != archive.ARCHIVE or linux != [package] or f'OpenAbstractions-Setup-{version[1:]}.exe' not in names:
        raise ValueError('hosted Linux signing requires the exact release tarball and final signed Setup roster')


def read_staged_linux_checksums(git, version, *, source_commit, stage_commit, observed_commit):
    """Reconstruct the checksum document and require the native freeze's exact pin."""
    envelope, _ = signing_handoff.read_staged(
        git, source_commit=source_commit, stage_commit=stage_commit, observed_commit=observed_commit,
        owner=signing_handoff.LINUX_OWNER)
    return envelope, _staged_linux_checksums(envelope, version)


def _staged_linux_checksums(envelope, version):
    file_pins = dict(envelope.files)
    checksum = file_pins.pop(archive.SUMS, None)
    if checksum is None or checksum.bytes > archive.CHECKSUM_LIMIT:
        raise ValueError('Redist signing inputs lack the frozen checksum pin')
    sums = archive.canonical_checksums({name: pin.sha256 for name, pin in file_pins.items()})
    signing_handoff.verify_member(io.BytesIO(sums), checksum)
    _check_release_roster(version, sums)
    return sums


def read_hosted_signing_run(env, actor, git, api, fetch, *, wait_for_claim=False):
    """Consume only the currently read-back branch claim of this exact native run."""
    version = _hosted_input(env, actor['login'])
    ref, source, stage_commit = (env[key] for key in ('GITHUB_REF', 'RELEASE_CANDIDATE', 'GITHUB_SHA'))
    run_id = int(env['GITHUB_RUN_ID'])
    ref_endpoint = f'repos/{signing_handoff.REDIST}/git/ref/' + ref.removeprefix('refs/')
    run_endpoint = f'repos/{signing_handoff.REDIST}/actions/runs/{run_id}'

    def observe():
        return signing_handoff.ref_tip(api(ref_endpoint), ref=ref)

    deadline = time.monotonic() + (CLAIM_WAIT_SECONDS if wait_for_claim else 0)
    claim_commit = observe()
    while claim_commit == stage_commit and wait_for_claim:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(CLAIM_POLL_SECONDS, remaining))
        claim_commit = observe()
    if claim_commit in (source, stage_commit):
        raise ValueError('hosted Linux signing awaits the acknowledged native run claim')
    fetch(ref)
    if git('--no-replace-objects', 'rev-parse', 'HEAD').strip() != stage_commit.encode('ascii'):
        raise ValueError('hosted Linux signing checkout differs from the exact workflow commit')
    envelope, raw = signing_handoff.read_staged(
        git, source_commit=source, stage_commit=stage_commit, observed_commit=stage_commit,
        owner=signing_handoff.LINUX_OWNER)
    stage = signing_handoff.staged_identity(ref, stage_commit, envelope, raw)
    if envelope.claim_id != env['RELEASE_CLAIM']:
        raise ValueError('hosted Linux signing claim differs from the native envelope')
    expected_display = signing_handoff.linux_run_name(ref, stage.claim_id)
    observed_run = api(run_endpoint)
    run = signing_handoff.check_run(stage, observed_run, run_id=run_id, actor=actor, display_name=expected_display)
    if observed_run.get('status') != 'in_progress':
        raise ValueError('hosted Linux signing run is no longer active')
    signing_handoff.read_run_claim(git, claim_commit=claim_commit, observed_commit=claim_commit, run=run)
    sums = _staged_linux_checksums(envelope, version)
    if observe() != claim_commit:
        raise ValueError('hosted Linux signing claim changed during verification')
    final_run = api(run_endpoint)
    if (signing_handoff.check_run(stage, final_run, run_id=run_id, actor=actor, display_name=expected_display) != run
            or final_run.get('status') != 'in_progress'):
        raise ValueError('hosted Linux signing run is no longer active')
    return sums, envelope.files[archive.SUMS].sha256


def _read_hosted_signing_input(env, policy, *, wait_for_claim=False):
    _hosted_input(env, policy.actor)
    output = _hosted_outbox(env)
    workspace = Path(env.get('GITHUB_WORKSPACE', ''))
    token = env.get('GH_TOKEN', '')
    if (not workspace.is_absolute() or workspace.resolve(strict=True) != workspace or not workspace.is_dir()
            or env.get('GITHUB_API_URL') != 'https://api.github.com'
            or not token or len(token) > 1024 or any(char.isspace() for char in token)):
        raise ValueError('hosted Linux signing needs the protected Redist runner and read-only Actions token')
    git_executable, gh_executable = _approved_tool(policy.git), _approved_tool(policy.gh)
    child_env = {'HOME': str(output.parent), 'LANG': 'C', 'PATH': os.defpath,
                 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull, 'GIT_TERMINAL_PROMPT': '0'}

    def command(tool, args, settings, timeout=30):
        response = subprocess.run([str(tool), *args], cwd=workspace, env=settings, stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=timeout)
        if response.returncode:
            raise ValueError('authenticated Redist staging readback is unavailable')
        return response.stdout

    def git(*args):
        return command(git_executable, args, child_env)

    def api(endpoint):
        raw = command(gh_executable, ['api', '--hostname', 'github.com', '--method', 'GET', endpoint],
                      dict(child_env, GH_TOKEN=token))
        if len(raw) > 1 << 20:
            raise ValueError('authenticated Redist staging metadata exceeds its limit')
        return json.loads(raw)

    def fetch(ref):
        command(git_executable, ['-c', 'http.followRedirects=false', 'fetch', '--depth=3', '--no-tags',
                                 '--no-recurse-submodules', '--no-write-fetch-head',
                                 'https://github.com/openabstractions/redist.git', ref], child_env, timeout=90)

    actor = {'login': policy.actor, 'id': policy.actor_id}
    sums, digest = read_hosted_signing_run(env, actor, git, api, fetch, wait_for_claim=wait_for_claim)
    return sums, digest, output


def _verify_key_listing(raw, primary, signer, *, secret):
    if len(raw) > archive.STATUS_LIMIT:
        raise ValueError('the OpenPGP worker key listing exceeded its bound')
    primary_kind, subkey_kind = (b'sec', b'ssb') if secret else (b'pub', b'sub')
    fingerprints, kind = [], None
    for row in raw.splitlines():
        fields = row.split(b':')
        if fields[0] in (primary_kind, subkey_kind):
            if kind is not None:
                raise ValueError('the OpenPGP worker key listing is incomplete')
            kind = fields[0]
        elif fields[0] == b'fpr':
            if kind is None or len(fields) < 10 or not archive.FINGERPRINT.fullmatch(fields[9]):
                raise ValueError('the OpenPGP worker key listing is incomplete')
            fingerprints.append((kind, fields[9]))
            kind = None
    if (kind is not None or [key for role, key in fingerprints if role == primary_kind] != [primary.encode('ascii')]
            or sum(key == signer.encode('ascii') for _, key in fingerprints) != 1):
        raise ValueError('the OpenPGP worker did not receive exactly the approved key and signer')


def _gpg_key_listing(argv, env, folder):
    with tempfile.TemporaryFile(dir=folder) as listing:
        result = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, stdout=listing,
                                stderr=subprocess.DEVNULL, timeout=60)
        if result.returncode:
            raise ValueError('the OpenPGP worker could not read the pinned key listing')
        listing.seek(0)
        return listing.read(archive.STATUS_LIMIT + 1)


def _hosted_secrets(env):
    key = env.pop(KEY_SECRET, '')
    password = env.pop(PASSPHRASE_SECRET, '')
    try:
        encoded_password = password.encode('utf-8')
    except UnicodeError:
        encoded_password = b''
    if (not 1 <= len(key) <= 64 << 10 or not key.isascii()
            or not key.startswith('-----BEGIN PGP ' + 'PRIVATE KEY BLOCK-----\n')
            or not key.rstrip().endswith('-----END PGP PRIVATE KEY BLOCK-----')
            or not 1 <= len(encoded_password) <= 1023 or any(char in password for char in '\x00\r\n')):
        raise ValueError('the protected OpenPGP signing environment is incomplete')
    return key.encode('ascii'), encoded_password + b'\n'


def _sign_frozen_checksums(env, sums, digest, output, policy, approved):
    """Write the detached artifact for an already admitted native freeze."""
    _checksum_input(sums, digest)
    executable, agent, control = (_approved_tool(tool) for tool in (policy.tool, policy.agent, policy.control))
    with tempfile.TemporaryDirectory(prefix='oa-redist-openpgp-', dir=archive._temp_parent()) as directory:
        folder = Path(directory)
        keyring = folder / 'release-key.gpg'
        if archive._copy_input(approved.keyring, keyring, archive.KEYRING_LIMIT) != approved.keyring_sha256:
            raise ValueError('release public keyring differs from its approved digest')
        held_key = approved._replace(keyring=keyring)
        home = folder / 'home'
        home.mkdir(mode=0o700)
        child_env = {'HOME': str(folder), 'GNUPGHOME': str(home), 'LANG': 'C', 'PATH': os.defpath}
        gpg = [str(executable), '--no-options', '--homedir', str(home), '--batch', '--no-tty',
               '--no-auto-key-retrieve', '--no-auto-key-import', '--auto-key-locate', 'clear']
        key_listing = ['--with-colons', '--with-fingerprint', '--with-subkey-fingerprint']
        public = _gpg_key_listing([*gpg, '--no-autostart', '--no-default-keyring', '--keyring', str(keyring),
                                   *key_listing, '--list-keys'], child_env, folder)
        _verify_key_listing(public, approved.primary, policy.signer, secret=False)
        key, password = _hosted_secrets(env)
        try:
            imported = subprocess.run([*gpg, '--agent-program', str(agent), '--import'], env=child_env,
                                      input=key, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
            if imported.returncode:
                raise ValueError('the OpenPGP worker could not import the protected signing key')
            secret = _gpg_key_listing([*gpg, '--no-autostart', *key_listing, '--list-secret-keys'], child_env, folder)
            _verify_key_listing(secret, approved.primary, policy.signer, secret=True)
            read_fd, write_fd = os.pipe()
            with os.fdopen(read_fd, 'rb') as passphrase, os.fdopen(write_fd, 'wb') as write:
                write.write(password)
                write.close()
                signature = sign_detached(sums, expected_sum_sha256=digest, tool=policy.tool,
                                          signing_home=home, signer=policy.signer, passphrase=passphrase)
        finally:
            stopped = subprocess.run([str(control), '--homedir', str(home), '--kill', 'gpg-agent'], env=child_env,
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     timeout=60)
            if stopped.returncode:
                raise ValueError('the OpenPGP worker could not close its private signing agent')
        verified = verify_detached(sums, signature, expected_sum_sha256=digest, tool=policy.tool, approved=held_key,
                                   signer=policy.signer)
    proof = verified._asdict()
    proof.pop('status')
    checked = json.dumps(proof, sort_keys=True, separators=(',', ':')).encode('ascii') + b'\n'
    output.mkdir(mode=0o700)
    for name, data in ((archive.SUMS, sums), (archive.SIGNATURE, signature), (signing_handoff.SIGNATURE_PROOF, checked)):
        with (output / name).open('xb') as stream:
            stream.write(data)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Protected Redist OpenPGP signing worker')
    parser.add_argument('action', choices=('preflight', 'sign'))
    args = parser.parse_args(argv)
    try:
        policy, approved = _hosted_policy()
        sums, digest, output = _read_hosted_signing_input(os.environ, policy, wait_for_claim=args.action == 'preflight')
        if args.action == 'sign':
            try:
                # The runner can enter this claim at most once, even if a
                # local invocation fails before producing its final outbox.
                output.with_name(output.name + '-claimed').mkdir(mode=0o700)
            except FileExistsError:
                raise ValueError('the Redist signing attempt was already claimed') from None
            _sign_frozen_checksums(os.environ, sums, digest, output, policy, approved)
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 2
    except (OSError, subprocess.SubprocessError):
        print('the protected OpenPGP worker could not complete its bounded local operation', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
