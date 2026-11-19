#!/usr/bin/env python3
"""The release run of one catalog engine's own installer, as its provider repository runs it.

Ruling 2026-11-28 engine installers: each provider repository's release run builds, signs
and attaches its engine MSI with OA's signing identity, as an adopter's pipeline does; the
core release builds none. This is that run's build and sign, rehearsed on this PC:

  release_engine.py build  --engine lemonade --version X.Y.Z --out DIR --sign none|stub|certum
                           [--signtool PATH] [--wix wix] [--ext UI.wixext] [--src ID=DIR]
  release_engine.py verify --out DIR [--signtool PATH]

build runs build_engine.py once for the provider program, signs that program, packages the
signed program with build_engine.py --program, and signs the MSI. --version is the provider
module's own version. stub signs nothing and records each signing step with the SHA-256 of
the file in sign-stub.json; certum signs with installer/certum_simplysign.json's identity
(windows_signing.py) and needs signtool and a connected signing session. The release folder
DIR/release holds the MSI, SHA256SUMS and engine-release.json: the engine, its version, the
oldest core it installs on, the release page it is attached to, and each file's SHA-256 and
size. verify checks the folder against its record and verifies the certum MSI signature.
The signed engine producer and verifier also read back the exact signed program inside the MSI.

Attaching the folder to the provider repository's release (engine-release.json "download")
is a publication and needs the owner's yes; this program publishes nothing.
"""
import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
INSTALLER = HERE.parent
POLICY = INSTALLER / 'certum_simplysign.json'
RECORD = 'engine-release.json'
SIGNS = ('none', 'stub', 'certum')
PROGRAM_DIR = 'ProgramFiles64Folder/OpenAbstractions/tools/'


def sha256(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def roster():
    sys.path.insert(0, str(HERE))
    try:
        import build_engine
    finally:
        sys.path.remove(str(HERE))
    return build_engine.engines()


def signing_inputs():
    sys.path.insert(0, str(INSTALLER))
    try:
        import windows_signing
    finally:
        sys.path.remove(str(INSTALLER))
    return windows_signing, json.loads(POLICY.read_text(encoding='utf-8'))


def signer(mode, out, signtool=None, *, inputs=None):
    """sign(step, path) for the mode: none does nothing, stub records, certum signs and verifies."""
    if mode == 'none':
        return lambda step, path: None
    if mode == 'stub':
        rows, record = [], out / 'sign-stub.json'

        def stub(step, path):
            rows.append({'step': step, 'file': Path(path).name, 'sha256': sha256(path)})
            record.write_text(json.dumps(rows, indent=2) + '\n', encoding='utf-8', newline='\n')
        return stub
    if not signtool:
        raise ValueError('--sign certum needs --signtool')
    windows_signing, policy = inputs if inputs is not None else signing_inputs()
    receipts, record = [], out / 'signatures.json'

    def certum(step, path):
        proof = windows_signing.sign(path, policy, signtool)
        receipts.append(dict(proof, step=step))
        record.write_text(json.dumps(receipts, indent=2) + '\n', encoding='utf-8', newline='\n')
        return proof
    return certum


def file_pin(record):
    return record['sha256'], record['bytes']


def verify_signed_member(msi, engine, files, container, signing, signtool, *, wix='wix'):
    name = engine['program']
    if (len(files) != 2 or files[0].get('name') != msi.name
            or files[1].get('name') != name or files[1].get('in') != msi.name):
        raise ValueError('signed engine release lacks its provider program pin')
    package, program = files
    if file_pin(container) != file_pin(package):
        raise ValueError('engine MSI differs from its signing proof')
    windows_signing, policy = signing
    with tempfile.TemporaryDirectory(prefix='oa-engine-msi-') as tmp:
        destination = Path(tmp)
        windows_signing.run([wix, 'msi', 'decompile', msi, '-x', destination / 'files', '-o', destination / 'package.wxs'])
        actual, members, _, _ = windows_signing.msi_member_readback(destination)
        rows = [row for row in actual['files'] if row['path'] == PROGRAM_DIR + name]
        if len(rows) != 1 or rows[0]['id'] != 'program' or file_pin(rows[0]) != file_pin(program):
            raise ValueError('engine MSI member differs from the signed provider program pin')
        image, _, _ = members[('File', rows[0]['id'])]
        proof = windows_signing.verify(image, policy, signtool)
        if file_pin(proof) != file_pin(program):
            raise ValueError('engine MSI member changed during signature verification')
    if (sha256(msi), msi.stat().st_size) != file_pin(package):
        raise ValueError('engine MSI changed during member readback')


def build(args):
    engines = roster()
    if args.engine not in engines:
        raise SystemExit('unknown engine; engines.tsv lists ' + ', '.join(sorted(engines)))
    engine = engines[args.engine]
    out = args.out.resolve()
    if out.exists():
        shutil.rmtree(out)
    release = out / 'release'
    release.mkdir(parents=True)
    signing = signing_inputs() if args.sign == 'certum' else None
    sign = signer(args.sign, out, args.signtool, inputs=signing)
    common = ['--engine', args.engine, '--version', args.version, '--wix', args.wix, '--ext', args.ext,
              *[x for pair in args.src for x in ('--src', pair)]]
    tool = [sys.executable, '-B', str(HERE / 'build_engine.py')]
    subprocess.run([*tool, *common, '--out', str(out / 'program')], check=True)
    program = out / 'signed' / engine['program']
    program.parent.mkdir()
    shutil.copyfile(out / 'program/payload/tools' / engine['program'], program)
    signed_program = sign('program', program)
    subprocess.run([*tool, *common, '--out', str(out / 'package'), '--program', str(program)], check=True)
    name = '%s-%s.msi' % (engine['file'], args.version)
    msi = release / name
    shutil.copyfile(out / 'package' / name, msi)
    program_record = {'name': engine['program'], 'sha256': sha256(program), 'bytes': program.stat().st_size, 'in': name}
    if args.sign == 'certum' and file_pin(signed_program) != file_pin(program_record):
        raise ValueError('engine provider program changed after signing')
    container = sign('package', msi)
    files = [{'name': name, 'sha256': sha256(msi), 'bytes': msi.stat().st_size}, program_record]
    if args.sign == 'certum':
        verify_signed_member(msi, engine, files, container, signing, args.signtool, wix=args.wix)
    record = {'schema': 1, 'engine': engine['id'], 'title': engine['title'] + ' for OpenAbstractions',
              'version': args.version, 'min_core': engine['min_core'], 'download': engine['download'],
              'sign': args.sign, 'files': files}
    (release / 'SHA256SUMS').write_text('%s  %s\n' % (record['files'][0]['sha256'], name), encoding='utf-8', newline='\n')
    (release / RECORD).write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8', newline='\n')
    print('release %s %s at %s: %s %s, signed %s' % (engine['id'], args.version, release, name, record['files'][0]['sha256'], args.sign))
    return 0


def verify(args):
    release = args.out.resolve() / 'release'
    record = json.loads((release / RECORD).read_text(encoding='utf-8'))
    engine = roster()[record['engine']]
    problems = []
    if (record['min_core'], record['download']) != (engine['min_core'], engine['download']):
        problems.append('the record names another min_core or release page than engines.tsv')
    package = record['files'][0]
    msi = release / package['name']
    if not msi.is_file() or (sha256(msi), msi.stat().st_size) != (package['sha256'], package['bytes']):
        problems.append('%s differs from its record' % package['name'])
    sums = (release / 'SHA256SUMS').read_text(encoding='utf-8').split()
    if sums != [package['sha256'], package['name']]:
        problems.append('SHA256SUMS differs from the record')
    if record['sign'] == 'certum' and not problems:
        signing = signing_inputs()
        windows_signing, policy = signing
        container = windows_signing.verify(msi, policy, args.signtool)
        verify_signed_member(msi, engine, record['files'], container, signing, args.signtool)
    for line in problems:
        print('FAIL  ' + line)
    if not problems:
        print('ok    %s %s, signed %s' % (package['name'], package['sha256'], record['sign']))
    return 1 if problems else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    commands = parser.add_subparsers(dest='command', required=True)
    made = commands.add_parser('build')
    made.add_argument('--engine', required=True)
    made.add_argument('--version', required=True, help="the provider module's own version, X.Y.Z")
    made.add_argument('--out', type=Path, required=True)
    made.add_argument('--sign', choices=SIGNS, required=True)
    made.add_argument('--signtool')
    made.add_argument('--wix', default='wix')
    made.add_argument('--ext', default='WixToolset.UI.wixext')
    made.add_argument('--src', action='append', default=[], metavar='ID=DIR')
    checked = commands.add_parser('verify')
    checked.add_argument('--out', type=Path, required=True)
    checked.add_argument('--signtool')
    args = parser.parse_args(argv)
    if args.command == 'verify' and not args.signtool:
        args.signtool = 'signtool'
    return build(args) if args.command == 'build' else verify(args)


if __name__ == '__main__':
    sys.exit(main())
