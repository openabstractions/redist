"""Core Setup bundle producer: the bundle-actions DLL, its signing and the Burn bundle.

The core chain carries no application. Application producers live with the
adopters.
"""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import importlib.util


def canonical_tool(path):
    """Resolve selected host locators before the receiving owner's checks."""
    return str(pathlib.Path(path).resolve(strict=True))


def load_owner(path, name):
    path = pathlib.Path(path)
    sibling_root = str(path.resolve().parent)
    if sibling_root not in sys.path:
        sys.path.insert(0, sibling_root)
    spec = importlib.util.spec_from_file_location(name, path)
    owner = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), 'exec'), owner.__dict__)
    return owner


def pin(path):
    digest = hashlib.sha256(); size = 0
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            digest.update(block); size += len(block)
    return {'file': str(path.resolve()), 'sha256': digest.hexdigest(), 'bytes': size}


def closure_file(root, name, expected=None):
    root = pathlib.Path(root).absolute()
    parts = pathlib.PurePosixPath(name)
    if parts.is_absolute() or not parts.parts or any(p in ('.', '..') or '\\' in p or ':' in p for p in parts.parts):
        raise ValueError('unsafe producer receipt path')
    path = root
    if any(parent.is_symlink() or parent.is_junction() for parent in root.parents):
        raise ValueError('linked producer receipt ancestor')
    for part in ('', *parts.parts):
        if part:
            path = path / part
        if path.is_symlink() or path.is_junction():
            raise ValueError('linked producer receipt path')
    if not path.is_file():
        raise ValueError('missing producer receipt: ' + name)
    if path.stat().st_nlink != 1:
        raise ValueError('aliased producer receipt path')
    actual = pin(path)
    if expected is not None and any(actual[k] != expected[k] for k in ('sha256', 'bytes')):
        raise ValueError('producer receipt bytes differ: ' + name)
    return path


def bundle_inputs():
    """Select the canonical MSVC owner for the bundle-actions DLL."""
    selector = load_owner('sdk_smokes/prepare.py', 'core_bundle_host_tool_selection')
    selection = selector.msvc_toolchain()
    vcvars = pathlib.Path(selection['installation_path']) / 'VC/Auxiliary/Build/vcvars64.bat'
    if not vcvars.is_file():
        raise ValueError('selected Visual Studio developer environment is unavailable')
    inputs = pathlib.Path('app-native/inputs'); inputs.mkdir(parents=True)
    (inputs / 'selected-toolchain.json').write_text(json.dumps({
        'installation_path': str(selection['installation_path']),
        'installation_version': selection['installation_version']}, sort_keys=True) + '\n')
    with open(os.environ['GITHUB_ENV'], 'a', encoding='utf-8') as output:
        output.write('OA_APP_VCVARS=' + str(vcvars.resolve()) + '\n')


def bundle_native_prepare():
    compiler = shutil.which('cl.exe')
    if not compiler:
        raise ValueError('selected Visual Studio developer environment is required')
    compiler = canonical_tool(compiler)
    base = pathlib.Path('app-native'); inputs = base / 'inputs'
    closure_file(inputs, 'selected-toolchain.json')
    (inputs / 'app-native-tools.json').write_text(json.dumps({
        'tools': {'cl.exe': dict(pin(pathlib.Path(compiler)), path=str(pathlib.Path(compiler).resolve()))},
        'runner_image': {name: os.environ.get(name) for name in ('ImageOS', 'ImageVersion', 'RUNNER_ARCH')}},
        sort_keys=True) + '\n')
    prepare_bundle_actions(base, compiler)


def prepare_bundle_actions(base, compiler):
    """Compile the source-owned bundle actions before final package hashes exist."""
    owner = load_owner('windows/apps/build_bundle.py', 'application_bundle_actions')
    facts = owner.bundle_actions_inputs([])
    out = base / 'shared-bundle'; out.mkdir()
    (out / 'actions_map.h').write_text(facts['header'], encoding='utf-8', newline='\n')
    subprocess.run(owner.bundle_actions_compile([], out.resolve(), compiler), check=True)
    native = pin(closure_file(out, facts['output']))
    native = dict(name=facts['output'], sha256=native['sha256'], bytes=native['bytes'])
    (out / 'bundle-actions-receipt.json').write_text(json.dumps({
        'schema': 1, 'inputs': facts['inputs'], 'native': native}, sort_keys=True) + '\n')


def sign_bundle_actions():
    """Admit unsigned source/map bytes before the existing native signer runs."""
    relay = load_owner('windows/windows_signing.py', 'core_bundle_native_signing')
    owner = load_owner('windows/apps/build_bundle.py', 'application_bundle_actions_signing')
    out = pathlib.Path('app-native/shared-bundle'); receipt = closure_file(out, 'bundle-actions-receipt.json')
    chain = {'apps': []}
    owner.check_bundle_actions(chain, closure_file(out, owner.ACTIONS_NAME), receipt, pin(receipt)['sha256'])
    subprocess.run([canonical_tool(sys.executable), 'windows/windows_signing.py', 'sign',
        '--policy', 'windows/certum_simplysign.json', '--signtool', os.environ['SIGNTOOL'],
        '--root', str(out), '--receipt', str(out / 'signatures.json'), '--file', owner.ACTIONS_NAME], check=True)
    policy_raw = pathlib.Path('windows/certum_simplysign.json').read_bytes()
    proof = relay.verify_receipt(json.loads(closure_file(out, 'signatures.json').read_bytes()),
        json.loads(policy_raw), out, policy_sha256=hashlib.sha256(policy_raw).hexdigest())
    if len(proof['files']) != 1 or proof['files'][0]['name'] != owner.ACTIONS_NAME:
        raise ValueError('shared bundle signing proof is not the exact source-owned DLL')
    value = json.loads(receipt.read_bytes()); signed = proof['files'][0]
    value['native'] = {key: signed[key] for key in ('name', 'sha256', 'bytes')}
    receipt.write_text(json.dumps(value, sort_keys=True) + '\n')
    owner.check_bundle_actions(chain, closure_file(out, owner.ACTIONS_NAME), receipt, pin(receipt)['sha256'])


def core_chain(version):
    """Write the empty application chain the core MSI signer and Setup receive."""
    apps = pathlib.Path('signed/apps')
    apps.mkdir(parents=True, exist_ok=True)
    (apps / 'chain.json').write_text(json.dumps({'version': version, 'apps': []}, indent=2) + '\n', encoding='utf-8')


def bundle():
    """Build the core Setup bundle from the signed core chain and signed actions DLL."""
    relay = load_owner('windows/windows_signing.py', 'core_bundle_native_intake')
    root = pathlib.Path('core-bundle-native')
    attempt = int(os.environ['CORE_NATIVE_ARTIFACT_ATTEMPT'])
    intake = relay.consume_artifact(int(os.environ['CORE_NATIVE_ARTIFACT_ID']),
        os.environ['CORE_NATIVE_ARTIFACT_DIGEST'].removeprefix('sha256:'),
        'core-bundle-native-signed-' + str(attempt), os.environ['CANDIDATE_SHA'],
        int(os.environ['GITHUB_RUN_ID']), attempt, root, receipt=root / relay.INTAKE_RECEIPT)
    name = 'shared-bundle/bundle-actions-receipt.json'
    selected = [row for row in intake['files'] if row['name'] == name]
    if len(selected) != 1:
        raise ValueError('signed artifact omits exact core bundle native receipt')
    receipt = closure_file(root, name, selected[0]); directory = receipt.parent
    policy_bytes = closure_file(pathlib.Path('.'), 'windows/certum_simplysign.json').read_bytes()
    policy = json.loads(policy_bytes)
    proof = relay.verify_receipt(json.loads(closure_file(directory, 'signatures.json').read_bytes()),
        policy, directory, policy_sha256=hashlib.sha256(policy_bytes).hexdigest())
    if len(proof['files']) != 1 or proof['files'][0]['name'] != 'oa_bundle_actions.dll':
        raise ValueError('core bundle signature roster differs')
    fresh = relay.verify(closure_file(directory, 'oa_bundle_actions.dll'), policy, os.environ['SIGNTOOL'])
    if any(fresh[key] != proof['files'][0][key] for key in ('sha256', 'bytes')):
        raise ValueError('core bundle native signature changed')
    owner = load_owner('windows/apps/build_bundle.py', 'application_bundle_core_binary')
    chain = owner.read_chain(pathlib.Path('setup/chain.json').resolve())
    if chain['apps']:
        raise ValueError('the core Setup chain carries no application')
    with tempfile.TemporaryDirectory(prefix='oa-bundle-incoming-') as temporary:
        binary = pathlib.Path(temporary) / 'openabstractions.exe'
        binary.write_bytes(owner.core_upgrade_binary('wix', pathlib.Path(chain['core']['file'])))
        subprocess.run(owner.setup_command(python=canonical_tool(sys.executable), chain=pathlib.Path('setup/chain.json').resolve(),
            bal_ext=os.environ['WIX_BAL_EXT'], util_ext=os.environ['WIX_UTIL_EXT'], upgrade_binary=binary,
            out=pathlib.Path('setup/bundle'), actions_dll=closure_file(directory, 'oa_bundle_actions.dll').resolve(),
            actions_receipt=receipt.resolve(), actions_receipt_sha256=selected[0]['sha256']), check=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Core Setup bundle producer')
    parser.add_argument('--phase', required=True,
                        choices=('inputs', 'prepare-native', 'sign-native', 'core-chain', 'bundle'))
    args = parser.parse_args(argv)
    version = os.environ['CANDIDATE_VERSION'].removeprefix('v')
    if tuple(map(int, version.split('-')[0].split('.'))) < (0, 8, 0):
        raise ValueError('this producer builds 0.8.0 and later')
    if args.phase == 'inputs':
        return bundle_inputs()
    if args.phase == 'prepare-native':
        return bundle_native_prepare()
    if args.phase == 'sign-native':
        return sign_bundle_actions()
    if args.phase == 'core-chain':
        return core_chain(version)
    return bundle()


if __name__ == '__main__':
    main()
