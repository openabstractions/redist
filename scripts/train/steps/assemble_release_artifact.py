import hashlib, json, os, pathlib, re, shutil, sys


def fact_owner():
    import types
    target = pathlib.Path(__file__).resolve().parents[2] / 'release_facts.py'
    if not target.is_file():
        target = pathlib.Path(__file__).resolve().parents[3] / 'release/facts.py'
    module = types.ModuleType('oa_assembled_release_facts'); module.__file__ = str(target)
    exec(compile(target.read_bytes(), str(target), 'exec'), module.__dict__)
    return module


def copy_runtime_asset(directory, destination):
    """Carry the selected app-local runtime ZIP into the final release."""
    import types
    target = pathlib.Path('windows/modelhost_engine.py')
    pin = pathlib.Path('windows/vc-runtime.json')
    if not target.is_file():
        root = pathlib.Path(__file__).resolve().parents[3]
        target = root / 'installer/modelhost_engine.py'
        pin = root / 'monitor/internal/setup/vc_runtime_asset.json'
    owner = types.ModuleType('oa_release_runtime_asset'); owner.__file__ = str(target.resolve())
    exec(compile(target.read_bytes(), str(target), 'exec'), owner.__dict__)
    asset = owner.runtime_asset(pin)
    source = pathlib.Path(directory) / asset['archive']['name']
    destination = pathlib.Path(destination) / source.name
    if source.is_symlink() or source.is_junction() or not source.is_file():
        raise ValueError('release runtime ZIP is not an ordinary file')
    owner.runtime_asset_bytes(source, asset)
    with source.open('rb') as reader, destination.open('xb') as writer:
        shutil.copyfileobj(reader, writer)
    try:
        owner.runtime_asset_bytes(destination, asset)
    except BaseException:
        destination.unlink()
        raise


def copy_pytorch_assets(directory, destination):
    import types
    target = pathlib.Path('windows/pytorch_engine.py')
    if not target.is_file():
        target = pathlib.Path(__file__).resolve().parents[3] / 'installer/pytorch_engine.py'
    owner = types.ModuleType('oa_release_pytorch_asset'); owner.__file__ = str(target.resolve())
    exec(compile(target.read_bytes(), str(target), 'exec'), owner.__dict__)
    if owner.ships_release_inputs(path.name for path in pathlib.Path(directory).iterdir()):
        owner.copy_release_inputs(pathlib.Path(directory), pathlib.Path(destination))


def producer_facts(candidate, directory):
    """Measure the candidate checksum roster and bind its Windows proofs."""
    owner = fact_owner()
    directory = pathlib.Path(directory); assets = []; seen = set()
    for line in (directory / 'SHA256SUMS').read_text(encoding='utf-8').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64}) [ *](\S+)', line)
        if not match or match[2] in seen or pathlib.PurePosixPath(match[2]).name != match[2] or '\\' in match[2]:
            raise ValueError('invalid producer checksum roster')
        seen.add(match[2]); target = directory / match[2]
        if target.is_symlink() or not target.is_file(): raise ValueError('producer asset is not an ordinary file')
        checksum = hashlib.sha256(); size = 0
        with target.open('rb') as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                checksum.update(chunk); size += len(chunk)
        if checksum.hexdigest() != match[1]: raise ValueError('producer asset changed: ' + match[2])
        if (tuple(map(int, candidate['version'].removeprefix('v').split('-')[0].split('.'))) >= (0, 8, 0)
                and target.suffix == '.msi'):
            proofs = [row for row in candidate['windows_signing']['files'] if row['name'] == 'core/' + match[2]]
            if len(proofs) != 1 or (proofs[0]['sha256'], proofs[0]['bytes']) != (match[1], size):
                raise ValueError('final MSI asset differs from its authenticated signing proof')
            owner.public_msi_members(proofs[0].get('msi_members'))
        assets.append({'name': match[2], 'artifact': {'sha256': match[1], 'bytes': size}})
    if owner.linux_deferred(candidate['version']):
        # A release that defers Linux carries no Linux tarball; promotion refuses one.
        owner.require_public_linux_signature(candidate['version'], seen)
    else:
        owner.validate_linux_packages(candidate['version'], seen, public=False)
    return owner.producer_record(candidate, assets, unsigned_platforms=['linux'])


def received_windows_proofs(directory, *, source, run_id, attempt, artifact):
    """Consume the existing API inventory before parsing carried metadata."""
    directory = pathlib.Path(directory)
    def read(name, pin=None):
        path = directory / name
        if path.is_symlink() or path.is_junction() or not path.is_file():
            raise ValueError('Windows proof is not an ordinary admitted member')
        with path.open('rb') as stream:
            stat = os.fstat(stream.fileno())
            if stat.st_nlink != 1 or stat.st_size > 8 << 20:
                raise ValueError('Windows proof has linked or oversized metadata')
            raw = stream.read((8 << 20) + 1)
        after = path.stat()
        if (after.st_dev, after.st_ino, after.st_size, after.st_nlink) != (stat.st_dev, stat.st_ino, len(raw), 1):
            raise ValueError('Windows proof identity changed during consumption')
        if (pin is not None and (len(raw), hashlib.sha256(raw).hexdigest()) != (pin['bytes'], pin['sha256'])):
            raise ValueError('Windows proof differs from authenticated member inventory')
        return raw
    intake = json.loads(read('windows-artifact-intake.json'))
    if (not isinstance(intake, dict) or set(intake) != {'schema','kind','source','run_id','run_attempt','artifact','files'}
            or type(intake['schema']) is not int or intake['schema'] != 1 or intake['kind'] != 'windows-artifact-intake'
            or any(type(intake[key]) is not int for key in ('run_id','run_attempt'))
            or intake['source'] != source or intake['run_id'] != run_id or intake['run_attempt'] != attempt
            or intake['artifact'] != artifact or not isinstance(intake['files'], list)):
        raise ValueError('Windows artifact differs from independent source/run/API identity')
    pins = {}
    for row in intake['files']:
        if (not isinstance(row, dict) or set(row) != {'name','sha256','bytes'}
                or not isinstance(row['name'], str) or row['name'] in pins or row['name'] in ('', '.', '..')
                or pathlib.PurePosixPath(row['name']).name != row['name']
                or '\\' in row['name'] or ':' in row['name'] or type(row['bytes']) is not int or row['bytes'] < 0
                or not isinstance(row['sha256'], str) or not re.fullmatch('[0-9a-f]{64}', row['sha256'])):
            raise ValueError('invalid Windows artifact member inventory')
        pins[row['name']] = row
    names = ('windows-signatures.json', 'windows-installer-chain.json')
    if any(name not in pins for name in names):
        raise ValueError('missing Windows installer proof member')
    return tuple(json.loads(read(name, pins[name])) for name in names)


def main():
    preview = os.environ['PREVIEW'].lower()
    if preview not in ('true', 'false'):
        raise SystemExit('preview must be a boolean')
    modern = tuple(map(int, os.environ['RELEASE_VERSION'].removeprefix('v').split('-')[0].split('.'))) >= (0, 8, 0)
    if modern:
        copy_runtime_asset('dist', 'verified-release')
        copy_pytorch_assets('dist', 'verified-release')
    candidate = {'schema': 1, 'source': os.environ['CANDIDATE_SHA'],
        'version': os.environ['RELEASE_VERSION'], 'run_id': int(os.environ['GITHUB_RUN_ID']),
        'run_attempt': int(os.environ['GITHUB_RUN_ATTEMPT']), 'preview': preview == 'true',
        'kind': 'release-candidate', 'windows_signing': None,
        'macos': os.environ['MACOS_STATE']}
    if modern:
        proof, chain = received_windows_proofs(os.environ['RUNNER_TEMP'], source=candidate['source'],
            run_id=candidate['run_id'], attempt=int(os.environ['WINDOWS_ARTIFACT_ATTEMPT']),
            artifact={'id':int(os.environ['WINDOWS_ARTIFACT_ID']), 'name':os.environ['WINDOWS_ARTIFACT'],
                      'sha256':os.environ['WINDOWS_ARTIFACT_DIGEST'].removeprefix('sha256:')})
        import types
        relay_path = pathlib.Path('windows/windows_signing.py')
        relay = types.ModuleType('oa_candidate_signing'); relay.__file__ = str(relay_path.resolve())
        exec(compile(relay_path.read_bytes(), str(relay_path), 'exec'), relay.__dict__)
        policy_raw = pathlib.Path('windows/certum_simplysign.json').read_bytes()
        relay.verify_receipt(proof, json.loads(policy_raw), policy_sha256=hashlib.sha256(policy_raw).hexdigest())
        if chain.get('version') != candidate['version'].removeprefix('v'):
            raise ValueError('Windows installer chain differs from the candidate version')
        if chain.get('apps'):
            raise ValueError('the core release carries no application')
        candidate['windows_signing'] = proof
    else:
        candidate['windows_signing'] = json.loads((pathlib.Path(os.environ['RUNNER_TEMP']) / 'windows-signatures.json').read_bytes())
    notes = pathlib.Path('verified-release/NOTES.md')
    candidate['release_facts'] = producer_facts(candidate, pathlib.Path('verified-release'))
    notes.write_text(fact_owner().render_notes(notes.read_text(encoding='utf-8'), candidate['release_facts']), encoding='utf-8')
    pathlib.Path('verified-release/candidate.json').write_text(json.dumps(candidate, indent=2) + '\n', encoding='utf-8')


if __name__ == '__main__':
    main()
