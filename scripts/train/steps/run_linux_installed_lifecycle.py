"""Complete the hosted Linux verifier's lifecycle record after the shell passes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re

if __package__:
    from .assemble_release_artifact import fact_owner
else:
    from assemble_release_artifact import fact_owner


SUCCESS = b'PASS Linux installed runtime readiness, a download through the runtime, native stop/removal and user-data preservation'
PACKAGE = Path('pkg')
RECORD = PACKAGE / 'package-verification.json'


def member(name, data):
    return {'name': name, 'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}


def verify_package():
    if json.loads(RECORD.read_bytes()) != {'installed_lifecycle': 'pending'}:
        raise ValueError('Linux lifecycle needs its pending record')

    version = os.environ['CANDIDATE_VERSION']
    source = os.environ['GITHUB_SHA']
    run_id = int(os.environ['GITHUB_RUN_ID'])
    verifier_attempt = int(os.environ['GITHUB_RUN_ATTEMPT'])
    build_attempt = int(os.environ['ARTIFACT_ATTEMPT'])
    artifact = {'id': int(os.environ['ARTIFACT_ID']), 'name': os.environ['PACKAGE_ARTIFACT'],
                'sha256': os.environ['ARTIFACT_DIGEST']}
    if (not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) or not re.fullmatch(r'[0-9a-f]{40}', source)
            or not 1 <= build_attempt <= verifier_attempt or min(run_id, artifact['id']) < 1
            or artifact['name'] != f'abstraction-linux-unsigned-{build_attempt}'
            or not re.fullmatch(r'[0-9a-f]{64}', artifact['sha256']) or os.environ['RUNNER_ARCH'] != 'X64'):
        raise ValueError('Linux lifecycle candidate, hosted verifier or package producer identity differs')

    intake_name = 'artifact-intake.json'
    intake_bytes = (PACKAGE / intake_name).read_bytes()
    intake = json.loads(intake_bytes)
    expected = {'schema': 1, 'kind': 'windows-artifact-intake', 'source': source,
                'run_id': run_id, 'run_attempt': build_attempt, 'artifact': artifact}
    if any(intake.get(key) != value for key, value in expected.items()):
        raise ValueError('Linux package intake receipt differs from the authenticated candidate artifact')

    facts = fact_owner()
    facts.validate_linux_package_transport(version, (entry['name'] for entry in intake['files']))
    name = facts.linux_packages(version)['amd64']
    matches = [entry for entry in intake['files'] if entry['name'] == name]
    with (PACKAGE / name).open('rb') as tarball:
        tested = {'name': name, 'sha256': hashlib.file_digest(tarball, 'sha256').hexdigest(),
                  'bytes': os.fstat(tarball.fileno()).st_size}
    if tested['bytes'] <= 0 or matches != [tested]:
        raise ValueError('Linux x64 tarball bytes differ from the authenticated artifact intake')

    return {'target': 'linux-x64', 'version': version, 'source': source, 'run_id': run_id,
            'run_attempt': verifier_attempt, 'package': tested, 'artifact_intake': member(intake_name, intake_bytes)}


def complete(tested_sha256, tested_bytes):
    evidence = verify_package()
    tested = evidence['package']
    if (tested['sha256'], tested['bytes']) != (tested_sha256, tested_bytes):
        raise ValueError('Linux lifecycle did not exercise the verified x64 tarball')

    log_name = 'linux-installed-lifecycle.log'
    log = (PACKAGE / log_name).read_bytes()
    if not log.endswith(b'\n' + SUCCESS + b'\n'):
        raise ValueError('Linux lifecycle log is missing its terminal success assertion')

    evidence.update(installed_lifecycle='passed_disposable_user_systemd', lifecycle_log=member(log_name, log))
    completed = RECORD.with_suffix('.tmp')
    completed.write_text(json.dumps(evidence, indent=2) + '\n', encoding='utf-8')
    completed.replace(RECORD)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--before-extraction', action='store_true')
    parser.add_argument('tested_sha256', nargs='?')
    parser.add_argument('tested_bytes', nargs='?', type=int)
    args = parser.parse_args()
    if args.before_extraction and args.tested_sha256 is None and args.tested_bytes is None:
        tested = verify_package()['package']
        print(tested['name'], tested['sha256'], tested['bytes'])
    elif not args.before_extraction and args.tested_sha256 is not None and args.tested_bytes is not None:
        complete(args.tested_sha256, args.tested_bytes)
    else:
        parser.error('use --before-extraction or supply both measured tarball fields')
