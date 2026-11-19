"""Core Python wheel inputs: the pypi.tsv source roster and this run's Windows wheel artifact."""

import csv
from pathlib import Path
import re

PYPI_COLUMNS = ('package', 'repository', 'commit', 'directory')
PUBLIC_REPOSITORY = re.compile(r'openabstractions/[A-Za-z0-9._-]+\Z')
COMMIT = re.compile(r'[0-9a-f]{40}\Z')


def python_package_pins(path):
    """Read the existing release Python source authority without shell field splitting."""
    from py_wheels import NATIVE_FAMILIES
    lines = [line for line in Path(path).read_text(encoding='utf-8').splitlines()
             if line and not line.startswith('>')]
    rows = list(csv.reader(lines, delimiter='\t'))
    if not rows or tuple(rows[0]) != PYPI_COLUMNS:
        raise ValueError('invalid Python source roster header')
    pins = []
    for fields in rows[1:]:
        if len(fields) != len(PYPI_COLUMNS):
            raise ValueError('malformed Python source roster row')
        row = dict(zip(PYPI_COLUMNS, fields))
        if (not re.fullmatch(r'abstraction-[a-z0-9-]+', row['package'])
                or any(old['package'] == row['package'] for old in pins)
                or not PUBLIC_REPOSITORY.fullmatch(row['repository'])
                or not COMMIT.fullmatch(row['commit'])
                or row['directory'] not in ('py', 'python', 'py-native')
                or (row['package'] in NATIVE_FAMILIES and row['directory'] != NATIVE_FAMILIES[row['package']]['directory'])
                or (row['package'] not in NATIVE_FAMILIES and row['directory'] == 'py-native')):
            raise ValueError('invalid Python source roster row')
        pins.append(row)
    if not pins or pins[0]['package'] != 'abstraction-ipc' or pins[0]['repository'] != 'openabstractions/abstraction-identity':
        raise ValueError('Python source roster must begin with native IPC')
    return pins


def select_successful_windows_artifact(jobs, artifacts, run_id, source, job_name, artifact_prefix):
    """Select one retained successful same-run Windows producer artifact across retries."""
    successful = {job.get('run_attempt') for job in jobs
                  if job.get('name') == job_name and job.get('run_id') == run_id
                  and job.get('head_sha') == source
                  and job.get('status') == 'completed' and job.get('conclusion') == 'success'
                  and type(job.get('run_attempt')) is int and job['run_attempt'] > 0}
    matches = []
    for artifact in artifacts:
        match = re.fullmatch(re.escape(artifact_prefix) + r'-([1-9][0-9]*)', artifact.get('name', ''))
        observed_run = artifact.get('workflow_run', {})
        if (match and int(match[1]) in successful and not artifact.get('expired')
                and observed_run.get('id') == run_id and observed_run.get('head_sha') == source
                and type(artifact.get('id')) is int):
            matches.append((int(match[1]), artifact))
    if not matches:
        raise ValueError('no successful retained ' + job_name + ' artifact')
    matches.sort(key=lambda item: item[0], reverse=True)
    if len(matches) > 1 and matches[0][0] == matches[1][0]:
        raise ValueError('duplicate ' + job_name + ' artifact for selected attempt')
    return matches[0][1]


def select_windows_wheel_artifact(jobs, artifacts, run_id, source):
    """Select a retained successful Windows Python artifact across run retries."""
    return select_successful_windows_artifact(jobs, artifacts, run_id, source,
                                              'python (win32-x64)', 'abstraction-pypi-win32-x64')
