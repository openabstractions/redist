#!/usr/bin/env python3
"""Assemble the platform package and pack every OpenAbstractions npm tarball.

A JavaScript adopter's native client ships inside its npm package (VISION.md,
2026-09-22). `@openabstractions/ipc` declares one optional dependency per
qualified platform; each platform package carries the shared C ABI library and
the Node addon built on that platform, at the runtime's version. This script
assembles that package from a built library and addon, then packs it beside
`@openabstractions/ipc`, `@openabstractions/facade`,
`@openabstractions/inference`, `@openabstractions/asks`, `@openabstractions/logging`, `@openabstractions/rights`,
`@openabstractions/router`, `@openabstractions/storage-content` and the other
SDK packages npm.tsv names.

No arguments prints this help. Nothing here reaches the network, and nothing
here publishes: `npm publish` needs the owner's organization and consent.

  py scripts/npm_packages.py --version 0.2.0 --output DIR \\
      --library <built shared library> --addon <built oa_ipc_node.node>

Versions come from --version alone. The package.json files in source keep
0.0.0, and every @openabstractions dependency of a packed package is rewritten
to the packed version. A tarball missing a file its package.json names is
refused by name. npm pack runs with --ignore-scripts.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from windows_native import NativeDependencyError, validate_portable_windows_dll
from file_boundary import extended_path, owned_temporary_tree
from git_env import source_git_environment

ROOT = Path(__file__).resolve().parent.parent
ADDON_FILE = "oa_ipc_node.node"
# Source declarations for the client-owned component. Each platform still owes
# its own native artifact and receiving; IPC proof does not qualify AppModel.
FACADE_NATIVE = {
    "prefix": "@openabstractions/facade-native-",
    "addon": "oa_appmodel_node.node",
    "libraries": {"win32-x64": "abstraction_facade_appmodel.dll",
                  "linux-x64": "libabstraction_facade_appmodel.so",
                  "darwin-x64": "libabstraction_facade_appmodel.dylib",
                  "darwin-arm64": "libabstraction_facade_appmodel.dylib"},
    "repository": "openabstractions/abstraction-facade",
    "python": "abstraction-facade-native",
    "python_directory": "py-native",
    "javascript": "@openabstractions/facade",
    "javascript_directory": "javascript",
}
# npm's own version grammar, restricted to the releases this project produces.
VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$")
SOURCES = {
    "ipc": "openabstractions-flat/abstraction-identity/javascript",
    "facade": "openabstractions-flat/abstraction-facade/javascript",
    "inference": "openabstractions-flat/abstraction-inference/javascript",
    "asks": "openabstractions-flat/abstraction-asks/javascript",
    "logging": "openabstractions-flat/abstraction-logging/javascript",
    "rights": "openabstractions-flat/abstraction-rights/javascript",
    "router": "openabstractions-flat/abstraction-router/javascript",
    "storage": "openabstractions-flat/abstraction-storage/javascript",
    "config": "openabstractions-flat/abstraction-config/javascript",
    "credentials": "openabstractions-flat/abstraction-credentials/javascript",
    "download": "openabstractions-flat/abstraction-download/javascript",
    "job": "openabstractions-flat/abstraction-job/javascript",
    "model": "openabstractions-flat/abstraction-model/javascript",
    "resource": "openabstractions-flat/abstraction-resource/javascript",
    "provider-engine": "openabstractions-flat/abstraction-provider-kit/javascript",
}


def ships_provider_engine(version):
    match = VERSION.fullmatch(version)
    if not match:
        raise Refused("--version must be MAJOR.MINOR.PATCH with an optional prerelease suffix")
    return tuple(map(int, match.groups()[:3])) >= (0, 9, 0)


def release_sources(version):
    include_engine = ships_provider_engine(version)
    return {name: path for name, path in SOURCES.items() if include_engine or name != 'provider-engine'}


PLATFORM_README = """# OpenAbstractions native IPC client for {identity}

The shared C ABI library and the Node addon `@openabstractions/ipc` loads on
{identity}. It is an optional dependency of that package and has no API of its
own: `@openabstractions/ipc` resolves `{library}` and `{addon}` from here.

The client library is the application's own code. It decides which runtime the
application trusts, and that decision does not come from the installation being
judged, so it ships with the client rather than with the runtime.

This package carries binaries built on {identity} at version {version}. A
platform without hardware qualification has no package.
"""


class Refused(Exception):
    """A condition the caller must fix; printed without a traceback."""


def platform_libraries(ipc):
    """The platform table the connectors resolve against, read from their platform.js."""
    table_file = ipc / "platform.js"
    body = re.search(r"platformLibraries\s*=\s*Object\.freeze\(\{(.*?)\}\)",
                     table_file.read_text(encoding="utf-8"), re.S)
    if body is None:
        raise Refused(f"{table_file} no longer declares platformLibraries")
    table = dict(re.findall(r"'([^']+)'\s*:\s*'([^']+)'", body.group(1)))
    if not table:
        raise Refused(f"{table_file} declares no qualified platform")
    return table


def host_platform():
    """The receiving platform, using Node's architecture on Darwin."""
    if sys.platform == "darwin":
        environment = {key: value for key, value in os.environ.items()
                       if key.upper() not in ("NODE_OPTIONS", "NODE_PATH")}
        try:
            node = subprocess.run(
                ["node", "-p", 'process.platform + "-" + process.arch'],
                env=environment, capture_output=True, text=True, check=True, timeout=15,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise Refused("could not determine the Darwin Node platform") from error
        identity = node.stdout.strip()
        if not re.fullmatch(r"darwin-[a-z0-9]+", identity):
            raise Refused("Node did not report a Darwin platform")
        return identity
    system = {"win32": "win32", "linux": "linux"}.get(sys.platform)
    machine = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64"}
    import platform as host
    return f"{system}-{machine.get(host.machine().lower(), host.machine().lower())}"


def generated_package_names(ipc):
    """The native families assembled here rather than pinned as JS sources."""
    return ({f"@openabstractions/ipc-{identity}" for identity in platform_libraries(ipc)}
            | {FACADE_NATIVE["prefix"] + identity for identity in FACADE_NATIVE["libraries"]})


def read_package(directory):
    return json.loads((directory / "package.json").read_text(encoding="utf-8"))


def package_roster(manifest):
    """Package names pinned by the release source manifest."""
    packages = []
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line.startswith("@openabstractions/"):
            continue
        fields = line.split("\t")
        if len(fields) != 4:
            raise Refused(f"{manifest}: malformed package row: {line}")
        packages.append(fields[0])
    if len(packages) != len(set(packages)):
        raise Refused(f"{manifest}: duplicate JavaScript package row")
    return set(packages)


def validate_package_closure(packages, generated_packages=()):
    """Every OA dependency of a packed package is present in this pack set."""
    names = {data["name"] for data in packages.values()}
    generated = set(generated_packages)
    for data in packages.values():
        for field in ("dependencies", "optionalDependencies", "peerDependencies"):
            for dependency in data.get(field, {}):
                if (dependency.startswith("@openabstractions/")
                        and dependency not in names and dependency not in generated):
                    raise Refused(f"{data['name']} declares {dependency}, which is absent from the packed package set")
    return names


def validate_source_roster(packages, manifest, generated_packages=()):
    """The published source manifest must pin every package the assembler packs."""
    packed = validate_package_closure(packages, generated_packages)
    pinned = package_roster(manifest)
    missing = sorted(packed - pinned)
    extra = sorted(pinned - packed)
    if missing or extra:
        details = []
        if missing:
            details.append("missing rows: " + ", ".join(missing))
        if extra:
            details.append("rows not assembled here: " + ", ".join(extra))
        raise Refused(f"{manifest}: JavaScript source roster mismatch ({'; '.join(details)})")


DEPENDENCY_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies")


def sdk_dependency_closure(root, packages, generated, platform):
    """Reachable OA packages for one platform, seeded by the adopter's lock root."""
    selected = set()
    pending = [root]
    while pending:
        package = pending.pop()
        for field in DEPENDENCY_FIELDS:
            dependencies = package.get(field, {})
            if not isinstance(dependencies, dict) or any(not isinstance(value, str) for value in dependencies.values()):
                raise Refused(f"{package['name']} has invalid {field} in the preview SDK set")
            for name in dependencies:
                if not name.startswith('@openabstractions/'):
                    continue
                if name in generated:
                    if not name.endswith('-' + platform):
                        if field == 'optionalDependencies':
                            continue
                        raise Refused(f"{package['name']} requires {name} on {platform}")
                elif name not in packages:
                    raise Refused(f"{package['name']} declares {name}, which is absent from the preview SDK set")
                elif name not in selected:
                    pending.append(packages[name])
                selected.add(name)
    return selected


def preview_lock_root(checkout, lock_path):
    """Read the selected commit's adopter inputs, even after its worktree was pruned."""
    lock_file = PurePosixPath(lock_path)
    if (lock_file.name != 'package-lock.json' or lock_file.as_posix() != lock_path
            or lock_file.is_absolute() or '..' in lock_file.parts or re.search(r'[:\\]', lock_path)):
        raise Refused('preview npm lock must name a repository-relative package-lock.json')

    def tracked_json(path):
        try:
            environment = dict(source_git_environment(), GIT_NO_REPLACE_OBJECTS='1')
            result = subprocess.run(['git', 'show', 'HEAD:' + path.as_posix()], cwd=checkout, env=environment,
                                    capture_output=True, timeout=15, check=True)
            document = json.loads(result.stdout)
            if not isinstance(document, dict):
                raise ValueError('JSON document must be an object')
            return document
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise Refused(f'cannot read preview npm input {path} from the selected commit') from error

    lock = tracked_json(lock_file)
    manifest = tracked_json(lock_file.with_name('package.json'))
    entries = lock.get('packages')
    root = entries.get('') if isinstance(entries, dict) else None
    if (lock.get('lockfileVersion') != 3 or not isinstance(root, dict)
            or not root.get('name') or not root.get('version')
            or lock.get('name') != root['name'] or lock.get('version') != root['version']
            or any(root.get(field) != manifest.get(field) for field in ('name', 'version', *DEPENDENCY_FIELDS))):
        raise Refused('preview npm lock root differs from its source package manifest')
    return root


def package_plan(args, identity):
    lock_path = args.preview_npm_lock
    if lock_path and (args.npm_manifest or any(getattr(args, name.replace('-', '_')) for name in SOURCES)):
        raise Refused('preview npm lock requires the private checkout and its default npm sources')
    sources = {name: Path(getattr(args, name.replace('-', '_')) or ROOT / path).resolve()
               for name, path in release_sources(args.version).items()}
    for name, path in sources.items():
        if not (path / 'package.json').is_file():
            raise Refused(f'no {name} package at {path}')
    packages = {name: read_package(path) for name, path in sources.items()}
    generated = generated_package_names(sources['ipc'])
    if lock_path:
        by_name = {data['name']: data for data in packages.values()}
        if len(by_name) != len(packages):
            raise Refused('duplicate npm names in preview SDK sources')
        selected = sdk_dependency_closure(preview_lock_root(ROOT, lock_path), by_name, generated, identity)
        sources = {name: path for name, path in sources.items() if packages[name]['name'] in selected}
        packages = {name: packages[name] for name in sources}
        return sources, packages, selected

    manifest = Path(args.npm_manifest).resolve() if args.npm_manifest else next(
        (path for path in (ROOT / 'npm.tsv', ROOT / 'research/org-edits/redist/npm.tsv') if path.is_file()),
        ROOT / 'npm.tsv',
    )
    validate_source_roster(packages, manifest, generated)
    return sources, packages, None


def write_package(directory, data):
    (directory / "package.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")


def repinned(data, version):
    """The same package at one version, with its @openabstractions requirements repinned."""
    data = dict(data)
    data["version"] = version
    for field in ("dependencies", "optionalDependencies", "peerDependencies"):
        if field in data:
            data[field] = {name: (version if name.startswith("@openabstractions/") else requirement)
                           for name, requirement in data[field].items()}
    return data


def assemble_platform(stage, identity, library_file, library, addon, version, license_file, homepage):
    """The platform package directory: its metadata, the two binaries, README and LICENSE."""
    directory = stage / f"ipc-{identity}"
    directory.mkdir(parents=True)
    system, cpu = identity.split("-", 1)
    write_package(directory, {
        "name": f"@openabstractions/ipc-{identity}",
        "version": version,
        "description": f"The OpenAbstractions shared C ABI library and Node addon for {identity}.",
        "license": "Apache-2.0",
        "repository": {"type": "git", "url": "git+https://github.com/openabstractions/abstraction-identity.git",
                       "directory": "javascript"},
        "homepage": homepage,
        "bugs": {"url": "https://github.com/openabstractions/abstraction-identity/issues"},
        "os": [system],
        "cpu": [cpu],
        "files": [library_file, ADDON_FILE, "README.md"],
        "engines": {"node": ">=18"},
    })
    shutil.copyfile(library, directory / library_file)
    shutil.copyfile(addon, directory / ADDON_FILE)
    (directory / "README.md").write_text(
        PLATFORM_README.format(identity=identity, library=library_file, addon=ADDON_FILE, version=version),
        encoding="utf-8", newline="\n")
    shutil.copyfile(license_file, directory / "LICENSE")
    return directory


def facade_posix_machines(data):
    """Inspect only native format/CPU identity, not deployment or ABI portability."""
    if data.startswith(b'\x7fELF'):
        if (len(data) < 64 or data[4:7] != b'\x02\x01\x01'
                or struct.unpack_from('<HH', data, 16) != (3, 62)):
            raise Refused('facade native ELF is not an x64 shared object')
        return {'linux-x64'}
    cpus = {0x01000007: 'darwin-x64', 0x0100000c: 'darwin-arm64'}
    def thin(blob):
        if len(blob) < 32 or blob[:4] != b'\xcf\xfa\xed\xfe':
            raise Refused('facade native Mach-O header differs')
        cpu, _, kind = struct.unpack_from('<III', blob, 4)
        if cpu not in cpus or kind not in (6, 8):
            raise Refused('facade native Mach-O CPU or shared object kind differs')
        return cpus[cpu]
    if data[:4] in (b'\xca\xfe\xba\xbe', b'\xca\xfe\xba\xbf'):
        if len(data) < 8:
            raise Refused('facade native universal header is truncated')
        count = struct.unpack_from('>I', data, 4)[0]
        wide = data[:4] == b'\xca\xfe\xba\xbf'
        entry_size = 32 if wide else 20
        if not 1 <= count <= 2 or 8 + count * entry_size > len(data):
            raise Refused('facade native universal slice inventory differs')
        machines, ranges = set(), []
        for index in range(count):
            entry = 8 + index * entry_size
            cpu = struct.unpack_from('>I', data, entry)[0]
            offset, size = struct.unpack_from('>QQ' if wide else '>II', data, entry + 8)
            if (offset < 8 + count * entry_size or size < 32 or offset + size > len(data)
                    or any(offset < end and start < offset + size for start, end in ranges)):
                raise Refused('facade native universal slice bounds differ')
            machine = thin(data[offset:offset + size])
            if cpus.get(cpu) != machine or machine in machines:
                raise Refused('facade native universal CPU inventory differs')
            machines.add(machine); ranges.append((offset, offset + size))
        return machines
    return {thin(data)}


def assemble_facade_native(stage, identity, library, addon, version, license_file, homepage):
    """One declared AppModel family, with its direct Node entry and C ABI."""
    library_file = FACADE_NATIVE["libraries"].get(identity)
    if library_file is None:
        raise Refused(f"{identity} has no facade native package declaration")
    for path, expected in ((library, library_file), (addon, FACADE_NATIVE["addon"])):
        if path.name != expected or not path.is_file():
            raise Refused(f"facade native input must be the built {expected}")
    if identity.startswith('win32-'):
        try:
            validate_portable_windows_dll(library, identity)
        except NativeDependencyError as exc:
            raise Refused(str(exc)) from exc
    else:
        library_machines = facade_posix_machines(library.read_bytes())
        addon_machines = facade_posix_machines(addon.read_bytes())
        if identity not in library_machines or library_machines != addon_machines:
            raise Refused('facade native library/addon platform identity differs')
    directory = stage / f"facade-native-{identity}"
    directory.mkdir(parents=True)
    addon_file = FACADE_NATIVE["addon"]
    write_package(directory, {
        "name": FACADE_NATIVE["prefix"] + identity,
        "version": version,
        "description": f"The client-owned OpenAbstractions AppModel native binding for {identity}.",
        "license": "Apache-2.0",
        "repository": {"type": "git", "url": "git+https://github.com/openabstractions/abstraction-facade.git",
                       "directory": "javascript"},
        "homepage": homepage,
        "os": [identity.split("-", 1)[0]],
        "cpu": [identity.split("-", 1)[1]],
        "main": "./" + addon_file,
        "exports": {".": "./" + addon_file, "./package.json": "./package.json",
                    "./" + library_file: "./" + library_file},
        "files": [addon_file, library_file, "README.md"],
        "engines": {"node": ">=18"},
    })
    for path in (library, addon):
        shutil.copyfile(path, directory / path.name)
    shutil.copyfile(license_file, directory / "LICENSE")
    (directory / "README.md").write_text(
        f"# OpenAbstractions AppModel native client for {identity}\n\n"
        f"Optional client-owned native files for @openabstractions/facade at {version}.\n"
        "The addon and shared C ABI library use one implementation. Nothing is built or downloaded on installation.\n",
        encoding="utf-8", newline="\n")
    return directory


def stage_source(stage, name, source, version, license_file):
    """One published package, copied out of source at the packed version."""
    directory = stage / name
    shutil.copytree(source, directory, ignore=shutil.ignore_patterns("test", "node_modules", "*.tgz"))
    write_package(directory, repinned(read_package(directory), version))
    shutil.copyfile(license_file, directory / "LICENSE")
    return directory


def required_entries(directory):
    """Every path a tarball must carry: package.json, LICENSE, README and each `files` entry."""
    data = read_package(directory)
    required = ["package.json", "LICENSE"]
    if (directory / "README.md").exists():
        required.append("README.md")
    excluded = set()
    for entry in data.get("files", []):
        unsupported = _unsupported_files_syntax(entry)
        if unsupported:
            raise Refused(f"{data['name']}: package.json files entry {entry} uses {unsupported}, which npm_packages does not expand")
    for entry in data.get("files", []):
        if entry.startswith("!"):
            # npm: a negated entry removes the files it matches from the package.
            excluded.update(_files_entry_matches(directory, entry[1:]))
    for entry in data.get("files", []):
        if entry.startswith("!"):
            continue
        matches = [path for path in _files_entry_matches(directory, entry) if path not in excluded]
        if not matches:
            raise Refused(f"{data['name']}: package.json names {entry}, which the staged package does not have")
        if any(ch in entry for ch in "*?["):
            required.extend(matches)
        else:
            # Keep the actual archive spelling, including literal entries whose
            # case differs. Use the same case policy for directory recognition.
            folders = [path.relative_to(directory).as_posix() + "/"
                       for path in directory.glob(_files_entry_pattern(entry), case_sensitive=False)
                       if path.is_dir()]
            required.extend(sorted(folders) or matches)
    return data["name"], required


def _files_entry_pattern(entry):
    """npm anchors a leading "/" and strips a leading "./" at the package root; a dotfile keeps its name."""
    pattern = entry.strip()
    while pattern.startswith("./") or pattern.startswith("/"):
        pattern = pattern[2:] if pattern.startswith("./") else pattern[1:]
    return pattern.rstrip("/")


_UNSUPPORTED_FILES_SYNTAX = (("{", "a brace pattern"), ("?(", "an extglob"), ("*(", "an extglob"),
                             ("+(", "an extglob"), ("@(", "an extglob"), ("!(", "an extglob"),
                             ("[^", "a negated class"), ("\\", "an escape"))


def _unsupported_files_syntax(entry):
    """The minimatch syntax a files entry uses that _files_entry_matches does not implement, or None."""
    # A leading !(...) is an extglob, rather than an exclusion prefix.
    body = entry[1:] if entry.startswith("!") and not entry.startswith("!(") else entry
    for token, name in _UNSUPPORTED_FILES_SYNTAX:
        if token in body:
            return name
    return None


def _files_entry_matches(directory, entry):
    """Files one package.json `files` entry selects, as npm does: a glob matches files, a directory its contents."""
    pattern = _files_entry_pattern(entry)
    found = set()
    # npm's ignore-walk uses Minimatch nocase:true on every platform.
    for path in directory.glob(pattern, case_sensitive=False):
        if path.is_dir():
            found.update(p.relative_to(directory).as_posix() for p in path.rglob("*") if p.is_file())
        elif path.is_file():
            found.add(path.relative_to(directory).as_posix())
    return sorted(found)


def pack(directory, output, environment=None):
    """npm pack one staged package without lifecycle scripts; returns the tarball path."""
    options = {} if environment is None else {'env':environment}
    result = subprocess.run(["npm", "pack", "--offline", "--json", "--ignore-scripts", "--pack-destination", str(output)],
                            cwd=directory, capture_output=True, text=True,
                            shell=os.name == "nt", **options)
    if result.returncode != 0:
        raise Refused(f"npm pack in {directory}: {result.stderr.strip() or result.stdout.strip()}")
    return output / json.loads(result.stdout)[0]["filename"]


def pack_sources(version, output, root=ROOT, environment=None):
    """npm pack every source package at version into output; [(name, tarball, listing)].

    The platform packages need built binaries and are left out. npm pack runs offline and
    needs no registry login."""
    sources = {name: Path(root) / path for name, path in release_sources(version).items()}
    packages = {name: read_package(path) for name, path in sources.items()}
    manifest = next((path for path in (Path(root) / "npm.tsv", Path(root) / "research/org-edits/redist/npm.tsv")
                     if path.is_file()), Path(root) / "npm.tsv")
    validate_source_roster(packages, manifest, generated_package_names(sources["ipc"]))
    packed = []
    with owned_temporary_tree(prefix='oa-npm-', parent=Path(tempfile.gettempdir())) as temporary:
        for name, source in sources.items():
            directory = stage_source(Path(temporary), name, source, version, Path(root) / "LICENSE")
            package, required = required_entries(directory)
            tarball = pack(directory, Path(output).resolve(), environment)
            packed.append((package, tarball, verify(package, tarball, required)))
    return packed


def contents(tarball):
    with tarfile.open(tarball, "r:gz") as archive:
        return sorted(member.name for member in archive.getmembers() if member.isfile())


def cache_files(cache):
    """Exact regular cache inputs; a linked tree is never copied into receiving."""
    result = {}
    cache = extended_path(cache)
    if not cache.is_dir() or (cache.is_symlink() or cache.is_junction()):
        raise ValueError('dependency cache is absent or linked')
    def refuse(error):
        raise error
    for current, directories, files in os.walk(cache, onerror=refuse):
        for name in directories + files:
            path = Path(current) / name
            if (path.is_symlink() or path.is_junction()):
                raise ValueError('dependency cache contains a link')
        for name in files:
            path = Path(current) / name
            if not path.is_file():
                raise ValueError('dependency cache contains a special file')
            result[path.relative_to(cache).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    if not result:
        raise ValueError('dependency cache is empty')
    return result


def npm_bundled_modules(*, environment):
    """Find the selected npm's bundled modules through its installed CLI."""
    selected = shutil.which('npm', path=environment.get('PATH', os.defpath))
    if not selected:
        raise ValueError('npm is not on the selected PATH')
    launcher = Path(selected).resolve(strict=True)
    cli = (launcher.parent / 'node_modules/npm/bin/npm-cli.js'
           if launcher.name.casefold() == 'npm.cmd' else launcher)
    if (cli.name != 'npm-cli.js' or cli.parent.name != 'bin'
            or cli.parent.parent.name != 'npm' or not cli.is_file()):
        raise ValueError('selected npm has no supported bundled CLI: ' + str(launcher))
    modules = cli.parent.parent / 'node_modules'
    if not modules.is_dir():
        raise ValueError('selected npm has no bundled modules: ' + str(launcher))
    return modules


def test_packed_packages(packed, identity):
    """Install this exact archive set offline, then import its declared APIs."""
    pins = {str(path): digest(path) for _, path, _ in packed}
    ipc_payload = '@openabstractions/ipc-' + identity
    facade_payload = FACADE_NATIVE['prefix'] + identity
    environment = {key: value for key, value in os.environ.items()
                   if key.upper() not in ('NODE_PATH', 'NODE_OPTIONS', 'ABSTRACTION_IPC_NODE',
                       'ABSTRACTION_IPC_LIBRARY', 'ABSTRACTION_IPC_PREFIX', 'BUN_BE_BUN')
                   and not key.upper().startswith('NPM_CONFIG_')}
    with owned_temporary_tree(prefix='oa-npm-import-', parent=Path(tempfile.gettempdir())) as temporary:
        target = Path(temporary).resolve()
        # Node resolves transitive dependencies through every ancestor.  Refuse
        # ambient module directories before allowing any package child to run.
        for parent in target.parents:
            modules = parent / 'node_modules'
            if modules.exists() or modules.is_symlink():
                raise Refused('ambient ancestor node_modules: ' + str(modules))
        archives = target / 'archives'
        archives.mkdir()
        receiving = []
        names = []
        for expected, path, carried in packed:
            copy = archives / path.name
            if copy.exists():
                raise Refused('duplicate packed import filename: ' + path.name)
            shutil.copyfile(path, copy)
            if digest(copy) != pins[str(path)]:
                raise Refused('packed import copy differs from pinned archive: ' + path.name)
            receiving.append((expected, copy, carried))
            with tarfile.open(copy, 'r:gz') as archive:
                data = json.load(archive.extractfile('package/package.json'))
            if data['name'] != expected:
                raise Refused('packed import input name differs')
            if expected in (ipc_payload, facade_payload):
                continue  # Binary payload package: its source-owned IPC loader resolves it.
            exports = data.get('exports')
            if exports is not None and not isinstance(exports, (str, dict)):
                raise Refused(expected + ': invalid public exports')
            if isinstance(exports, dict) and any(key.startswith('.') for key in exports) and '.' not in exports:
                raise Refused(expected + ': no declared public root import')
            names.append(expected)
        if len(names) != len(set(names)):
            raise Refused('duplicate packed import package')
        # The offline receiving child needs only the explicit archive set,
        # never a person's npm configuration, credential helpers or cache.
        for name in ('user.npmrc', 'global.npmrc'):
            (target / name).write_text('', encoding='utf-8')
        home = target / 'home'; home.mkdir()
        environment.update(HOME=str(home), USERPROFILE=str(home),
            npm_config_userconfig=str(target / 'user.npmrc'),
            npm_config_globalconfig=str(target / 'global.npmrc'),
            npm_config_cache=str(target / 'npm-cache'), npm_config_update_notifier='false')
        install = subprocess.run(['npm', 'install', '--offline', '--ignore-scripts', '--no-audit', '--no-fund',
                                  '--no-package-lock', '--prefix', str(target), *(str(path) for _, path, _ in receiving)],
                                 cwd=target, env=environment, capture_output=True, text=True,
                                 shell=os.name == 'nt')
        if install.returncode:
            raise Refused('packed package set does not install offline: ' + (install.stderr.strip() or install.stdout.strip()))
        script = '''import {createRequire} from 'node:module';
import {dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {realpathSync} from 'node:fs';
import {sep} from 'node:path';
const names=JSON.parse(process.argv[1]);
if(process.platform+'-'+process.arch!==process.argv[2]) {
 throw Error('packed receiving Node platform differs');
}
const boundary=realpathSync(process.cwd())+sep+'node_modules'+sep;
const require=createRequire(import.meta.url);
const nativeName='@openabstractions/facade-native-'+process.argv[2];
const nativePath=process.argv[3]==='1'?require.resolve(nativeName):null;
if(nativePath && (!realpathSync(nativePath).startsWith(boundary) || require.cache[nativePath])) throw Error('foreign or preloaded AppModel native payload');
for(const name of names) {
 if(!realpathSync(fileURLToPath(import.meta.resolve(name))).startsWith(boundary)) throw Error('import escaped installed archive target');
 await import(name);
}
if(names.includes('@openabstractions/ipc')) {
 const ipc=await import('@openabstractions/ipc');
 if(dirname(ipc.addonPath())!==dirname(require.resolve('@openabstractions/ipc-'+process.argv[2]+'/package.json'))) throw Error('foreign native payload');
}
if(nativePath) {
 await import('@openabstractions/facade/protocol');
 if(require.cache[nativePath]) throw Error('pure facade import loaded native code');
 const {createAppModel}=await import('@openabstractions/facade/appmodel-core');
 if(require.cache[nativePath]) throw Error('AppModel module import loaded native code eagerly');
 const app=createAppModel({instance:'offline-package-receiving'});
 try {
  if(!require.cache[nativePath] || require(nativeName).abiVersion()!==3) throw Error('AppModel did not load its declared ABI3 package');
  app.kind({name:'item',schema:{type:'object'}});
  const context=app.context({context:'owned-fixture',read:()=>({entities:[],collections:{}})});
  if(!context.ref.epoch || !context.revision) throw Error('native context receiving failed');
  context.close();
 } finally { app.close(); app.dispose(); }
}'''
        has_facade_native = any(name == facade_payload for name, _, _ in packed)
        checked = subprocess.run(['node', '--no-global-search-paths', '--input-type=module', '-e', script,
                                  json.dumps(names), identity, '1' if has_facade_native else '0'],
            cwd=target, env=environment, capture_output=True, text=True)
        if checked.returncode:
            raise Refused('packed public package import failed: ' + (checked.stderr.strip() or checked.stdout.strip()))
        if has_facade_native:
            # Each child has a fresh module cache. Mutate only this disposable
            # installed fixture; the input archives remain immutable below.
            native_directory = target / 'node_modules' / (FACADE_NATIVE['prefix'] + identity)
            facade_manifest = target / 'node_modules/@openabstractions/facade/package.json'
            original_manifest = facade_manifest.read_bytes()
            refusal_script = '''await import('@openabstractions/facade');
await import('@openabstractions/facade/protocol');
const {createAppModel}=await import('@openabstractions/facade/appmodel-core');
try { createAppModel({instance:'owned-refusal-fixture'}); throw Error('accepted unavailable native family'); }
catch(error) { if(!error.message.startsWith('AppModel native component unavailable:')) throw error; }
'''
            def refuse():
                result = subprocess.run(['node', '--no-global-search-paths', '--input-type=module', '-e', refusal_script],
                    cwd=target, env=environment, capture_output=True, text=True)
                if result.returncode:
                    raise Refused('packed native routing refusal failed: ' + (result.stderr.strip() or result.stdout.strip()))
            held = native_directory.with_name(native_directory.name + '.held')
            native_directory.rename(held)
            try:
                refuse()
            finally:
                held.rename(native_directory)
            try:
                for dependencies in ({FACADE_NATIVE['prefix'] + 'win32-arm64': '0.0.0'}, {}):
                    metadata = json.loads(original_manifest)
                    metadata['optionalDependencies'] = dependencies
                    facade_manifest.write_text(json.dumps(metadata), encoding='utf-8')
                    refuse()
            finally:
                facade_manifest.write_bytes(original_manifest)
            native_manifest = native_directory / 'package.json'
            original_native = native_manifest.read_bytes()
            old_abi = native_directory / 'owned-old-abi.cjs'
            try:
                # A test-owned old-ABI module exercises the normal package
                # lookup, without claiming an old native binary was executed.
                old_abi.write_text('module.exports={abiVersion:()=>1,sessionActivation(){},callbackFault(){},defaultBounds(){throw Error("must not read layout")},create(){throw Error("must not create")}};', encoding='utf-8')
                metadata = json.loads(original_native)
                metadata['main'] = './' + old_abi.name
                metadata['exports']['.'] = './' + old_abi.name
                native_manifest.write_text(json.dumps(metadata), encoding='utf-8')
                refuse()
            finally:
                native_manifest.write_bytes(original_native)
                old_abi.unlink()
        if any(digest(copy) != pins[str(path)] for (_, copy, _), (_, path, _) in zip(receiving, packed)):
            raise Refused('packed import copies changed')
    if pins != {str(path): digest(path) for _, path, _ in packed}:
        raise Refused('packed import inputs changed')
    checks = dict.fromkeys(names, 'public-import')
    if '@openabstractions/ipc' in names:
        checks[ipc_payload] = 'ipc-addon-resolved'
    if has_facade_native:
        checks[facade_payload] = 'appmodel-abi2-load'
    for name, path, _ in packed:
        if name in checks:
            print(f'PASS {path.name} sha256={pins[str(path)]} node_platform={identity} '
                  f'npm_package={name} npm_check={checks[name]}')


def verify(name, tarball, required):
    """Refuse a tarball that misses a required file, and return its listing."""
    carried = contents(tarball)
    inside = {path[len("package/"):] for path in carried if path.startswith("package/")}
    for entry in required:
        if entry.endswith("/"):
            if not any(path.startswith(entry) for path in inside):
                raise Refused(f"{name}: {tarball.name} carries nothing under {entry}")
        elif entry not in inside:
            raise Refused(f"{name}: {tarball.name} is missing {entry}")
    return carried


def facade_native_members(archive):
    """The single declared native family, shared by packing and final receiving."""
    members = archive.getmembers()
    names = [item.name for item in members]
    if (len(names) != 5 or len(names) != len(set(names)) or names.count('package/package.json') != 1
            or any(not item.isfile() for item in members)):
        raise Refused("facade native archive member inventory differs")
    data = json.load(archive.extractfile("package/package.json"))
    name = data.get('name') if isinstance(data, dict) else None
    identity = name.removeprefix(FACADE_NATIVE['prefix']) if isinstance(name, str) else ''
    library = FACADE_NATIVE['libraries'].get(identity)
    if library is None:
        raise Refused('facade native archive declaration differs')
    required = {"package.json", "LICENSE", "README.md", FACADE_NATIVE["addon"], library}
    if set(names) != {"package/" + name for name in required}:
        raise Refused('facade native archive member inventory differs')
    if (data.get("name") != FACADE_NATIVE["prefix"] + identity
            or data.get("os") != [identity.split('-', 1)[0]] or data.get("cpu") != [identity.split('-', 1)[1]]
            or data.get("main") != "./" + FACADE_NATIVE["addon"]
            or data.get("exports") != {'.': './' + FACADE_NATIVE['addon'], './package.json': './package.json', './' + library: './' + library}
            or data.get("files") != [FACADE_NATIVE["addon"], library, "README.md"]
            or "scripts" in data):
        raise Refused("facade native archive declaration differs")
    return data, {name: archive.getmember("package/" + name) for name in required}


def verify_facade_native(tarball, directory):
    """The native archive is exactly its staged declaration and byte inputs."""
    data = read_package(directory)
    with tarfile.open(tarball, "r:gz") as archive:
        declared, members = facade_native_members(archive)
        if declared != data:
            raise Refused("facade native archive declaration differs")
        for name, member in members.items():
            if name == "package.json":
                continue
            source = directory / name
            if member.size != source.stat().st_size:
                raise Refused("facade native archive byte count differs: " + name)
            value = hashlib.sha256()
            with archive.extractfile(member) as stream:
                for block in iter(lambda: stream.read(1 << 20), b""):
                    value.update(block)
            if value.hexdigest() != digest(source):
                raise Refused("facade native archive hash differs: " + name)
    return sorted("package/" + name for name in members)


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            value.update(block)
    return value.hexdigest()


def run(args):
    identity = args.platform or host_platform()
    facade_inputs = (getattr(args, "facade_library", None), getattr(args, "facade_addon", None))
    sources, package_data, selected = package_plan(args, identity)
    if any(facade_inputs) and not all(facade_inputs):
        raise Refused("facade native packaging requires both --facade-library and --facade-addon")
    platform_names = {f"@openabstractions/ipc-{identity}"}
    if all(facade_inputs):
        platform_names.add(FACADE_NATIVE["prefix"] + identity)
    expected = {data['name'] for data in package_data.values()} | platform_names
    if selected is not None and selected != expected:
        raise Refused('preview npm lock closure differs from the available native SDK package set')
    table = platform_libraries(sources["ipc"])
    if identity not in table:
        raise Refused(f"{identity} has no qualified platform package; "
                      "the connectors name " + ", ".join(sorted(table)))
    receiving_platform = host_platform() if args.platform else identity
    facade_native = None
    facade_pins = {}
    if all(facade_inputs):
        if identity not in FACADE_NATIVE["libraries"]:
            raise Refused(f"{identity} has no facade native package declaration")
        dependency = FACADE_NATIVE["prefix"] + identity
        if dependency not in package_data["facade"].get("optionalDependencies", {}):
            raise Refused("facade source does not declare its selected native optional dependency")
        facade_native = tuple(Path(value).resolve() for value in facade_inputs)
        for path, filename in zip(facade_native, (FACADE_NATIVE["libraries"][identity], FACADE_NATIVE["addon"])):
            if not path.is_file() or path.name != filename:
                raise Refused("facade native packaging requires the built " + filename)
            facade_pins[path] = (path.stat().st_size, digest(path))
    library, addon = Path(args.library).resolve(), Path(args.addon).resolve()
    for label, path in (("--library", library), ("--addon", addon)):
        if not path.is_file():
            raise Refused(f"{label} must name an existing file: {path}")
    if addon.name != ADDON_FILE:
        raise Refused(f"--addon must be the built {ADDON_FILE}, not {addon.name}")
    if identity.startswith("win32-"):
        try:
            validate_portable_windows_dll(library, identity)
        except NativeDependencyError as exc:
            raise Refused(str(exc)) from exc
    license_file = Path(args.license or ROOT / "LICENSE").resolve()
    if not license_file.is_file():
        raise Refused(f"--license must name an existing file: {license_file}")
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)

    packed = []
    with owned_temporary_tree(prefix='oa-npm-', parent=Path(tempfile.gettempdir())) as temporary:
        stage = Path(temporary)
        homepage = read_package(sources["ipc"])["homepage"]
        staged = [assemble_platform(stage, identity, table[identity], library, addon,
                                    args.version, license_file, homepage)]
        if facade_native:
            staged.append(assemble_facade_native(stage, identity, *facade_native,
                          args.version, license_file, read_package(sources["facade"])["homepage"]))
        staged += [stage_source(stage, name, sources[name], args.version, license_file)
                   for name in sources]
        for directory in staged:
            name, required = required_entries(directory)
            tarball = pack(directory, output)
            packed.append((name, tarball, verify(name, tarball, required)))
            if name.startswith(FACADE_NATIVE["prefix"]):
                verify_facade_native(tarball, directory)

    actual = [name for name, _, _ in packed]
    if len(actual) != len(set(actual)) or set(actual) != expected:
        raise Refused("packed package roster differs from the pinned source packages and selected IPC platform")
    if identity == receiving_platform:
        test_packed_packages(packed, identity)
    else:
        print('packed import not run for incompatible host platform: ' + identity)
    if facade_pins != {path: (path.stat().st_size, digest(path)) for path in facade_pins}:
        raise Refused("facade native producer inputs changed during packing")
    if selected is not None:
        receipt = {'schema': 1, 'version': args.version, 'packages': {
            name: {'file': tarball.name, 'sha256': digest(tarball), 'bytes': tarball.stat().st_size}
            for name, tarball, _ in packed}}
        (output / 'preview-sdk.json').write_text(json.dumps(receipt, sort_keys=True) + '\n', encoding='utf-8')

    for name, tarball, carried in packed:
        print(f"\n{name} {args.version}")
        print(f"  {tarball.name}  {tarball.stat().st_size} bytes  sha256 {digest(tarball)}")
        for path in carried:
            print(f"    {path}")
    print(f"\n{len(packed)} tarballs in {output}. Nothing was published.")
    return 0


def parser():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", metavar="X.Y.Z", help="the version every packed package carries")
    p.add_argument("--output", metavar="DIR", help="directory receiving the tarballs")
    p.add_argument("--library", metavar="PATH", help="the built shared C ABI library for this platform")
    p.add_argument("--addon", metavar="PATH", help=f"the built {ADDON_FILE} for this platform")
    p.add_argument("--facade-library", metavar="PATH", help="the same-source qualified AppModel shared C ABI library")
    p.add_argument("--facade-addon", metavar="PATH", help="the same-source qualified oa_appmodel_node.node; requires --facade-library")
    p.add_argument("--platform", metavar="OS-CPU",
                   help="the platform package to assemble; default: this host")
    p.add_argument('--preview-npm-lock', metavar='REPO-PATH',
                   help='pack the private preview SDK closure of this tracked package-lock.json')
    # A release job builds from separate repository checkouts rather than this
    # tree's layout. One script serves both routes, so it names its sources.
    for name, path in SOURCES.items():
        p.add_argument(f"--{name}", metavar="DIR", help=f"the {name} package directory; default: {path}")
    p.add_argument("--npm-manifest", metavar="FILE",
                   help="the source pin manifest; default: npm.tsv in the release checkout or its private source path")
    p.add_argument("--license", metavar="FILE", help="the licence copied into every package; default: LICENSE")
    return p


def main(argv=None):
    p = parser()
    args = p.parse_args(argv)
    if not (args.version and args.output and args.library and args.addon):
        p.print_help()
        return 0
    return run(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Refused as refusal:
        print(f"REFUSED {refusal}", file=sys.stderr)
        sys.exit(2)
