"""Remove the five adopter directories from a source tree (acceptance A1).

A core release build runs with these paths absent. Each core job of the
candidate workflow calls this right after it checks out a source tree, so
every run proves the core builds without them.

    python3 scripts/remove_adopters.py ROOT [ROOT ...]

A path under them that a core repository publishes, per scripts/split.manifest,
stays: --without-adopters skips the adopter repositories, and the core
repositories publish what they publish. Everything else under the five goes.

A link or junction at one of the five paths is removed as a link; its
target is never entered. A linked root or parent folder is refused, and so
is a Git checkout with uncommitted changes under the five paths; both are
checked for every path before anything is removed.
"""
from __future__ import annotations

import argparse
import os
import pathlib
import stat
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from file_boundary import extended_path, remove_tree

ADOPTER_DIRECTORIES = (
    'adopters/opencode',
    'adopters/comfyui',
    'adopters/comfyui-presentation',
    'adopters/shared-runtime',
    'openabstractions-flat/adopter-comfyui',
)


MANIFEST = 'scripts/split.manifest'


def _inside(path: str, folder: str) -> bool:
    return path == folder or path.startswith(folder + '/')


def published_by_core(root: os.PathLike[str] | str) -> tuple[str, ...]:
    """Source paths under the adopter directories that a core repository publishes.

    An adopter repository is one whose root tree (`tree .`) is an adopter
    directory; every other repository in the manifest is core. A tree without
    a manifest keeps nothing.
    """
    try:
        text = (pathlib.Path(root) / MANIFEST).read_text(encoding='utf-8')
    except FileNotFoundError:
        return ()
    rules, repository = [], ''
    for line in text.splitlines():
        words = line.split()
        if not words or words[0].startswith('>'):
            continue
        if words[0] == 'repo' and len(words) > 1:
            repository = words[1]
        elif words[0] in ('file', 'tree') and len(words) >= 3:
            rules.append((repository, words[1], words[2]))
    adopters = {repo for repo, target, source in rules
                if target == '.' and any(_inside(source, name) for name in ADOPTER_DIRECTORIES)}
    return tuple(sorted({source for repo, _, source in rules if repo not in adopters
                         and any(_inside(source, name) for name in ADOPTER_DIRECTORIES)}))


def strip_paths(kept, children) -> list[str]:
    """The paths to remove: each adopter directory whole, or around a kept path
    its siblings at every level. children(folder) lists a folder's entry names,
    or None when the path is not a folder to enter."""
    paths = []

    def descend(folder):
        if not any(_inside(path, folder) for path in kept):
            paths.append(folder)
            return
        if folder in kept:
            return
        names = children(folder)
        if names is None:
            paths.append(folder)
            return
        for name in sorted(names):
            descend(folder + '/' + name)

    for name in ADOPTER_DIRECTORIES:
        descend(name)
    return paths


def index_pathspecs(root: os.PathLike[str] | str) -> list[str]:
    """Git pathspecs for the tracked files the removal takes: the five
    directories without the paths a core repository publishes."""
    return [*ADOPTER_DIRECTORIES, *(':(exclude)' + path for path in published_by_core(root))]


def _linked(info: os.stat_result) -> bool:
    reparse = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, 'st_file_attributes', 0) & reparse)


def _uncommitted(root: pathlib.Path) -> list[str]:
    """Paths under the five directories that a Git checkout at root has not committed."""
    try:
        result = subprocess.run(['git', '-C', str(root), 'status', '--porcelain', '--untracked-files=all', '--',
                                 *ADOPTER_DIRECTORIES], capture_output=True, text=True)
    except OSError:
        return []
    if result.returncode:
        return []  # not a Git checkout: nothing there can be unmerged work
    return [line[3:] for line in result.stdout.splitlines() if line.strip()]


def remove_adopters(root: os.PathLike[str] | str) -> list[str]:
    """Remove the adopter directories under root, keeping what a core
    repository publishes; return the removed paths."""
    root = pathlib.Path(root)
    if not root.is_dir():
        raise ValueError(f'source root is not a directory: {root}')
    if _linked(os.lstat(extended_path(root))):
        raise ValueError(f'refusing a linked source root: {root}')
    targets = []
    for name in ADOPTER_DIRECTORIES:
        parts = pathlib.PurePosixPath(name).parts
        parent = root
        for part in parts[:-1]:
            parent = parent / part
            if not os.path.lexists(extended_path(parent)):
                break
            if _linked(os.lstat(extended_path(parent))):
                raise ValueError(f'refusing a linked parent folder: {parent}')
        else:
            target = extended_path(root.joinpath(*parts))
            if os.path.lexists(target):
                targets.append((name, target))
    dirty = _uncommitted(root) if targets else []
    if dirty:
        raise ValueError(f'refusing to remove uncommitted adopter work under {root}: ' + ', '.join(dirty[:5]))
    kept = published_by_core(root)

    def children(folder):
        path = extended_path(root.joinpath(*pathlib.PurePosixPath(folder).parts))
        if not os.path.lexists(path):
            return []
        info = os.lstat(path)
        return None if _linked(info) or not stat.S_ISDIR(info.st_mode) else os.listdir(path)

    removed = []
    for name, _ in targets:
        for path in strip_paths(kept, children) if kept else [name]:
            if not _inside(path, name):
                continue
            target = extended_path(root.joinpath(*pathlib.PurePosixPath(path).parts))
            if not os.path.lexists(target):
                continue
            info = os.lstat(target)
            if _linked(info):
                # rmdir removes a directory link or junction without entering it.
                (os.rmdir if os.path.isdir(target) else os.unlink)(target)
            elif stat.S_ISDIR(info.st_mode):
                remove_tree(target)
            else:
                os.unlink(target)
            removed.append(path)
    return removed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Remove the five adopter directories from each source tree.')
    parser.add_argument('roots', nargs='+', metavar='ROOT', help='a checked-out source tree')
    for root in parser.parse_args(argv).roots:
        for name in remove_adopters(root):
            print(f'removed {pathlib.Path(root) / name}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
