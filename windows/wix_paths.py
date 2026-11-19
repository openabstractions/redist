"""WiX and its native cabinet builder (smartcab) still use the 260-character MAX_PATH.

A staged input path at or over LIMIT characters fails deep inside WiX with an
unrelated-looking error (WIX0001, smartcab exit 3 / 0x80070003; 0.8.1 F34).
Every WiX caller checks its staged inputs first and refuses with the path.
"""
import os
from pathlib import Path

# 260 is MAX_PATH; WiX and smartcab append cabinet and temporary names, so the
# 20-character margin keeps every derived path below it.
LIMIT = 240


def longest_staged_path(*roots):
    """The longest absolute file or folder path under the given roots, or ''."""
    longest = ''
    for root in roots:
        if root is None:
            continue
        top = os.path.abspath(str(root))
        candidates = [top]
        if os.path.isdir(top):
            for folder, folders, files in os.walk(top):
                candidates.extend(os.path.join(folder, name) for name in folders + files)
        longest = max([longest, *candidates], key=len)
    return longest


def refuse_long_staged_paths(*roots, limit=LIMIT):
    """Raise ValueError naming the longest staged path when it reaches the limit."""
    path = longest_staged_path(*roots)
    if len(path) >= limit:
        shortest_root = min((os.path.abspath(str(r)) for r in roots if r is not None), key=len)
        raise ValueError(f'staged path is {len(path)} characters, over the {limit - 1} WiX can package: {path}; '
                         f'build from a shorter root than {shortest_root}')
