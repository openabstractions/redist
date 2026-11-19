"""The catalog components no core package carries (CORE-INSTALLER-NO-CATALOG-COMPONENTS).

The core MSI, the Setup bundle, the macOS package and the Linux package carry
the runtime, the Panel and the core services. Every app and engine the Panel's
catalog offers installs from its own installer or a download. catalog_members
names the members of a package that belong to one of them, from
catalog_components.json, which a monitor/internal/setup test keeps equal to
the compiled catalog.

A member is a slash path inside a package. It belongs to a catalog component
when its file name, without the extension, is an engine's provider program;
when it is a declaration file named after an engine's provider; or when one
of its path segments is an app id, alone or followed by '-', '_' or '.'.
"""
import json
from pathlib import PurePosixPath, Path

ROSTER = Path(__file__).resolve().parent / 'catalog_components.json'


def refuse_preview_comfyui_pins(raw):
    """The core preview carries no ComfyUI package pin (Q129)."""
    data = json.loads(raw)
    if any(row['id'] == 'comfyui' for section in ('apps', 'extensions') for row in data.get(section, ())):
        raise ValueError('ComfyUI package pins are excluded from the core preview')


def check_preview_catalogue(panel_source):
    source = Path(panel_source) / 'monitor/internal/setup/adopter_assets.json'
    refuse_preview_comfyui_pins(source.read_bytes())


def roster(path=ROSTER):
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    apps = [app.casefold() for app in data['apps']]
    programs = {row['program'].casefold() for row in data['providers']}
    declarations = {row['name'].casefold() for row in data['providers']}
    if not apps or not programs or not declarations:
        raise ValueError('catalog_components.json names no app or engine')
    return apps, programs, declarations


def catalog_members(members, path=ROSTER):
    """The members that belong to a catalog app or engine, in their order."""
    apps, programs, declarations = roster(path)
    found = []
    for member in members:
        parts = PurePosixPath(str(member).replace('\\', '/').casefold()).parts
        if not parts:
            continue
        name = parts[-1]
        stem = name.removesuffix('.exe')
        if stem in programs:
            found.append(member)
        elif len(parts) > 1 and parts[-2] == 'declarations' and name.removesuffix('.json') in declarations:
            found.append(member)
        elif any(part == app or part.startswith((app + '-', app + '_', app + '.'))
                 for part in parts for app in apps):
            found.append(member)
    return found


def refuse_catalog_members(package, members, path=ROSTER):
    """Raise ValueError naming every catalog member a core package would carry."""
    found = catalog_members(members, path)
    if found:
        raise ValueError(package + ' carries catalog components, which install from their own '
                         'installers: ' + ', '.join(sorted(map(str, found))))
