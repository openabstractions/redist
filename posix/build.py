import argparse
import gzip
import io
import os
import plistlib
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ARCHES = {"amd64", "arm64"}
KINDS = {"gobuild", "swiftbuild", "copy", "authored", "generated", "license"}
# Apple's own name for each GOARCH value payload.tsv's macOS rows build for.
SWIFT_ARCH = {"amd64": "x86_64", "arm64": "arm64"}
# The selectable parts of the package, the same vocabulary as the Windows
# package's WiX feature ids, lower case (installer/feature_invariants.py):
# service is what the package is for and is always installed; the rest are
# the optional providers of VISION 2026-09-22, each one on or off on its
# own. The value is the Linux default: a provider that only reads is
# installed unless the person says otherwise.
FEATURES = {"service": True, "localstores": True, "modelhost": False, "mcpgateway": False}
OPTIONAL = [f for f in FEATURES if f != "service"]
BASE = "service"
# One component package per feature on macOS, because a distribution choice
# selects a package and cannot select part of one. The base identifier is the
# receipt every earlier version wrote and keeps.
IDENTIFIER = {"service": "com.openabstractions.abstraction",
              "localstores": "com.openabstractions.abstraction.localstores",
              "modelhost": "com.openabstractions.abstraction.modelhost",
              "mcpgateway": "com.openabstractions.abstraction.mcpgateway"}
TITLE = {"localstores": "Local model stores",
         "modelhost": "Model host",
         "mcpgateway": "MCP gateway"}
CHOICE_TEXT = {
    "localstores": "Reads every model store on this machine and reports what each one holds to "
                    "applications that ask the runtime. It writes in no store, which is why it is "
                    "ticked to begin with.",
    "modelhost": "modelhostd, the provider that loads one model file this machine already holds "
                  "with the pinned llama.cpp build that modelhostd engine install stages, and "
                  "serves it through the runtime under a lease. The pinned build is b10825 for "
                  "Windows x64; this system has none yet, so the provider refuses every call. "
                  "Installing it starts nothing until openabstractions models host names the "
                  "model and the engine path.",
    "mcpgateway": "openabstractions-mcp, a local stdio MCP server an assistant starts by its "
                   "absolute path. It holds nothing by being installed.",
}
LEGACY_LINUX_SHARE = ".local/share/abstraction/"
LINUX_SHARE = ".local/share/openabstractions/"


def rows(name):
    out = []
    for line in (HERE / name).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith(">"):
            continue
        out.append([f.strip() for f in line.split("\t") if f.strip()])
    return out[1:]


def sources():
    return {r[0]: (r[1], r[2], r[3]) for r in rows("sources.tsv")}


# This file is two directories below the root in the tree it is written in and
# one below it in the repository it publishes into, so the depth is discovered
# rather than counted.
def nearest_license():
    for d in HERE.parents:
        if (d / "LICENSE").is_file():
            return d / "LICENSE"
    return HERE / "LICENSE"


def release_fact_policy():
    owner = HERE.parent / "scripts/release_facts.py"
    if not owner.is_file():
        owner = HERE.parents[1] / "release/facts.py"
    return runpy.run_path(str(owner))


def payload_rows(platform, canonical_linux):
    for plat, feature, path, kind, source, frm, mode in rows("payload.tsv"):
        if plat not in ("both", platform) and not (canonical_linux and plat == "linux-current"):
            continue
        if canonical_linux and path.startswith(LEGACY_LINUX_SHARE):
            path = LINUX_SHARE + path.removeprefix(LEGACY_LINUX_SHARE)
        yield feature, path, kind, source, frm, mode


def payload(platform, canonical_linux=False):
    out = []
    for feature, path, kind, source, frm, mode in payload_rows(platform, canonical_linux):
        if kind not in KINDS:
            sys.exit(f"FAIL  {path} has kind {kind}, which is not one of {sorted(KINDS)}")
        if feature not in FEATURES:
            sys.exit(f"FAIL  {path} claims feature {feature}, which is not one of {sorted(FEATURES)}")
        out.append((path, kind, source, frm, int(mode, 8)))
    # The core package carries no catalog app or engine (owner 2026-11-28).
    # The roster sits beside the Windows packager: this checkout's installer/
    # or the published windows/.
    for folder in (HERE.parent, HERE.parent / "windows"):
        if (folder / "catalog_components.py").is_file():
            sys.path.insert(0, str(folder))
            from catalog_components import catalog_members
            found = catalog_members([row[0] for row in out])
            if found:
                sys.exit(f"FAIL  the {platform} package carries catalog components, which install from "
                         f"their own installers: {', '.join(found)}")
            break
    else:
        sys.exit("FAIL  catalog_components.py is missing beside the Windows packager")
    return out


def feature_of(platform, canonical_linux=False):
    """Which selectable part of the package installs each file."""
    return {path: feature
            for feature, path, *_ in payload_rows(platform, canonical_linux)}


def pinned(src, want):
    for sid, d in src.items():
        if sid not in want or not (d / ".git").exists():
            continue
        repo, tag, commit = want[sid]
        got = subprocess.run(["git", "-C", str(d), "rev-parse", "HEAD"],
                             capture_output=True, text=True, check=True).stdout.strip()
        if commit == "-":
            print(f"note  {sid} {repo} has never been published; this build takes {got} "
                  f"from the directory it was handed and checks it against nothing")
            continue
        if got != commit:
            sys.exit(f"FAIL  {sid} is checked out at {got}, sources.tsv pins {commit}")
        print(f"ok    {sid} {repo} {tag} {commit}")


def gobuild(pkgdir, dst, goos, goarch):
    dst.parent.mkdir(parents=True, exist_ok=True)
    environment = {**os.environ, "CGO_ENABLED": "1" if goos == "darwin" else "0", "GOOS": goos,
                   "GOARCH": goarch, "GOFLAGS": "-trimpath"}
    if goos == "darwin":
        environment["MACOSX_DEPLOYMENT_TARGET"] = package_minimum_macos()
    subprocess.run(["go", "build", "-ldflags", "-s -w -buildid=", "-o", str(dst), "."],
                   cwd=pkgdir, check=True,
                   # Native macOS clients and receivers require XPC's cgo
                   # owner; retain the pure-Go Linux fallback.
                   env=environment)


def package_minimum_macos():
    """The macOS version the package declares (macos/Info.plist LSMinimumSystemVersion)."""
    with (HERE / "macos/Info.plist").open("rb") as info:
        return plistlib.load(info)["LSMinimumSystemVersion"]


def check_macos_minimum(program):
    """Receive each emitted/prebuilt program's deployment target from Apple's tool."""
    architectures = subprocess.check_output(["lipo", "-archs", str(program)], text=True).split()
    if not architectures or len(set(architectures)) != len(architectures) or not set(architectures) <= set(SWIFT_ARCH.values()):
        sys.exit(f"FAIL  {program} has unsupported Mach-O architectures: {architectures}")
    declared = package_minimum_macos()
    def value(version):
        if not re.fullmatch(r"\d+(?:\.\d+){1,2}", version):
            sys.exit(f"FAIL  {program} has a malformed macOS deployment target")
        return tuple((list(map(int, version.split("."))) + [0, 0])[:3])
    for arch in architectures:
        text = subprocess.check_output(["xcrun", "vtool", "-arch", arch, "-show-build", str(program)], text=True)
        versions = []
        for command in re.split(r"(?m)^Load command \d+\s*$", text):
            if re.search(r"(?m)^\s*cmd LC_BUILD_VERSION\s*$", command):
                platform = re.search(r"(?m)^\s*platform (\S+)\s*$", command)
                version = re.search(r"(?m)^\s*minos (\S+)\s*$", command)
                if not platform or platform.group(1) != "MACOS" or not version:
                    sys.exit(f"FAIL  {program} has no macOS deployment target for {arch}")
                versions.append(version.group(1))
            elif re.search(r"(?m)^\s*cmd LC_VERSION_MIN_MACOSX\s*$", command):
                version = re.search(r"(?m)^\s*version (\S+)\s*$", command)
                if not version:
                    sys.exit(f"FAIL  {program} has no macOS deployment target for {arch}")
                versions.append(version.group(1))
        if len(versions) != 1 or value(versions[0]) > value(declared):
            sys.exit(f"FAIL  {program} {arch} exceeds or lacks declared macOS {declared}: {versions}")


def launcher_minimum_macos(srcfile):
    """The Swift launcher's minimum macOS version: minimum-macos.txt beside its
    source (monitor/macos/minimum-macos.txt in the charter checkout), which
    must equal the package's Info.plist. A source pinned before that file
    existed builds for the package's version, with a note."""
    declared = package_minimum_macos()
    stated = Path(srcfile).parent / "minimum-macos.txt"
    if not stated.is_file():
        print(f"note  {srcfile} has no minimum-macos.txt; the launcher builds for Info.plist's {declared}")
        return declared
    minimum = stated.read_text(encoding="utf-8").strip()
    if minimum != declared:
        sys.exit(f"FAIL  {stated} says macOS {minimum}, macos/Info.plist LSMinimumSystemVersion {declared}")
    return minimum


def swiftbuild(srcfile, dst, goarch, native_source_root=None, native_source_roster=None, native_provenance=None):
    dst.parent.mkdir(parents=True, exist_ok=True)
    arch = SWIFT_ARCH[goarch]
    native_builder = Path(srcfile).parent / "build_launcher.py"
    if native_builder.is_file():
        subprocess.run([sys.executable, str(native_builder), "--source", str(srcfile),
                        "--output", str(dst), "--arch", arch,
                        "--minimum", launcher_minimum_macos(srcfile),
                        "--native-source-root", str(native_source_root),
                        "--native-source-roster", str(native_source_roster),
                        "--native-provenance", str(native_provenance)], check=True)
        return
    subprocess.run(["swiftc", "-O", "-target", f"{arch}-apple-macos{launcher_minimum_macos(srcfile)}",
                    str(srcfile), "-o", str(dst)], check=True)


def bin_asset(prebuilt, path, frm):
    """A copied asset in --bin, under its source name or its installed name.

    The Linux Panel icons share one installed name across their sizes, so
    --bin holds them under their source names (mark-48.png and so on).
    """
    if prebuilt is None:
        return None
    for name in (Path(frm).name, Path(path).name):
        if (prebuilt / name).is_file():
            return prebuilt / name
    return None


def stage(items, src, root, goos, goarch, programs=True, prebuilt=None, license=None, native_sources=(None, None, None)):
    files = []
    for path, kind, source, frm, mode in items:
        dst = root / path
        dst.parent.mkdir(parents=True, exist_ok=True)
        if kind == "gobuild":
            if not programs:
                pass
            elif prebuilt is not None:
                shutil.copyfile(prebuilt / Path(path).name, dst)
            else:
                gobuild(src[source] / frm, dst, goos, goarch)
        elif kind == "swiftbuild":
            if not programs:
                pass
            elif prebuilt is not None:
                shutil.copyfile(prebuilt / Path(path).name, dst)
            else:
                swiftbuild(src[source] / frm, dst, goarch, *native_sources)
        elif kind == "generated":
            dst.write_bytes(b"")
        elif kind == "license":
            dst.write_bytes(license.read_bytes().replace(b"\r\n", b"\n"))
        elif kind == "copy":
            # Native icon containers include PNG signatures with CRLF bytes.
            # A copied source asset must retain its exact bytes.
            asset = bin_asset(prebuilt, path, frm)
            if source != "posix" and asset is not None:
                shutil.copyfile(asset, dst)
            else:
                base = HERE if source == "posix" else src[source]
                shutil.copyfile(base / frm, dst)
        else:
            # Authored files are text, and a build on Windows would
            # otherwise put CRLF into a shell script that a shell then refuses.
            base = HERE if source == "posix" else src[source]
            dst.write_bytes((base / frm).read_bytes().replace(b"\r\n", b"\n"))
        if programs and goos == "darwin" and kind in ("gobuild", "swiftbuild"):
            check_macos_minimum(dst)
        files.append((path, mode))
    return files


def needs(*tools):
    absent = [t for t in tools if shutil.which(t) is None]
    if absent:
        sys.exit(f"FAIL  {', '.join(absent)} not on PATH. A macOS package is built on macOS; "
                 f"this platform is {sys.platform}. UNPROVEN, not skipped.")


def lipo(thin, root, items):
    for path, kind, _, _, _ in items:
        if kind not in ("gobuild", "swiftbuild"):
            continue
        dst = root / path
        dst.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["lipo", "-create", "-output", str(dst),
                        *[str(t / path) for t in thin]], check=True)


def write_features(root, files, owner, canonical_linux):
    """The Linux tarball's record of which feature puts each file there.

    install.sh reads it to install the features the person chose. It is a
    payload file like any other, so it is in the ledger and removed with the
    rest; a file it does not name belongs to the runtime, which install.sh
    always installs.
    """
    lines = ["default %s %s\n" % (f, "on" if FEATURES[f] else "off") for f in FEATURES]
    lines += ["file %s %s\n" % (owner[path], path) for path, _ in sorted(files)]
    share = LINUX_SHARE if canonical_linux else LEGACY_LINUX_SHARE
    with io.open(root / share / "FEATURES", "w", encoding="utf-8", newline="\n") as fh:
        fh.write("".join(lines))


def tarball(root, files, out, top):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        seen = set()
        for path, mode in sorted(files):
            parts = Path(path).parts
            for i in range(1, len(parts)):
                d = "/".join(parts[:i])
                if d in seen:
                    continue
                seen.add(d)
                info = tarfile.TarInfo(f"{top}/payload/{d}")
                info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, 0
                tar.addfile(info)
            data = (root / path).read_bytes()
            info = tarfile.TarInfo(f"{top}/payload/{path}")
            info.size, info.mode, info.mtime = len(data), mode, 0
            tar.addfile(info, io.BytesIO(data))
        script = (HERE / "linux" / "install.sh").read_bytes().replace(b"\r\n", b"\n")
        info = tarfile.TarInfo(f"{top}/install.sh")
        info.size, info.mode, info.mtime = len(script), 0o755, 0
        tar.addfile(info, io.BytesIO(script))
    with open(out, "wb") as f:
        with gzip.GzipFile(fileobj=f, mode="wb", mtime=0) as gz:
            gz.write(buf.getvalue())
    return out


def split_root(root, paths, out):
    """A payload tree holding exactly paths, with their modes, for one package."""
    for path in paths:
        dst = out / path
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / path, dst)
    return out


def choices(version, carried):
    """The choices-outline and pkg-refs for the features this package carries.

    Each optional feature is its own component package, because a distribution
    choice selects a package and cannot select part of one. The optional ones
    are installed before the base package, whose postinstall writes the one
    removal ledger out of the files that are actually there.
    """
    outline, elements, refs = [], [], []
    for feature in carried:
        identifier = IDENTIFIER[feature]
        ref = '\t<pkg-ref id="%s" version="%s" onConclusion="none">%s</pkg-ref>' % (
            identifier, version, component_name(feature))
        if feature == BASE:
            outline.append('\t\t\t<line choice="%s"/>' % identifier)
            elements.append('\t<choice id="%s" visible="false">\n\t\t<pkg-ref id="%s"/>\n\t</choice>'
                            % (identifier, identifier))
        else:
            outline.insert(0, '\t\t\t<line choice="%s"/>' % identifier)
            elements.append(
                '\t<choice id="%s" title="%s" description="%s" start_selected="%s">\n'
                '\t\t<pkg-ref id="%s"/>\n\t</choice>'
                % (identifier, TITLE[feature], CHOICE_TEXT[feature],
                   "true" if FEATURES[feature] else "false", identifier))
        refs.append(ref)
    return "\n".join(outline), "\n".join(elements + refs)


def component_name(feature):
    return "component.pkg" if feature == BASE else "component-%s.pkg" % feature


PANEL_APP = Path(".local/bin/Abstraction Panel.app")
PANEL_IDENTIFIER = "org.openabstractions.panel"
PANEL_BACKEND_IDENTIFIER = "org.openabstractions.panel.backend"
RUNTIME_PROGRAM = Path(".local/bin/openabstractions")
RUNTIME_IDENTIFIER = "org.openabstractions.runtime"


def sign_program(target, identity, keychain, identifier):
    """Use the configured Developer ID and verify the stable code identity."""
    if not identity or identity == "-":
        raise ValueError("program signing requires a Developer ID Application identity")
    options = ["--keychain", str(keychain)] if keychain else []
    subprocess.run(["codesign", "--force", "--timestamp", "--options", "runtime,library",
                    "--identifier", identifier, *options, "--sign", identity, str(target)], check=True)
    subprocess.run(["codesign", "--verify", "--strict", "--verbose=2", str(target)], check=True)
    details = subprocess.run(["codesign", "-dv", "--verbose=4", str(target)],
                             capture_output=True, text=True, check=True).stderr
    if ("Timestamp=" not in details or not hardened_flags(details) or
            "Authority=Developer ID Application:" not in details):
        raise RuntimeError(str(target) + " lacks Developer ID, a secure timestamp, or hardened runtime and library validation")
    if not re.search(r"^Identifier=" + re.escape(identifier) + r"$", details, re.MULTILINE):
        raise RuntimeError(str(target) + " has an unexpected signing identifier")


def sign_runtime(root, identity, keychain=None):
    """Keep the native Keychain creator identity stable across runtime builds."""
    runtime = root / RUNTIME_PROGRAM
    if not runtime.is_file():
        raise ValueError("the runtime program must be assembled before signing")
    sign_program(runtime, identity, keychain, RUNTIME_IDENTIFIER)


def sign_panel_app(root, identity, keychain=None):
    """Sign the assembled nested programs, then seal the outer app bundle."""
    if not identity or identity == "-":
        raise ValueError("whole-app signing requires a Developer ID Application identity")
    app = root / PANEL_APP
    nested = [app / "Contents/MacOS/panel", app / "Contents/MacOS/Abstraction Panel"]
    if not (app / "Contents/Info.plist").is_file() or any(not path.is_file() for path in nested):
        raise ValueError("the complete Panel.app must be assembled before signing")
    with (app / "Contents/Info.plist").open("rb") as info:
        if plistlib.load(info).get("CFBundleIdentifier") != PANEL_IDENTIFIER:
            raise ValueError("Panel.app bundle identifier differs from the signing roster")
    for target, identifier in [(nested[0], PANEL_BACKEND_IDENTIFIER),
                               (nested[1], PANEL_IDENTIFIER), (app, PANEL_IDENTIFIER)]:
        sign_program(target, identity, keychain, identifier)
    subprocess.run(["codesign", "--verify", "--deep", "--strict", "--verbose=2", str(app)], check=True)
    signature = app / "Contents/_CodeSignature/CodeResources"
    if not signature.is_file():
        raise RuntimeError("Panel.app signing produced no CodeResources seal")
    return signature.relative_to(root).as_posix()


def hardened_flags(details):
    """Whether codesign -dv shows hardened runtime and library validation, the
    Program-proof requirement of ruling 2026-12-06 (ID-M6)."""
    flags = re.search(r"^CodeDirectory .*flags=0x[0-9a-f]+\(([^)]*)\)", details, re.MULTILINE)
    return bool(flags) and {"runtime", "library-validation"} <= set(flags.group(1).split(","))


def sign_development_code(target, identifier):
    """Seal owned development code without publisher trust or runtime exceptions."""
    subprocess.run(["codesign", "--force", "--sign", "-", "--options", "runtime,library",
                    "--identifier", identifier, str(target)], check=True)
    subprocess.run(["codesign", "--verify", "--all-architectures", "--strict", "--verbose=2", str(target)], check=True)
    display = subprocess.run(["codesign", "-d", "-r-", "--verbose=4", str(target)],
                             capture_output=True, text=True, check=True)
    details = (display.stdout or "") + (display.stderr or "")
    if ("Signature=adhoc" not in details or re.search(r"^Authority=", details, re.MULTILINE) or
            not re.search(r"^Identifier=" + re.escape(identifier) + r"$", details, re.MULTILINE) or
            not re.search(r"^(?:# )?designated => .+", details, re.MULTILINE)):
        raise RuntimeError(str(target) + " lacks the expected development ad-hoc identity or designated requirement")
    if target.is_file() and not hardened_flags(details):
        raise RuntimeError(str(target) + " lacks hardened runtime or library validation")


def sign_staged_programs(root, items, identity, keychain=None):
    """Sign every staged program outside the runtime and Panel.app with the
    Developer ID identity, under the development roster's identifiers."""
    for path, kind, *_ in items:
        path = Path(path).as_posix()
        if kind != "gobuild" or path == RUNTIME_PROGRAM.as_posix() or path.startswith(PANEL_APP.as_posix() + "/"):
            continue
        target = root / path
        if not target.is_file():
            raise ValueError(path + " must be assembled before signing")
        sign_program(target, identity, keychain, Path(path).name)


def sign_development_programs(root, items):
    """Give every staged macOS program structural validity without publisher trust."""
    app = root / PANEL_APP
    with (app / "Contents/Info.plist").open("rb") as info:
        if plistlib.load(info).get("CFBundleIdentifier") != PANEL_IDENTIFIER:
            raise ValueError("Panel.app bundle identifier differs from the signing roster")
    identifiers = {RUNTIME_PROGRAM.as_posix(): RUNTIME_IDENTIFIER,
                   (PANEL_APP / "Contents/MacOS/panel").as_posix(): PANEL_BACKEND_IDENTIFIER,
                   (PANEL_APP / "Contents/MacOS/Abstraction Panel").as_posix(): PANEL_IDENTIFIER}
    programs = [(root / path, identifiers.get(path, Path(path).name))
                for path, kind, *_ in items if kind in ("gobuild", "swiftbuild")]
    if any(not target.is_file() for target, _ in programs):
        raise ValueError("all development programs must be assembled before signing")
    for target, identifier in [*programs, (app, PANEL_IDENTIFIER)]:
        sign_development_code(target, identifier)
    subprocess.run(["codesign", "--verify", "--deep", "--all-architectures", "--strict", "--verbose=2", str(app)], check=True)
    signature = PANEL_APP / "Contents/_CodeSignature/CodeResources"
    if not (root / signature).is_file():
        raise RuntimeError("Panel.app development signing produced no CodeResources seal")
    return signature.as_posix()


def pkg(root, files, out, version, work, owner):
    scripts = work / "scripts"
    scripts.mkdir(parents=True, exist_ok=True)
    for name in ("preinstall", "postinstall", "lifecycle.sh"):
        # Both package hooks need LF regardless of the source checkout platform.
        raw = (HERE / "macos" / name).read_bytes().replace(b"\r\n", b"\n")
        (scripts / name).write_bytes(raw)
        (scripts / name).chmod(0o755)

    manifest = root / ".local/share/abstraction/FILES"
    # io.open and not Path.write_text: newline= landed on write_text in 3.10, and
    # macOS ships /usr/bin/python3 at 3.9, where this raised TypeError after every
    # expensive step. LF is forced because the bom and the payload are compared.
    # Every file the package can install is named here, including the optional
    # features' — postinstall records the ones that are actually on disk, which
    # is what a person's choice decided.
    with io.open(manifest, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("".join(f"{p}\n" for p, _ in sorted(files)))

    for path, mode in files:
        (root / path).chmod(mode)

    carried = [f for f in FEATURES if any(owner[p] == f for p, _ in files)]
    for feature in carried:
        paths = [p for p, _ in sorted(files) if owner[p] == feature]
        # Every package is built from a tree holding its own files alone, so a
        # feature the person did not choose leaves no file behind.
        tree = split_root(root, paths, work / ("root-%s" % feature))
        command = ["pkgbuild", "--root", str(tree)]
        if feature == BASE:
            command += ["--scripts", str(scripts)]
        subprocess.run(command + ["--identifier", IDENTIFIER[feature],
                                  "--version", version, "--install-location", "/",
                                  "--ownership", "recommended",
                                  str(work / component_name(feature))], check=True)

    res = work / "resources"
    res.mkdir(parents=True, exist_ok=True)
    for name in ("welcome.txt", "conclusion.txt"):
        shutil.copyfile(HERE / "macos" / name, res / name)
    shutil.copyfile(root / ".local/share/abstraction/LICENSE", res / "LICENSE")

    outline, elements = choices(version, carried)
    dist = work / "distribution.xml"
    with io.open(dist, "w", encoding="utf-8", newline="\n") as fh:
        fh.write((HERE / "macos" / "distribution.xml").read_text(encoding="utf-8")
                 .replace("@VERSION@", version)
                 .replace("\t\t\t@OUTLINE@", outline)
                 .replace("\t@CHOICES@", elements))

    subprocess.run(["productbuild", "--distribution", str(dist),
                    "--package-path", str(work), "--resources", str(res), str(out)],
                   check=True)
    return out


def main():
    ap = argparse.ArgumentParser(description="Build a Linux tarball or macOS pkg; macOS development code is ad-hoc signed by default.")
    ap.add_argument("--platform", choices=("linux", "macos"), required=True)
    ap.add_argument("--arch", choices=sorted(ARCHES),
                    help="linux only; macOS builds one universal package")
    ap.add_argument("--version", default="0.0.0")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--src", action="append", default=[], metavar="ID=DIR",
                    help="where the sources.tsv source ID is checked out; "
                         "a source not given here has its rows left out, and "
                         "each one is named")
    ap.add_argument("--bin", type=Path, metavar="DIR",
                    help="take programs and copied source assets from DIR, "
                         "using each installed file's basename, "
                         "for a package assembled out of published module "
                         "versions rather than out of checkouts; on macOS programs "
                         "must already be universal, because lipo is what joins "
                         "two thin builds and this route does not run it")
    ap.add_argument("--native-source-root", type=Path, help="explicit pinned C++ source assembly for a source-built macOS launcher")
    ap.add_argument("--native-source-roster", type=Path, help="existing selected pypi.tsv for the native source assembly")
    ap.add_argument("--native-provenance", type=Path, help="existing selected module-provenance.json for the native source assembly")
    ap.add_argument("--license", type=Path, default=nearest_license(),
                    help="the LICENSE the package installs")
    ap.add_argument("--sign-app-identity", help="macOS Developer ID Application identity for the runtime and complete Panel.app")
    ap.add_argument("--signing-keychain", type=Path, help="keychain containing --sign-app-identity")
    a = ap.parse_args()

    canonical_linux = False
    if a.platform == "linux":
        policy = release_fact_policy()
        linux_packages = policy["linux_packages"](a.version)
        if a.arch not in linux_packages:
            ap.error("Linux release requires --arch " + " or ".join(linux_packages))
        canonical_linux = policy["requires_signed_linux"](a.version)

    if a.sign_app_identity and a.platform != "macos":
        sys.exit("FAIL  --sign-app-identity is only valid for the macOS package")
    if a.signing_keychain and not a.sign_app_identity:
        sys.exit("FAIL  --signing-keychain requires --sign-app-identity")

    want = sources()
    src = {}
    for pair in a.src:
        sid, _, d = pair.partition("=")
        if sid not in want:
            sys.exit(f"FAIL  --src {sid} is not a source in sources.tsv")
        src[sid] = Path(d).resolve()

    if not a.license.is_file():
        sys.exit(f"FAIL  --license {a.license} is not a file, and the package installs one")

    items = payload(a.platform, canonical_linux)
    owner = feature_of(a.platform, canonical_linux)

    def have(kind, path, source, frm):
        if source == "posix" or kind == "license":
            return True
        if kind in ("gobuild", "swiftbuild") and a.bin is not None:
            return (a.bin / Path(path).name).is_file()
        if kind == "copy" and bin_asset(a.bin, path, frm) is not None:
            return True
        return source in src

    # Required service programs and copied assets must all be available.
    # An optional provider's program
    # it cannot obtain takes that feature out of the package instead, and the
    # note says which, the way the Windows build gates a feature away. The
    # Panel's Swift launcher is BASE too: it is bundled whenever it builds,
    # the way the Windows package's Tools feature bundles it, not a choice.
    unbuildable = [p for p, k, s, f, _ in items
                   if k in ("gobuild", "swiftbuild", "copy") and owner[p] == BASE and not have(k, p, s, f)]
    if unbuildable:
        sys.exit(f"FAIL  no --src and no --bin for {', '.join(unbuildable)}; "
                 f"required service payload is missing")
    off = {owner[p]: s for p, k, s, f, _ in items
           if k in ("gobuild", "swiftbuild") and not have(k, p, s, f)}
    for feature, source in sorted(off.items()):
        print(f"note  the {feature} feature is not in this package: no --src {source} and no "
              f"{source} program in --bin, so there is nothing to offer")
    for path, kind, source, frm, _ in items:
        if owner[path] not in off and not have(kind, path, source, frm):
            print(f"note  {path} left out: no --src {source}")
    items = [it for it in items
             if owner[it[0]] not in off and have(it[1], it[0], it[2], it[3])]
    carried = [f for f in FEATURES if any(owner[p] == f for p, *_ in items)]
    pinned(src, want)

    a.out.mkdir(parents=True, exist_ok=True)
    work = a.out / a.platform
    if work.exists():
        shutil.rmtree(work)
    root = work / "root"

    if a.platform == "linux":
        files = stage(items, src, root, "linux", a.arch, prebuilt=a.bin, license=a.license)
        write_features(root, files, owner, canonical_linux)
        name = linux_packages[a.arch]
        out = tarball(root, files, a.out / name, name.removesuffix(".tar.gz"))
    else:
        needs("pkgbuild", "productbuild", "swiftc")
        needs("codesign")
        if a.bin:
            files = stage(items, src, root, "darwin", "arm64",
                          prebuilt=a.bin, license=a.license)
        else:
            needs("lipo")
            thin = []
            for arch in sorted(ARCHES):
                d = work / f"thin-{arch}"
                stage(items, src, d, "darwin", arch, license=a.license,
                      native_sources=(a.native_source_root, a.native_source_roster, a.native_provenance))
                thin.append(d)
            files = stage(items, src, root, "darwin", "arm64",
                          programs=False, license=a.license)
            lipo(thin, root, items)
        for path, mode in files:
            (root / path).chmod(mode)
        if a.sign_app_identity:
            sign_runtime(root, a.sign_app_identity, a.signing_keychain)
            # Every other staged program (inventoryd, modelhostd and the rest)
            # carries the same hardened signature, or its handoff is refused.
            sign_staged_programs(root, items, a.sign_app_identity, a.signing_keychain)
            signature = sign_panel_app(root, a.sign_app_identity, a.signing_keychain)
        else:
            signature = sign_development_programs(root, items)
        files.append((signature, 0o644))
        owner[signature] = BASE
        out = pkg(root, files, a.out / f"abstraction-{a.version}-macos-universal.pkg",
                  a.version, work, owner)

    state = ("runtime and Panel.app SIGNED; package UNSIGNED" if a.sign_app_identity else
             "development ad-hoc programs; package UNSIGNED" if a.platform == "macos" else "UNSIGNED")
    print(f"ok    {out.name} {out.stat().st_size} bytes, {state}")
    listed = ", ".join("%s (%s)" % (f, "on" if FEATURES[f] else "off") for f in carried)
    print(f"ok    features in it: {listed}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
