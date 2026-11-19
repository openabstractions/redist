"""Run with python3 installer/posix/test_lifecycle.py; isolated shell/manager fixtures."""
import contextlib
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
# Bounds one fixture script or tool run (sh, gpg). A cold WSL instance ran a warm 0.2 s uninstall
# past 5 s. The manager watchdog sleeps 20 s, so a leaked watchdog holding the
# captured pipes still fails this bound.
SCRIPT_TIMEOUT = 15

PANEL_ICON_SIZES = (48, 128, 256, 512)
FORMER_DEFAULT_HOSTS = {'comfyui': b'{\n  "version": 2,\n  "declaration": {\n    "name": "comfyui",\n    "program": "",\n    "arguments": [],\n    "endpoint": "",\n    "transport": "http@1",\n    "contracts": [],\n    "resources": [\n      "profile:image"\n    ],\n    "activation": "attach",\n    "role": "host",\n    "host": {\n      "base": "http://127.0.0.1:8188",\n      "kind": "comfyui",\n      "hosted": false\n    }\n  },\n  "declared_by": "installation",\n  "declared_unix_ms": 0\n}\n', 'lemonade': b'{\n  "version": 2,\n  "declaration": {\n    "name": "lemonade",\n    "program": "",\n    "arguments": [],\n    "endpoint": "",\n    "transport": "http@1",\n    "contracts": [],\n    "activation": "attach",\n    "role": "host",\n    "host": {\n      "base": "http://127.0.0.1:13305",\n      "kind": "lemonade",\n      "hosted": false\n    }\n  },\n  "declared_by": "installation",\n  "declared_unix_ms": 0\n}\n', 'lmstudio': b'{\n  "version": 2,\n  "declaration": {\n    "name": "lmstudio",\n    "program": "",\n    "arguments": [],\n    "endpoint": "",\n    "transport": "http@1",\n    "contracts": [],\n    "activation": "attach",\n    "role": "host",\n    "host": {\n      "base": "http://127.0.0.1:1234",\n      "kind": "lmstudio",\n      "hosted": false\n    }\n  },\n  "declared_by": "installation",\n  "declared_unix_ms": 0\n}\n', 'ollama': b'{\n  "version": 2,\n  "declaration": {\n    "name": "ollama",\n    "program": "",\n    "arguments": [],\n    "endpoint": "",\n    "transport": "http@1",\n    "contracts": [],\n    "activation": "attach",\n    "role": "host",\n    "host": {\n      "base": "http://127.0.0.1:11434",\n      "kind": "ollama",\n      "hosted": false\n    }\n  },\n  "declared_by": "installation",\n  "declared_unix_ms": 0\n}\n'}

# The fixtures run the shipped POSIX scripts under sh with POSIX tools and a
# ':'-separated PATH. They run on the Linux and macOS runners (gate_select's
# "POSIX installer lifecycle tests"); a Windows run reports them as skipped.
@unittest.skipIf(os.name == "nt", "POSIX installer fixtures run on the Linux and macOS runners")
class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        # Exercises naive shell quoting with characters a script must not
        # trust unescaped.
        self.home = self.root / "user & <home>|back\\slash"
        self.share = self.home / ".local/share/abstraction"
        self.share.mkdir(parents=True)
        self.bin = self.root / "commands"
        self.bin.mkdir()
        # TMPDIR is a fixture directory, so no script under test reads or
        # removes lock files in the host's real temporary directory.
        (self.root/"fixture-tmp").mkdir()
        self.env = dict(os.environ, HOME=str(self.home), PATH=str(self.bin)+":"+os.environ["PATH"], LOG=str(self.root/"calls"),
                        TMPDIR=str(self.root/"fixture-tmp"), USER="fixture-user")
        self.command("id", 'echo "${FIXTURE_UID:-1000}"')
        self.command("uname", 'echo "${KERNEL:-6.8.0-generic}"')
        self.command("stat", 'case "$2" in %Lp) echo 755;; %l) echo 1;; *) echo 1000;; esac')
        # Manager commands are mocked on both native hosts; Python bounds tests.
        # macOS has no bundled GNU timeout. Real Linux timeout is exercised by
        # test_systemd.sh separately.
        self.command("timeout", 'shift; shift; exec "$@"')
        self.command("systemctl", r'''echo "$*" >> "$LOG"
case "$*" in
*show-environment*) [ "${FAIL:-}" != manager ];;
*--property=LoadState*)
    if [ "${EXACT_LINUX_UNITS:-}" = yes ] && [ ! -f "$HOME/.config/systemd/user/$3" ]; then echo not-found
    else echo loaded; fi;;
*--property=FragmentPath*) printf '%s\n' "$HOME/.config/systemd/user/$3";;
*--property=ActiveState*) echo "${ACTIVE:-inactive}";;
*--property=MainPID*) echo 0;;
*--property=Result*) echo "${RESULT:-success}";;
*stop*) [ "${FAIL:-}" != stop ];;
*daemon-reload*) [ "${FAIL:-}" != reload ];;
*is-active*) [ "${FAIL:-}" != active ];;
*) exit 0;;
esac''')
        self.command("launchctl", r'''echo "$*" >> "$LOG"
case "$1" in
manageruid) echo "${MANAGER_UID:-1000}"; [ "${FAIL:-}" != manager_query ];;
managername) echo "${MANAGER_NAME:-Aqua}";;
list)
    [ "${FAIL:-}" != verify ] || exit 5
    if [ "${FAIL:-}" = after ] && [ -f "$LOG.stopped" ]; then exit 5; fi
    [ "${FAIL:-}" != format ] || { echo unexpected; exit 0; }
    printf 'PID\tStatus\tLabel\n'
    linger=no
    if [ "${DELAYED_ABSENCE:-}" = yes ] && [ -f "$LOG.stopped" ]; then
        polls=$(cat "$LOG.after-bootout-polls" 2>/dev/null || echo 0)
        polls=$((polls + 1))
        echo "$polls" > "$LOG.after-bootout-polls"
        [ "$polls" -lt 3 ] && linger=yes
    fi
    if [ "${UNRELATED:-}" = yes ]; then printf '%s\n' '- 0 unrelated label with spaces'; fi
    if [ "${ABSENT:-}" != yes ] && { [ ! -f "$LOG.stopped" ] || [ "${ACTIVE:-}" = active ] || [ "$linger" = yes ]; }; then
        printf -- '- 0 %s\n' "${AGENT_LABEL:-com.openabstractions.runtime}"
    fi;;
bootout) [ "${FAIL:-}" != stop ] || exit 5; touch "$LOG.stopped";;
bootstrap) [ "${FAIL:-}" != bootstrap ] && touch "$LOG.started";;
print) case "$2" in */"${AGENT_LABEL:-com.openabstractions.runtime}") [ "${ACTIVE:-}" = active ] || [ -f "$LOG.started" ];; *) [ "${FAIL:-}" != verify ];; esac;;
*) exit 0;;
esac''')
        # A receipt lives on one volume, recorded in $LOG.receipt. pkgutil with
        # no --volume looks at /, the way the real tool does, and a home-domain
        # receipt is invisible there.
        self.command("pkgutil", r'''vol=/
if [ "$1" = --volume ]; then vol=$2; shift 2; fi
here=absent; [ -f "$LOG.receipt" ] && [ "$(cat "$LOG.receipt")" = "$vol" ] && here=present
payload=absent; [ -e "$PAYLOAD" ] && payload=present
uninstaller=absent; [ -e "$HOME/.local/share/abstraction/uninstall.sh" ] && uninstaller=present
echo "pkgutil $1 volume=$vol receipt=$here payload=$payload uninstaller=$uninstaller" >> "$LOG"
case "$1" in
--pkg-info)
    [ "${FAIL:-}" != receipt_query ] || { echo "pkgutil: internal error" >&2; exit 3; }
    [ "$here" = present ] && { echo "volume: $vol"; exit 0; };;
--forget)
    [ "${FAIL:-}" != forget ] || { echo "pkgutil: forget refused" >&2; exit 7; }
    [ "$here" = present ] && { rm -f "$LOG.receipt"; echo "Forgot package '$2' on '$vol'."; exit 0; };;
*) echo "unexpected pkgutil $*" >&2; exit 64;;
esac
echo "No receipt for '$2' found at '$vol'." >&2
exit 1''')
        (self.root/"calls.receipt").write_text(str(self.home))
        self.mac_helper = (HERE/"macos/lifecycle.sh").read_text().replace('/bin/launchctl', '"'+str(self.bin/"launchctl")+'"')
        (self.share/"lifecycle.sh").write_text(self.mac_helper)
        for name in ("com.openabstractions.runtime-login.plist", "com.openabstractions.panel.plist"):
            (self.share / name).write_bytes((HERE / "macos" / name).read_bytes().replace(b"\r\n", b"\n"))

        self.payload = self.home / ".local/bin/jobd"
        self.env["PAYLOAD"] = str(self.payload)
        self.payload.parent.mkdir(parents=True)
        self.payload.write_text("payload")
        (self.share/"MANIFEST").write_text(str(self.payload)+"\ntimer yes\n")
        self.data = self.home / ".abstraction/jobs"
        self.data.parent.mkdir()
        self.data.write_text("accepted work")

    def command(self, name, body):
        path = self.bin/name
        path.write_text("#!/bin/sh\n"+body+"\n")
        path.chmod(0o755)

    def uninstall(self, platform, **env):
        shutil.copyfile(HERE/platform/"uninstall.sh", self.share/"uninstall.sh")
        if platform == "linux":
            shutil.copyfile(HERE/"linux/lifecycle.sh", self.share/"lifecycle.sh")
        else:
            (self.share/"lifecycle.sh").write_text(self.mac_helper)
        return subprocess.run(["sh", str(self.share/"uninstall.sh")], env=dict(self.env, **env), text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)

    def linux_package(self, name, retired=True, current=False, icon=b"icon"):
        package = self.root / name
        payload = package / "payload"
        share = ".local/share/openabstractions" if current else ".local/share/abstraction"
        programs = [(".local/bin/openabstractions", "#!/bin/sh\nexit 0\n")]
        if current:
            programs.append((".local/bin/Abstraction Panel", "#!/bin/sh\nexit 0\n"))
        else:
            programs.append((".local/bin/jobd", name))
        for rel, text in programs:
            target = payload / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
            target.chmod(0o755)
        if retired and not current:
            (payload / ".local/bin/jobctl").write_text("original retired payload")
        for filename in ("lifecycle.sh", "uninstall.sh"):
            target = payload / share / filename
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(HERE / "linux" / filename, target)
        if current:
            (payload / share / "FEATURES").write_text("default service on\n")
            for rel in (".local/share/applications/com.openabstractions.Panel.desktop",
                        ".config/systemd/user/abstraction-runtime.service"):
                target = payload / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(HERE / "linux" / target.name, target)
            for size in PANEL_ICON_SIZES:
                target = payload / f".local/share/icons/hicolor/{size}x{size}/apps/com.openabstractions.Panel.png"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(icon + b" %d" % size)
        shutil.copyfile(HERE / "linux/install.sh", package / "install.sh")
        return package

    def install_linux(self, package):
        return subprocess.run(["sh", str(package / "install.sh")], env=self.env,
                              text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)

    def use_current_linux_home(self):
        if sys.platform != "linux":
            self.skipTest("the current package uses a Linux directory lock")
        self.home = self.root / "clean & 'quoted' home"
        self.home.mkdir()
        self.share = self.home / ".local/share/abstraction"
        self.env.update(HOME=str(self.home), EXACT_LINUX_UNITS="yes")
        self.env.pop("XDG_DATA_HOME", None)
        return self.home / ".local/share/openabstractions"

    def uninstall_current_linux(self, share):
        return subprocess.run(["sh", str(share / "uninstall.sh")], env=self.env,
                              text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)

    def test_current_linux_install_and_remove_own_only_package_files(self):
        share = self.use_current_linux_home()
        sentinel = share / "runtime-v1/accepted-work"
        sentinel.parent.mkdir(parents=True)
        sentinel.write_text("user's accepted work")
        result = self.install_linux(self.linux_package("current", current=True))
        self.assertEqual(result.returncode, 0, result.stderr)
        desktop = self.home / ".local/share/applications/com.openabstractions.Panel.desktop"
        panel = self.home / ".local/bin/Abstraction Panel"
        read_manifest = share / "MANIFEST"
        for path in (desktop, panel, share / "uninstall.sh"):
            self.assertTrue(path.is_file(), path)
            self.assertIn(str(path), read_manifest.read_text().splitlines())
        self.assertFalse(self.share.exists())
        result = self.install_linux(self.linux_package("current-again", current=True))
        self.assertEqual(result.returncode, 0, result.stderr)
        desktop.write_text("person's changed desktop entry")
        result = self.uninstall_current_linux(share)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(desktop.read_text(), "person's changed desktop entry")
        self.assertFalse(panel.exists())
        self.assertFalse(read_manifest.exists())
        self.assertFalse((share / "uninstall.sh").exists())
        self.assertFalse((self.home / ".config/systemd/user/abstraction-runtime.service").exists())
        self.assertEqual(sentinel.read_text(), "user's accepted work")

    def test_current_linux_panel_icons_follow_the_desktop_entry_through_upgrade_and_removal(self):
        share = self.use_current_linux_home()
        for label, data_home in (("default", None), ("xdg", self.home / "my data")):
            with self.subTest(data_home=label):
                if data_home is None:
                    base = self.home / ".local/share"
                else:
                    data_home.mkdir()
                    self.env["XDG_DATA_HOME"] = str(data_home)
                    base = data_home
                icons = {size: base / f"icons/hicolor/{size}x{size}/apps/com.openabstractions.Panel.png"
                         for size in PANEL_ICON_SIZES}
                desktop = base / "applications/com.openabstractions.Panel.desktop"
                result = self.install_linux(self.linux_package(f"{label}-first", current=True, icon=b"first"))
                self.assertEqual(result.returncode, 0, result.stderr)
                ledger = (share / "MANIFEST").read_text().splitlines()
                self.assertIn("Icon=com.openabstractions.Panel", desktop.read_text().splitlines())
                for size, path in icons.items():
                    self.assertEqual(path.read_bytes(), b"first %d" % size)
                    self.assertIn(str(path), ledger)
                result = self.install_linux(self.linux_package(f"{label}-next", current=True, icon=b"next"))
                self.assertEqual(result.returncode, 0, result.stderr)
                for size, path in icons.items():
                    self.assertEqual(path.read_bytes(), b"next %d" % size)
                result = self.uninstall_current_linux(share)
                self.assertEqual(result.returncode, 0, result.stderr)
                for path in (desktop, *icons.values()):
                    self.assertFalse(path.exists(), path)
                if data_home is None:
                    self.assertFalse((self.home / ".local/share/icons").exists())
                else:
                    self.assertEqual(sorted(p.name for p in data_home.iterdir()), ["applications", "icons"])
                    self.assertEqual(list((data_home / "icons").iterdir()), [])

    def test_current_linux_upgrade_retires_exact_legacy_share_and_keeps_user_files(self):
        share = self.use_current_linux_home()
        old = self.linux_package("predecessor")
        legacy_payload = old / "payload/.local/share/abstraction"
        (legacy_payload / "dev").mkdir()
        (legacy_payload / "dev/USING.txt").write_text("predecessor documentation")
        result = self.install_linux(old)
        self.assertEqual(result.returncode, 0, result.stderr)
        edited = self.share / "dev/USING.txt"
        edited.write_text("personal notes")
        unrelated = self.share / "unrelated"
        unrelated.write_text("my file")
        result = self.install_linux(self.linux_package("current", current=True))
        self.assertEqual(result.returncode, 0, result.stderr)
        for path in (self.share / "lifecycle.sh", self.share / "uninstall.sh", self.share / "MANIFEST",
                     self.home / ".local/bin/jobd", self.home / ".local/bin/jobctl"):
            self.assertFalse(path.exists(), path)
        self.assertIn(str(edited), (share / "MANIFEST").read_text())
        result = self.uninstall_current_linux(share)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(edited.read_text(), "personal notes")
        self.assertEqual(unrelated.read_text(), "my file")
        self.assertFalse(share.exists())

    def test_current_linux_install_refuses_an_unowned_desktop_entry(self):
        share = self.use_current_linux_home()
        desktop = self.home / ".local/share/applications/com.openabstractions.Panel.desktop"
        desktop.parent.mkdir(parents=True)
        desktop.write_text("unrelated launcher")
        result = self.install_linux(self.linux_package("current", current=True))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no package receipt", result.stderr)
        self.assertEqual(desktop.read_text(), "unrelated launcher")
        self.assertFalse(share.exists())
        self.assertFalse((self.root / "calls").exists())

    def test_current_linux_uninstall_refuses_a_state_path_in_the_ledger(self):
        share = self.use_current_linux_home()
        result = self.install_linux(self.linux_package("current", current=True))
        self.assertEqual(result.returncode, 0, result.stderr)
        sentinel = share / "runtime-v1/accepted-work"
        sentinel.parent.mkdir()
        sentinel.write_text("user's accepted work")
        with (share / "MANIFEST").open("a") as manifest:
            manifest.write(str(sentinel) + "\n")
        result = self.uninstall_current_linux(share)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsafe installation path", result.stderr)
        self.assertEqual(sentinel.read_text(), "user's accepted work")
        self.assertTrue((self.home / ".local/bin/openabstractions").is_file())

    def test_current_linux_failed_replacement_restores_the_legacy_installation(self):
        share = self.use_current_linux_home()
        result = self.install_linux(self.linux_package("predecessor"))
        self.assertEqual(result.returncode, 0, result.stderr)
        old = {path: path.read_bytes() for path in (self.share / "MANIFEST", self.share / "lifecycle.sh",
               self.share / "uninstall.sh", self.home / ".local/bin/jobd", self.home / ".local/bin/openabstractions")}
        self.command("mv", '''case "${3:-}" in */new/.local/share/applications/*) exit 1;; esac
exec /bin/mv "$@"''')
        result = self.install_linux(self.linux_package("current", current=True))
        self.assertNotEqual(result.returncode, 0)
        for path, contents in old.items():
            self.assertEqual(path.read_bytes(), contents, path)
        self.assertFalse((share / "MANIFEST").exists())
        self.assertFalse((self.home / ".local/bin/Abstraction Panel").exists())

    def test_current_linux_install_and_uninstall_share_one_kernel_claim(self):
        import fcntl

        share = self.use_current_linux_home()
        package = self.linux_package("current", current=True)
        result = self.install_linux(package)
        self.assertEqual(result.returncode, 0, result.stderr)
        old = (share / "MANIFEST").read_bytes()
        log = (self.root / "calls").read_bytes()
        fd = os.open(self.home, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            for operation in (lambda: self.install_linux(package), lambda: self.uninstall_current_linux(share)):
                result = operation()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("cannot claim the user package directory", result.stderr)
                self.assertEqual((share / "MANIFEST").read_bytes(), old)
                self.assertEqual((self.root / "calls").read_bytes(), log)
        finally:
            os.close(fd)
        result = self.uninstall_current_linux(share)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_current_linux_uninstall_refuses_root_before_sourcing_the_helper(self):
        share = self.use_current_linux_home()
        result = self.install_linux(self.linux_package("current", current=True))
        self.assertEqual(result.returncode, 0, result.stderr)
        with (share / "lifecycle.sh").open("a") as helper:
            helper.write('printf sourced > "$HOME/fixture-sourced"\n')
        log = (self.root / "calls").read_bytes()
        self.env["FIXTURE_UID"] = "0"
        result = self.uninstall_current_linux(share)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("as the installing user", result.stderr)
        self.assertFalse((self.home / "fixture-sourced").exists())
        self.assertTrue((share / "MANIFEST").exists())
        self.assertEqual((self.root / "calls").read_bytes(), log)

    def test_current_linux_retry_keeps_installed_desktop_location_after_reload_failure(self):
        share = self.use_current_linux_home()
        old = self.linux_package("predecessor")
        result = self.install_linux(old)
        self.assertEqual(result.returncode, 0, result.stderr)
        first_data = self.home / "first & data"
        next_data = self.home / "next data"
        desktop_rel = "applications/com.openabstractions.Panel.desktop"
        desktop = first_data / desktop_rel
        desktop.parent.mkdir(parents=True)
        self.env.update(XDG_DATA_HOME=str(first_data), FAIL="reload")
        package = self.linux_package("current", current=True)
        result = self.install_linux(package)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(desktop.exists())
        self.assertIn(f"desktop {desktop}", (share / "MANIFEST").read_text().splitlines())
        self.assertFalse((self.share / "MANIFEST").exists())
        self.env.update(XDG_DATA_HOME=str(next_data), FAIL="")
        result = self.install_linux(package)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(desktop.exists())
        foreign = next_data / desktop_rel
        foreign.parent.mkdir(parents=True)
        foreign.write_text("unrelated new data home entry")
        result = self.uninstall_current_linux(share)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(desktop.exists())
        self.assertEqual(list(desktop.parent.iterdir()), [])
        self.assertEqual(sorted(first_data.iterdir()), [desktop.parent, first_data / "icons"])
        self.assertEqual(list((first_data / "icons").iterdir()), [])
        self.assertEqual(foreign.read_text(), "unrelated new data home entry")

    def test_current_linux_refuses_an_external_or_linked_data_home_before_install(self):
        share = self.use_current_linux_home()
        external = self.root / "external XDG_DATA_HOME"
        external.mkdir()
        linked = self.home / "linked XDG_DATA_HOME"
        linked.symlink_to(external, target_is_directory=True)
        package = self.linux_package("current", current=True)
        for data_home in (external, linked):
            self.env["XDG_DATA_HOME"] = str(data_home)
            result = self.install_linux(package)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("canonical directory inside the user home", result.stderr)
            self.assertFalse(share.exists())
            self.assertFalse((self.root / "calls").exists())
            self.assertEqual(list(external.iterdir()), [])

    def test_linux_upgrade_retired_payload_is_removed_but_user_change_survives(self):
        for modified in (False, True):
            with self.subTest(modified=modified):
                first = self.install_linux(self.linux_package("first" + str(modified)))
                self.assertEqual(first.returncode, 0, first.stderr)
                retired = self.home / ".local/bin/jobctl"
                second = self.install_linux(self.linux_package("second" + str(modified), retired=False))
                self.assertEqual(second.returncode, 0, second.stderr)
                if modified:
                    retired.write_text("user changed retired tool")
                result = self.uninstall("linux")
                self.assertEqual(result.returncode, 0, result.stderr)
                if modified:
                    self.assertEqual(retired.read_text(), "user changed retired tool")
                    self.assertIn("preserv", result.stderr)
                else:
                    self.assertFalse(retired.exists())
                self.assertEqual(self.data.read_text(), "accepted work")
                self.share.mkdir(parents=True, exist_ok=True)

    def test_linux_upgrade_retires_only_owned_unchanged_default_hosts(self):
        for crlf in (False, True):
            with self.subTest(crlf=crlf):
                first = self.linux_package("default-first" + str(crlf), retired=False)
                for name in ("comfyui", "lemonade", "ollama"):
                    target = first / "payload/.local/bin/declarations" / (name + ".json")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    raw = FORMER_DEFAULT_HOSTS[name]
                    target.write_bytes(raw.replace(b"\n", b"\r\n") if crlf else raw)
                result = self.install_linux(first)
                self.assertEqual(result.returncode, 0, result.stderr)
                declarations = self.home / ".local/bin/declarations"
                custom = declarations / "ollama.json"
                custom.write_text('{"operator": "saved offline endpoint"}')
                unowned = declarations / "lmstudio.json"
                unowned.write_bytes(FORMER_DEFAULT_HOSTS["lmstudio"])
                result = self.install_linux(self.linux_package("default-next" + str(crlf), retired=False))
                self.assertEqual(result.returncode, 0, result.stderr)
                for name in ("comfyui", "lemonade"):
                    self.assertFalse((declarations / (name + ".json")).exists())
                self.assertEqual(custom.read_text(), '{"operator": "saved offline endpoint"}')
                self.assertEqual(unowned.read_bytes(), FORMER_DEFAULT_HOSTS["lmstudio"])

    def test_linux_default_host_retirement_rolls_back_after_payload_failure(self):
        first = self.linux_package("default-rollback-first", retired=False)
        target = first / "payload/.local/bin/declarations/lemonade.json"
        target.parent.mkdir(parents=True)
        target.write_bytes(FORMER_DEFAULT_HOSTS["lemonade"])
        result = self.install_linux(first)
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = (self.share / "MANIFEST").read_bytes()
        self.command("mv", 'case "$*" in *new/.local/bin/openabstractions*) exit 7;; esac; exec /bin/mv "$@"')
        result = self.install_linux(self.linux_package("default-rollback-next", retired=False))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.home / ".local/bin/declarations/lemonade.json").read_bytes(), FORMER_DEFAULT_HOSTS["lemonade"])
        self.assertEqual((self.share / "MANIFEST").read_bytes(), manifest)

    def test_linux_unhashed_legacy_retirement_preserves_file(self):
        retired = self.home / ".local/bin/jobctl"
        retired.write_text("old file with no baseline")
        with (self.share / "MANIFEST").open("a") as ledger:
            ledger.write(str(retired) + "\n")
        result = self.install_linux(self.linux_package("legacy-retirement", retired=False))
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.uninstall("linux")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(retired.read_text(), "old file with no baseline")
        self.assertIn("no original hash", result.stderr)

    def test_linux_unsafe_manifest_entries_refuse_whole_operation(self):
        outside = self.root / "outside"
        outside.mkdir()
        victim = outside / "victim"
        victim.write_text("user bytes")
        link = self.share / "redirect"
        link.symlink_to(outside, target_is_directory=True)
        for bad in (str(link / "victim"), str(self.share / ".." / "victim"),
                    "retired badhash " + str(self.payload),
                    "sha256 " + "a" * 64 + " " + str(victim)):
            with self.subTest(bad=bad):
                manifest = self.share / "MANIFEST"
                manifest.write_text(str(self.payload) + "\n" + bad + "\ntimer yes\n")
                before = manifest.read_bytes()
                result = self.uninstall("linux")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.payload.read_text(), "payload")
                self.assertEqual(victim.read_text(), "user bytes")
                self.assertEqual(manifest.read_bytes(), before)

    def test_linux_copy_failure_preserves_predecessor_ledger_and_payload(self):
        previous = (self.share / "MANIFEST").read_bytes()
        package = self.linux_package("copy-failure")
        self.command("cp", 'for last do :; done; case "$last" in *jobctl) exit 7;; esac; exec /bin/cp "$@"')
        result = self.install_linux(package)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.share / "MANIFEST").read_bytes(), previous)
        self.assertEqual(self.payload.read_text(), "payload")
        self.assertEqual(self.data.read_text(), "accepted work")

    def test_linux_checksum_failure_preserves_predecessor(self):
        previous = (self.share / "MANIFEST").read_bytes()
        package = self.linux_package("checksum-failure")
        for body in ('printf "%064d  -\\n" 0; exit 7', 'echo malformed; exit 0'):
            with self.subTest(body=body):
                self.command("sha256sum", body)
                result = self.install_linux(package)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((self.share / "MANIFEST").read_bytes(), previous)
                self.assertEqual(self.payload.read_text(), "payload")
                self.assertFalse((self.home / ".local/bin/jobctl").exists())
                self.assertEqual(self.data.read_text(), "accepted work")

    def test_linux_replacement_failure_rolls_back_files_and_ledger(self):
        previous = (self.share / "MANIFEST").read_bytes()
        package = self.linux_package("replacement-failure")
        self.command("mv", 'for last do :; done; case "$last" in "$HOME/.local/bin/openabstractions") exit 7;; esac; exec /bin/mv "$@"')
        result = self.install_linux(package)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.share / "MANIFEST").read_bytes(), previous)
        self.assertEqual(self.payload.read_text(), "payload")
        self.assertFalse((self.home / ".local/bin/jobctl").exists())

    def test_linux_manifest_escape_refuses_before_any_removal_or_replacement(self):
        outside = self.root / "outside-data"
        outside.write_text("unrelated")
        manifest = self.share / "MANIFEST"
        manifest.write_text(str(self.payload) + "\n" + str(outside) + "\ntimer yes\n")
        previous = manifest.read_bytes()
        result = self.uninstall("linux")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(outside.read_text(), "unrelated")
        self.assertEqual(self.payload.read_text(), "payload")
        self.assertEqual(manifest.read_bytes(), previous)
        result = self.install_linux(self.linux_package("escaped-ledger"))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(manifest.read_bytes(), previous)
        self.assertEqual(self.payload.read_text(), "payload")

    def test_linux_stops_trigger_before_workers_and_preserves_data(self):
        result = self.uninstall("linux")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = (self.root/"calls").read_text()
        self.assertLess(calls.index("stop abstraction-jobd.timer"), calls.index("stop abstraction-jobd.service"))
        self.assertLess(calls.index("stop abstraction-jobd.service"), calls.index("stop abstraction-runtime.service"))
        self.assertFalse(self.payload.exists())
        self.assertEqual(self.data.read_text(), "accepted work")

    def test_linux_failed_stop_or_unavailable_manager_retains_payload(self):
        for failure in ["stop", "manager"]:
            with self.subTest(failure=failure):
                (self.root/"calls.stopped").unlink(missing_ok=True)
                self.payload.parent.mkdir(parents=True, exist_ok=True)
                self.payload.write_text("payload")
                (self.share/"MANIFEST").write_text(str(self.payload)+"\ntimer yes\n")
                result = self.uninstall("linux", FAIL=failure)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(self.payload.exists())
                self.assertTrue((self.share/"MANIFEST").exists())

    def test_linux_unverified_active_state_retains_payload(self):
        result = self.uninstall("linux", ACTIVE="active")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.payload.exists())

    def test_linux_forced_result_is_reported(self):
        result = self.uninstall("linux", RESULT="timeout")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("graceful completion not established", result.stderr)

    def test_macos_failed_bootout_or_remaining_registration_retains_payload(self):
        for env in [{"FAIL": "stop"}, {"ACTIVE": "active"}, {"FAIL": "verify"}, {"FAIL": "format"}, {"FAIL": "manager_query"}, {"FAIL": "after"}, {"MANAGER_NAME": "Background"}, {"MANAGER_UID": "0"}]:
            with self.subTest(env=env):
                (self.root/"calls.stopped").unlink(missing_ok=True)
                self.payload.parent.mkdir(parents=True, exist_ok=True)
                self.payload.write_text("payload")
                (self.share/"MANIFEST").write_text(str(self.payload)+"\ntimer yes\n")
                result = self.uninstall("macos", **env)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(self.payload.exists())

    def test_macos_verified_bootout_preserves_data(self):
        result = self.uninstall("macos")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.payload.exists())
        self.assertTrue(self.data.exists())
        self.assertIn("graceful exit is not independently established", result.stdout)

    def test_macos_panel_bootout_waits_for_delayed_absence(self):
        result = self.uninstall("macos", AGENT_LABEL="com.openabstractions.panel", DELAYED_ABSENCE="yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertGreaterEqual(int((self.root / "calls.after-bootout-polls").read_text()), 3)
        calls = (self.root / "calls").read_text().splitlines()
        self.assertIn("bootout gui/1000/com.openabstractions.panel", calls)
        self.assertLess(calls.index("bootout gui/1000/com.openabstractions.panel"),
                        next(i for i, call in enumerate(calls) if call.startswith("pkgutil --forget")))
        self.assertFalse(self.payload.exists())

    def test_macos_panel_bootout_timeout_retains_payload_and_receipt(self):
        result = self.uninstall("macos", AGENT_LABEL="com.openabstractions.panel", ACTIVE="active")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("registration state is present for com.openabstractions.panel", result.stderr)
        self.assertTrue(self.payload.exists())
        self.assertTrue((self.root / "calls.receipt").exists())
        self.assertNotIn("pkgutil --forget", (self.root / "calls").read_text())

    def assert_notice(self, text):
        for line in ("retained user data", "~/.abstraction", "~/Library/Application Support/abstraction",
                     "~/Library/Application Support/openabstractions/runtime-v1", "~/Library/Caches/openabstractions"):
            self.assertIn(line, text)

    def test_macos_home_receipt_is_forgotten_before_payload_and_uninstaller_goes_last(self):
        result = self.uninstall("macos")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = (self.root/"calls").read_text().splitlines()
        forget = [c for c in calls if c.startswith("pkgutil --forget")]
        self.assertEqual(forget, ["pkgutil --forget volume=%s receipt=present payload=present uninstaller=present" % self.home])
        self.assertLess(calls.index("bootout gui/1000/com.openabstractions.runtime"), calls.index(forget[0]))
        self.assertFalse((self.root/"calls.receipt").exists())
        for gone in (self.payload, self.share/"MANIFEST", self.share/"uninstall.sh", self.share/"lifecycle.sh", self.share):
            self.assertFalse(gone.exists(), gone)
        self.assertEqual(self.data.read_text(), "accepted work")
        self.assertIn("package receipt com.openabstractions.abstraction forgotten on " + str(self.home), result.stdout)
        self.assert_notice(result.stdout)

    def test_macos_system_domain_receipt_falls_back_to_root_volume(self):
        (self.root/"calls.receipt").write_text("/")
        result = self.uninstall("macos")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = (self.root/"calls").read_text()
        self.assertIn("pkgutil --forget volume=/ receipt=present payload=present", calls)
        self.assertNotIn("pkgutil --forget volume=" + str(self.home), calls)
        self.assertFalse((self.root/"calls.receipt").exists())

    def test_macos_absent_receipt_allows_a_rerun_to_finish(self):
        (self.root/"calls.receipt").unlink()
        result = self.uninstall("macos")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("no package receipt present", result.stdout)
        self.assertNotIn("pkgutil --forget", (self.root/"calls").read_text())
        self.assertFalse(self.payload.exists())
        self.assertFalse((self.share/"MANIFEST").exists())

    def test_macos_receipt_failure_retains_payload_and_prints_recovery_and_notice(self):
        for failure in ("forget", "receipt_query"):
            with self.subTest(failure=failure):
                result = self.uninstall("macos", FAIL=failure)
                self.assertNotEqual(result.returncode, 0)
                for kept in (self.payload, self.share/"MANIFEST", self.share/"uninstall.sh", self.share/"lifecycle.sh"):
                    self.assertTrue(kept.exists(), kept)
                self.assertTrue((self.root/"calls.receipt").exists())
                self.assertIn("recovery", result.stderr)
                self.assertIn("/bin/sh '%s'" % (self.share/"uninstall.sh"), result.stderr)
                if failure == "forget":
                    self.assertIn("pkgutil --volume '%s' --forget com.openabstractions.abstraction" % self.home, result.stderr)
                self.assert_notice(result.stderr)
        # The printed recovery is runnable: the uninstaller is still in place.
        result = subprocess.run(["/bin/sh", str(self.share/"uninstall.sh")], env=self.env, text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.payload.exists())
        self.assertFalse((self.root/"calls.receipt").exists())

    def test_macos_every_refusal_prints_recovery_and_notice(self):
        for env in [{"FAIL": "stop"}, {"MANAGER_NAME": "Background"}, {"ACTIVE": "active"}]:
            with self.subTest(env=env):
                (self.root/"calls.stopped").unlink(missing_ok=True)
                result = self.uninstall("macos", **env)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("recovery", result.stderr)
                self.assertIn("/bin/sh '%s'" % (self.share/"uninstall.sh"), result.stderr)
                self.assert_notice(result.stderr)
        (self.share/"MANIFEST").unlink()
        result = self.uninstall("macos")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("for r in com.openabstractions.abstraction com.openabstractions.abstraction.localstores "
                      "com.openabstractions.abstraction.modelhost com.openabstractions.abstraction.mcpgateway", result.stderr)
        self.assertIn("pkgutil --volume '%s' --forget $r" % self.home, result.stderr)
        self.assert_notice(result.stderr)

    def test_macos_file_removal_failure_keeps_uninstaller_for_retry(self):
        stuck = self.home/".local/bin/stuck"
        stuck.write_text("x")
        with (self.share/"MANIFEST").open("a") as ledger:
            ledger.write(str(stuck) + "\n" + str(self.share/"uninstall.sh") + "\n" + str(self.share/"lifecycle.sh") + "\n")
        self.command("rm", 'for last do :; done; case "$last" in */stuck) exit 1;; esac; exec /bin/rm "$@"')
        result = self.uninstall("macos")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.payload.exists())
        self.assertTrue((self.share/"uninstall.sh").exists())
        self.assertTrue((self.share/"MANIFEST").exists())
        self.assertIn("could not remove " + str(stuck), result.stderr)
        self.assert_notice(result.stderr)
        (self.bin/"rm").unlink()
        result = subprocess.run(["/bin/sh", str(self.share/"uninstall.sh")], env=self.env, text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(stuck.exists())
        self.assertFalse(self.share.exists())

    def test_macos_removes_runtime_locks_whose_sockets_are_gone(self):
        tmp = self.root/"tmpdir"
        tmp.mkdir()
        gone = tmp/"openabstractions-runtime-tester.sock.lock"
        live_sock = tmp/"openabstractions-config-tester.sock"
        live_lock = tmp/"openabstractions-config-tester.sock.lock"
        other_user = tmp/"openabstractions-runtime-someone.sock.lock"
        unrelated = tmp/"unrelated.sock.lock"
        for f in (gone, live_sock, live_lock, other_user, unrelated):
            f.write_text("")
        result = self.uninstall("macos", TMPDIR=str(tmp) + "/", USER="tester")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(gone.exists())
        for kept in (live_sock, live_lock, other_user, unrelated):
            self.assertTrue(kept.exists(), kept)
        self.assertIn(str(live_sock) + " and its .lock", result.stdout)
        self.assert_notice(result.stdout)

    def test_macos_negative_control_pre_fix_uninstaller_fails_the_receipt_stub(self):
        shutil.copyfile(HERE/"test_fixture_macos_uninstall_114eb78e.sh", self.share/"uninstall.sh")
        (self.share/"lifecycle.sh").write_text(self.mac_helper)
        # The installed MANIFEST lists the uninstaller itself, as on the Mac.
        with (self.share/"MANIFEST").open("a") as ledger:
            ledger.write(str(self.share/"uninstall.sh") + "\n")
        result = subprocess.run(["sh", str(self.share/"uninstall.sh")], env=self.env, text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No receipt for 'com.openabstractions.abstraction' found at '/'", result.stderr)
        self.assertTrue((self.root/"calls.receipt").exists())
        self.assertTrue((self.share/"MANIFEST").exists())
        self.assertFalse((self.share/"uninstall.sh").exists())
        self.assertNotIn("retained user data", result.stdout + result.stderr)

    def test_macos_already_absent_agent_can_be_removed_without_bootout(self):
        result = self.uninstall("macos", ABSENT="yes", FAIL="stop", UNRELATED="yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.payload.exists())
        self.assertNotIn("bootout", (self.root/"calls").read_text())
        self.assertTrue(self.data.exists())

    def test_macos_empty_enumeration_after_failed_registration_allows_removal(self):
        result = self.uninstall("macos", ABSENT="yes", FAIL="stop")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.payload.exists())
        self.assertTrue(self.data.exists())
        self.assertNotIn("bootout", (self.root/"calls").read_text())

    # TD94: a fresh install with no registered app adds no login item. The
    # installer starts the runtime once; only the runtime's Applications-driven
    # reconciler enables the user unit, for confirmed apps.
    def test_linux_install_starts_runtime_without_a_login_item(self):
        package = self.root/"package"
        payload = package/"payload"
        for rel, source in [(".local/share/abstraction/lifecycle.sh", "linux/lifecycle.sh"),
                            (".config/systemd/user/abstraction-runtime.service", "linux/abstraction-runtime.service")]:
            destination = payload/rel
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(HERE/source, destination)
        executable = payload/".local/bin/openabstractions"
        executable.parent.mkdir(parents=True)
        executable.write_text('#!/bin/sh\necho "cli $*" >> "$LOG"\n')
        executable.chmod(0o755)
        shutil.copyfile(HERE/"linux/install.sh", package/"install.sh")
        result = subprocess.run(["sh", str(package/"install.sh")], env=self.env, text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = (self.root/"calls").read_text()
        start = "--user start abstraction-runtime.service"
        self.assertIn(start, calls)
        self.assertNotRegex(calls, r"(?m)^--user (re)?enable\b.*abstraction-runtime\.service")
        self.assertNotIn("abstraction-jobd.timer abstraction-runtime.service", calls)
        # A 0.1.7 predecessor's sweep timer is disabled before the runtime starts.
        self.assertLess(calls.index("disable abstraction-jobd.timer"), calls.index(start))
        self.assertIn("cli status --timeout 1s", calls)
        self.assertLess(calls.index("stop abstraction-runtime.service"), calls.index("cli storage check"))
        self.assertLess(calls.index("cli storage check"), calls.index(start))
        self.assertTrue(self.data.exists())

    def test_linux_install_names_a_kernel_below_6_5_and_admits_6_5_and_6_8(self):
        package = self.linux_package("kernel-package", retired=False)
        old = subprocess.run(["sh", str(package / "install.sh")], env=dict(self.env, KERNEL="6.4.0-1-amd64"),
                             text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertEqual(old.returncode, 1)
        self.assertIn("this computer runs Linux kernel 6.4.0-1-amd64, and OpenAbstractions needs Linux kernel 6.5 or newer.", old.stderr)
        self.assertFalse((self.root / "calls").exists())
        for kernel in ("6.5.0", "6.8.0-generic"):
            result = subprocess.run(["sh", str(package / "install.sh")], env=dict(self.env, KERNEL=kernel),
                                    text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
            self.assertNotIn("kernel", result.stderr, kernel)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_linux_upgrade_preflight_failure_preserves_payload_and_manifest(self):
        package = self.root / "rejected-package"
        candidate = package / "payload/.local/bin/openabstractions"
        candidate.parent.mkdir(parents=True)
        candidate.write_text('#!/bin/sh\necho "candidate $*" >> "$LOG"\nexit 1\n')
        candidate.chmod(0o755)
        helper = package / "payload/.local/share/abstraction/lifecycle.sh"
        helper.parent.mkdir(parents=True)
        shutil.copyfile(HERE / "linux/lifecycle.sh", helper)
        installed = self.home / ".local/bin/openabstractions"
        installed.write_text("previous runtime")
        manifest = self.share / "MANIFEST"
        before_manifest = manifest.read_bytes()
        shutil.copyfile(HERE / "linux/install.sh", package / "install.sh")
        stopped = subprocess.run(["sh", str(package / "install.sh")],
                                 env=dict(self.env, FAIL="stop"), text=True,
                                 capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertNotEqual(stopped.returncode, 0)
        self.assertNotIn("candidate", (self.root / "calls").read_text())
        self.assertEqual(installed.read_text(), "previous runtime")
        self.assertEqual(manifest.read_bytes(), before_manifest)
        (self.root / "calls").unlink()
        result = subprocess.run(["sh", str(package / "install.sh")],
                                env=self.env, text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("installed payload retained", result.stderr)
        self.assertEqual(installed.read_text(), "previous runtime")
        self.assertEqual(manifest.read_bytes(), before_manifest)
        self.assertEqual(self.data.read_text(), "accepted work")
        calls = (self.root / "calls").read_text()
        self.assertLess(calls.index("stop abstraction-runtime.service"), calls.index("candidate storage check"))
        self.assertNotIn("enable --now", calls)

    def template(self):
        shutil.copyfile(HERE/"macos/com.openabstractions.runtime.plist", self.share/"com.openabstractions.runtime.plist")
        self.mac_runtime()
        return self.home/"Library/LaunchAgents/com.openabstractions.runtime.plist"

    def mac_runtime(self):
        path = self.home / ".local/bin/openabstractions"
        path.write_text('#!/bin/sh\nprintf "start:%s\\n" "$*" >> "$LOG"\n[ "${FAIL:-}" != start ]\n')
        path.chmod(0o755)
        return path

    def test_macos_empty_install_records_future_triggers_and_initializes_by_start(self):
        plist = self.template()
        self.command("chown", "exit 0")
        (self.share / "FILES").write_text(".local/bin/openabstractions\n")
        result = subprocess.run(["sh", str(HERE / "macos/postinstall")], env=self.env, text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertEqual(result.returncode, 0, result.stderr)
        import plistlib
        permanent = plistlib.loads(plist.read_bytes())
        self.assertNotIn("RunAtLoad", permanent)
        self.assertNotIn("KeepAlive", permanent)
        ledger = (self.share / "MANIFEST").read_text().splitlines()
        for name in ("com.openabstractions.runtime-login", "com.openabstractions.panel"):
            path = plist.parent / (name + ".plist")
            self.assertIn(str(path), ledger)
            self.assertFalse(path.exists())
        calls = (self.root / "calls").read_text()
        self.assertIn("start:start --timeout 20s", calls)
        self.assertNotIn("bootstrap gui/1000 " + str(plist.parent / "com.openabstractions.panel.plist"), calls)
        self.assertLess(calls.index("bootstrap gui/1000 " + str(plist)), calls.index("start:start --timeout 20s"))

    def test_macos_foreign_trigger_or_template_refuses_before_permanent_agent_write(self):
        plist = self.template()
        self.command("chown", "exit 0")
        (self.share / "FILES").write_text(".local/bin/openabstractions\n")
        plist.parent.mkdir(parents=True)
        trigger = plist.parent / "com.openabstractions.panel.plist"
        trigger.write_text("foreign trigger")
        result = subprocess.run(["sh", str(HERE / "macos/postinstall")], env=self.env, text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(trigger.read_text(), "foreign trigger")
        self.assertFalse(plist.exists())
        trigger.unlink()
        (self.share / "com.openabstractions.panel.plist").write_text("changed source template")
        result = subprocess.run(["sh", str(HERE / "macos/postinstall")], env=self.env, text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(plist.exists())

    def test_macos_late_created_trigger_is_removed_but_foreign_bytes_are_retained(self):
        agents = self.home / "Library/LaunchAgents"
        agents.mkdir(parents=True)
        trigger = agents / "com.openabstractions.runtime-login.plist"
        template = (self.share / trigger.name).read_text()
        from xml.sax.saxutils import escape
        trigger.write_text(template.replace("@BIN@", escape(str(self.home / ".local/bin"))))
        (self.share / "MANIFEST").write_text(str(self.payload) + "\n" + str(trigger) + "\n")
        result = self.uninstall("macos", ABSENT="yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(trigger.exists())
        self.assertEqual(self.data.read_text(), "accepted work")

    def test_macos_uninstall_retains_changed_late_trigger_before_manager(self):
        agents = self.home / "Library/LaunchAgents"
        agents.mkdir(parents=True)
        trigger = agents / "com.openabstractions.runtime-login.plist"
        trigger.write_text("foreign changed trigger")
        (self.share / "MANIFEST").write_text(str(self.payload) + "\n" + str(trigger) + "\n")
        result = self.uninstall("macos", ABSENT="yes")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(trigger.read_text(), "foreign changed trigger")
        self.assertTrue(self.payload.exists())
        self.assertFalse((self.root / "calls").exists())

    def test_macos_hardlinked_login_template_refuses_without_unlinking_either_name(self):
        plist = self.template()
        self.command("chown", "exit 0")
        self.command("stat", 'case "$2" in %Lp) echo 755;; %l) exec /usr/bin/stat -c %h "$3";; *) echo 1000;; esac')
        template = self.share / "com.openabstractions.panel.plist"
        twin = self.root / "template-twin"
        os.link(template, twin)
        (self.share / "FILES").write_text(".local/bin/openabstractions\n")
        result = subprocess.run(["sh", str(HERE / "macos/postinstall")], env=self.env, text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(plist.exists())
        self.assertEqual(template.read_bytes(), twin.read_bytes())

    def test_macos_trigger_changed_while_stopping_is_retained_before_receipt_forget(self):
        agents = self.home / "Library/LaunchAgents"
        agents.mkdir(parents=True)
        trigger = agents / "com.openabstractions.runtime-login.plist"
        from xml.sax.saxutils import escape
        trigger.write_text((self.share / trigger.name).read_text().replace("@BIN@", escape(str(self.home / ".local/bin"))))
        (self.share / "MANIFEST").write_text(str(self.payload) + "\n" + str(trigger) + "\n")
        self.command("launchctl", r'''echo "$*" >> "$LOG"
case "$1" in
manageruid) echo 1000;;
managername) echo Aqua;;
list) printf 'PID Status Label\n'; [ -f "$LOG.stopped" ] || echo '- 0 com.openabstractions.runtime';;
bootout) echo 'changed during stop' > "$RACE_TARGET"; touch "$LOG.stopped";;
*) exit 0;;
esac''')
        result = self.uninstall("macos", RACE_TARGET=str(trigger))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("changed during shutdown", result.stderr)
        self.assertEqual(trigger.read_text(), "changed during stop\n")
        self.assertTrue(self.payload.exists())
        self.assertNotIn("--forget", (self.root / "calls").read_text())

    def test_macos_absent_trigger_with_lock_under_linked_parent_is_retained(self):
        outside = self.root / "other-agent-owner"
        outside.mkdir()
        lock = outside / "com.openabstractions.runtime-login.plist.lock"
        lock.write_bytes(b"")
        (self.home / "Library").mkdir()
        (self.home / "Library/LaunchAgents").symlink_to(outside, target_is_directory=True)
        result = self.uninstall("macos", ABSENT="yes")
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(lock.exists())
        self.assertTrue(self.payload.exists())
        self.assertFalse((self.root / "calls").exists())

    def test_macos_bootstrap_failure_is_installation_failure(self):
        self.command("stat", 'case "$2" in %Lp) echo 755;; %l) echo 1;; *) echo 1000;; esac')
        self.command("chown", "exit 0")
        self.template()
        # A fresh install: no predecessor ledger names a retired file to remove.
        (self.share/"MANIFEST").unlink()
        (self.share/"FILES").write_text(".local/bin/jobd\n")
        result = subprocess.run(["sh", str(HERE/"macos/postinstall")], env=dict(self.env, FAIL="bootstrap", ACTIVE="active"), text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.payload.exists())

    def test_macos_owns_installed_ancestors_without_touching_siblings(self):
        self.command("stat", 'case "$2" in %Lp) echo 755;; %l) echo 1;; *) echo 1000;; esac')
        self.command("chown", 'printf "chown:%s\\n" "$*" >> "$LOG"')
        self.command("chmod", 'printf "chmod:%s\\n" "$*" >> "$LOG"; exec /bin/chmod "$@"')
        # Every rename is logged with what the source held, so a placeholder
        # reaching ~/Library/LaunchAgents under any name would be visible.
        self.command("mv", r'''for last do :; done
for a do case "$a" in -*) ;; *) src=$a; break;; esac; done
printf "mv:%s -> %s bin=%s\n" "$src" "$last" "$(grep -c '@BIN@' "$src")" >> "$LOG"
exec /bin/mv "$@"''')
        plist = self.template()
        current = self.home/".local/bin/openabstractions"
        self.mac_runtime()
        other = self.payload.parent/"other-tool"
        other.write_text("unrelated")
        (self.share/"FILES").write_text(".local/bin/openabstractions\n.local/share/abstraction/com.openabstractions.runtime.plist\n")
        result = subprocess.run(["sh", str(HERE/"macos/postinstall")], env=dict(self.env, ACTIVE="active"), text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertEqual(result.returncode, 0, result.stderr)
        import plistlib
        parsed = plistlib.loads(plist.read_bytes())
        self.assertEqual(parsed["ProgramArguments"], [str(self.home/".local/bin/openabstractions"), "serve", "runtime", "--xpc"])
        self.assertEqual(set(parsed["MachServices"]), {
            "com.openabstractions." + service for service in (
                "runtime-v1", "logging-v1", "config-v1", "job-acceptance-v1",
                "router-v1", "model-v1", "storage-content-v1", "asks-application-v1",
                "rights-authorization-v1", "credentials-v1", "inference-v1",
                "inference-remote-v1", "registry-v1", "applications-v1",
                "resource-table-v1", "lend-v1")
        })
        self.assertTrue(all(parsed["MachServices"].values()))
        self.assertEqual(sorted(p.name for p in plist.parent.iterdir()), [plist.name])
        self.assertEqual(sorted(p.name for p in self.share.iterdir() if p.name.startswith(".com.")), [])
        self.assertIn(str(plist), (self.share/"MANIFEST").read_text().splitlines())
        calls = (self.root/"calls").read_text().splitlines()
        renames = [c for c in calls if c.startswith("mv:") and str(plist.parent) in c]
        self.assertEqual(len(renames), 1, calls)
        self.assertTrue(renames[0].startswith("mv:" + str(self.share) + "/.com.openabstractions.runtime.plist."), renames[0])
        self.assertTrue(renames[0].endswith(" -> %s bin=0" % plist), renames[0])
        self.assertLess(next(i for i, c in enumerate(calls) if c.startswith("mv:") and str(plist) in c),
                        calls.index("bootstrap gui/1000 " + str(plist)))
        for directory in [self.share, self.share.parent, self.home/".local", self.payload.parent, plist.parent, self.home/"Library"]:
            self.assertIn("chown:1000:1000 " + str(directory), calls)
        self.assertIn("chown:1000:1000 " + str(current), calls)
        self.assertFalse(self.payload.exists())
        self.assertNotIn("chown:1000:1000 " + str(self.home), calls)
        self.assertFalse(any(str(other) in line or "chown:-R" in line for line in calls))
        self.assertEqual(other.read_text(), "unrelated")

    def test_macos_upgrade_removes_the_retired_label_and_programs_the_predecessor_listed(self):
        self.command("stat", 'case "$2" in %Lp) echo 755;; %l) echo 1;; *) echo 1000;; esac')
        self.command("chown", "exit 0")
        self.template()
        retired_plist = self.home/"Library/LaunchAgents/com.openabstractions.jobd.plist"
        retired_plist.parent.mkdir(parents=True)
        retired_plist.write_text("previous LaunchAgent")
        dl = self.home/".local/bin/dl"
        dl.write_text("previous dl")
        unlisted = self.home/".local/bin/jobctl"
        unlisted.write_text("a jobctl the predecessor did not install")
        (self.share/"MANIFEST").write_text(str(retired_plist) + "\n" + str(dl) + "\n" + str(self.payload) + "\n")
        (self.share/"FILES").write_text(".local/bin/openabstractions\n")
        self.mac_runtime()
        result = subprocess.run(["sh", str(HERE/"macos/postinstall")], env=dict(self.env, ACTIVE="active"), text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(retired_plist.exists())
        self.assertFalse(dl.exists())
        self.assertEqual(unlisted.read_text(), "a jobctl the predecessor did not install")
        self.assertIn("removed retired " + str(retired_plist), result.stdout)
        manifest = (self.share/"MANIFEST").read_text().splitlines()
        self.assertNotIn(str(retired_plist), manifest)
        self.assertIn(str(self.home/"Library/LaunchAgents/com.openabstractions.runtime.plist"), manifest)

    def test_macos_upgrade_keeps_the_native_providers_the_predecessor_listed(self):
        # On macOS a runtime on Mach services starts inventoryd and modelhostd
        # over an XPC endpoint handoff (macOS ruling A4): an upgrade keeps the
        # copies, and an edited declaration, that a MANIFEST lists.
        self.command("stat", 'case "$2" in %Lp) echo 755;; %l) echo 1;; *) echo 1000;; esac')
        self.command("chown", "exit 0")
        self.template()
        bin_dir = self.home/".local/bin"
        (bin_dir/"declarations").mkdir(parents=True, exist_ok=True)
        providers = [bin_dir/"inventoryd", bin_dir/"declarations/local-stores.json", bin_dir/"modelhostd"]
        for path in providers:
            path.write_text("previous " + path.name)
        kept = bin_dir/"declarations/ollama.json"
        kept.write_text("shipped declaration")
        (self.share/"MANIFEST").write_text("".join(str(p) + "\n" for p in providers + [kept]))
        (self.share/"FILES").write_text(".local/bin/openabstractions\n.local/bin/declarations/ollama.json\n")
        self.mac_runtime()
        result = subprocess.run(["sh", str(HERE/"macos/postinstall")], env=dict(self.env, ACTIVE="active"), text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertEqual(result.returncode, 0, result.stderr)
        for path in providers:
            self.assertEqual(path.read_text(), "previous " + path.name)
            self.assertNotIn("removed retired " + str(path), result.stdout)
        self.assertEqual(kept.read_text(), "shipped declaration")
        self.assertIn(str(kept), (self.share/"MANIFEST").read_text().splitlines())

    def test_macos_upgrade_retires_only_owned_unchanged_default_hosts(self):
        self.command("stat", 'case "$2" in %Lp) echo 755;; %l) echo 1;; *) echo 1000;; esac')
        self.command("chown", "exit 0")
        self.template()
        declarations = self.home / ".local/bin/declarations"
        declarations.mkdir(parents=True)
        for crlf in (False, True):
            with self.subTest(crlf=crlf):
                for name, raw in FORMER_DEFAULT_HOSTS.items():
                    (declarations / (name + ".json")).write_bytes(raw.replace(b"\n", b"\r\n") if crlf else raw)
                custom = declarations / "ollama.json"
                custom.write_text('{"operator": "saved offline endpoint"}')
                (self.share / "MANIFEST").write_text("".join(str(declarations / (name + ".json")) + "\n" for name in ("comfyui", "lemonade", "ollama")))
                (self.share / "FILES").write_text(".local/bin/openabstractions\n")
                self.mac_runtime()
                result = subprocess.run(["sh", str(HERE / "macos/postinstall")], env=dict(self.env, ACTIVE="active"), text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
                self.assertEqual(result.returncode, 0, result.stderr)
                for name in ("comfyui", "lemonade"):
                    self.assertFalse((declarations / (name + ".json")).exists())
                self.assertEqual(custom.read_text(), '{"operator": "saved offline endpoint"}')
                raw = FORMER_DEFAULT_HOSTS["lmstudio"]
                self.assertEqual((declarations / "lmstudio.json").read_bytes(), raw.replace(b"\n", b"\r\n") if crlf else raw)

    def test_macos_refuses_symlink_ancestor_before_ownership_change(self):
        self.command("stat", 'case "$2" in %Lp) echo 755;; %l) echo 1;; *) echo 1000;; esac')
        self.command("chown", 'echo "chown $*" >> "$LOG"')
        self.template()
        outside = self.root/"outside"
        outside.mkdir()
        (outside/"file").write_text("untouched")
        (self.home/"escape").symlink_to(outside, target_is_directory=True)
        (self.share/"FILES").write_text("escape/file\n")
        result = subprocess.run(["sh", str(HERE/"macos/postinstall")], env=self.env, text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsafe payload directory", result.stderr)
        self.assertFalse((self.root/"calls").exists())
        self.assertEqual((outside/"file").read_text(), "untouched")

    def test_macos_refuses_writable_existing_ancestor_before_registration(self):
        unsafe = self.home/".local"
        self.command("stat", 'case "$2" in %Lp) [ "$3" = "$UNSAFE_DIR" ] && echo 775 || echo 755;; %l) echo 1;; *) echo 1000;; esac')
        self.command("chown", 'echo "chown $*" >> "$LOG"')
        self.template()
        before = (self.share/"MANIFEST").read_bytes()
        result = subprocess.run(
            ["sh", str(HERE/"macos/postinstall")],
            env=dict(self.env, UNSAFE_DIR=str(unsafe)), text=True,
            capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsafe writable directory", result.stderr)
        self.assertIn("chmod go-w", result.stderr)
        self.assertEqual((self.share/"MANIFEST").read_bytes(), before)
        self.assertFalse((self.root/"calls").exists())

    def test_native_units_own_shutdown_and_keep_job_admission_opt_in(self):
        runtime = (HERE/"linux/abstraction-runtime.service").read_text()
        self.assertIn('ExecStart="%h/.local/bin/openabstractions" serve runtime\n', runtime)
        self.assertNotIn("--jobs-", runtime)
        self.assertIn("KillMode=control-group", runtime)
        self.assertIn("TimeoutStopSec=10s", runtime)
        import plistlib
        plist = plistlib.loads((HERE/"macos/com.openabstractions.runtime.plist").read_bytes())
        self.assertEqual(plist["Label"], "com.openabstractions.runtime")
        self.assertEqual(plist["ExitTimeOut"], 10)
        self.assertFalse(plist["AbandonProcessGroup"])
        self.assertEqual(plist["ProgramArguments"], ["@BIN@/openabstractions", "serve", "runtime", "--xpc"])

        import xml.etree.ElementTree as ET
        distribution = ET.parse(HERE/"macos/distribution.xml").getroot()
        minimum = distribution.find("./allowed-os-versions/os-version")
        self.assertIsNotNone(minimum)
        self.assertEqual(minimum.attrib, {"min": "12.0"})
        self.assertEqual(len(plist["MachServices"]), 16)
        self.assertTrue(all(plist["MachServices"].values()))
        self.assertNotIn("KeepAlive", plist)
        self.assertNotIn("RunAtLoad", plist)
        self.assertNotIn("StartInterval", plist)
        # The payload carries only a template; postinstall places the plist.
        payload = (HERE/"payload.tsv").read_text()
        self.assertNotIn("Library/LaunchAgents", payload)
        self.assertIn(".local/share/abstraction/com.openabstractions.runtime.plist\tauthored\tposix\t\tmacos/com.openabstractions.runtime.plist", payload)
        rows = "\n".join(line for line in payload.splitlines() if not line.startswith(">"))
        for retired in (".local/bin/jobd", ".local/bin/dl", ".local/bin/jobctl", "abstraction-jobd", "com.openabstractions.jobd", "abstraction_job.py", "abstraction_download.py"):
            self.assertNotIn(retired, rows)

    def test_macos_agent_advertises_runtime_default_endpoints(self):
        # Every literal default endpoint in the runtime must be published by
        # its installed --xpc LaunchAgent. Host options use the same endpoint
        # namespace but receive their service names through this table.
        import plistlib
        services = set()
        serve = HERE.parent.parent / "serve"
        if not serve.is_dir():
            self.skipTest("runtime source is absent from the published installer checkout")
        for source in serve.glob("*.go"):
            if source.name.endswith("_test.go"):
                continue
            services.update(re.findall(r'(?:defaultEndpoint|companionEndpoint)\("([a-z-]+-v[0-9]+)"', source.read_text()))
        host_source = (serve / "runtime_xpc.go").read_text()
        host_table = host_source.split("func xpcHostEndpoints(", 1)[1].split("\n}", 1)[0]
        services.update(re.findall(r'\{&options\.\w+,\s*"([a-z-]+-v[0-9]+)"', host_table))
        self.assertIn("resource-table-v1", services)
        self.assertIn("lend-v1", services)
        plist = plistlib.loads((HERE / "macos/com.openabstractions.runtime.plist").read_bytes())
        self.assertEqual(set(plist["MachServices"]), {"com.openabstractions." + name for name in services})
        bootstrap = HERE.parent.parent / "openabstractions-flat/abstraction-facade/go-core/bootstrap/endpoint_xpc.go"
        roster = bootstrap.read_text().split("var installedXPCServices = map[string]struct{}{", 1)[1].split("\n}", 1)[0]
        installed = set(re.findall(r'"([a-z-]+-v[0-9]+)":\s*\{\}', roster))
        self.assertEqual(installed, services)
        flat = HERE.parent.parent / "openabstractions-flat"
        if flat.is_dir():
            native = flat / "abstraction-identity/cpp/src/runtime_selection_darwin.h"
            fixture = flat / "abstraction-identity/cpp/test/runtime_selection/darwin.h"
            native_roster = native.read_text().split("static const char* const names[] = {", 1)[1].split("};", 1)[0]
            native_names = re.findall(r'"(com\.openabstractions\.[a-z-]+-v[0-9]+)"', native_roster)
            self.assertEqual(len(native_names), len(services))
            self.assertEqual(set(native_names), set(plist["MachServices"]))
            fixture_roster = fixture.read_text().split("static const char* const services[] = {", 1)[1].split("};", 1)[0]
            fixture_names = re.findall(r'"([a-z-]+-v[0-9]+)"', fixture_roster)
            self.assertEqual(len(fixture_names), len(services))
            self.assertEqual({"com.openabstractions." + name for name in fixture_names}, set(plist["MachServices"]))

    def test_macos_manager_watchdog_bounds_only_its_child(self):
        self.command("launchctl", 'trap "" TERM; exec sleep 5')
        helper = self.mac_helper.replace("ticks=200", "ticks=1").replace("ticks=20", "ticks=1")
        self.assertEqual(helper.count("ticks=1\n"), 2)
        (self.share/"lifecycle.sh").write_text(helper)
        result = subprocess.run(["sh", "-c", '. "$HOME/.local/share/abstraction/lifecycle.sh"; manager list'], env=self.env, text=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertIn("timed out", result.stderr)
        self.assertTrue(self.payload.exists())


class VerifiedLinuxInstallTests(unittest.TestCase):
    def setUp(self):
        if __package__:
            from .linux import verified_install
            from . import test_openpgp
        else:
            from linux import verified_install
            import test_openpgp
        self.bootstrap = verified_install
        self.openpgp = test_openpgp
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.download = Path(tmp.name)
        self.archive = self.download / self.bootstrap.ARCHIVE
        self.top = self.bootstrap.ARCHIVE.removesuffix('.tar.gz')
        self.features = 'payload/.local/share/openabstractions/FEATURES'
        self.signer = test_openpgp.TestKey()
        keyring = self.download / 'qa-only.gpg'
        keyring.write_bytes(self.signer.keyring)
        self.key = self.bootstrap.ApprovedKey(self.signer.fingerprint, keyring, hashlib.sha256(self.signer.keyring).hexdigest())
        self.write_archive()
        self.enterContext(mock.patch.object(self.bootstrap, '_temp_parent', return_value=self.download))

    def write_archive(self, extra=None, signer=None):
        with tarfile.open(self.archive, 'w:gz') as archive:
            directory = tarfile.TarInfo(f'{self.top}/payload/.local')
            directory.type = tarfile.DIRTYPE
            archive.addfile(directory)
            for name, body in (('install.sh', b'#!/bin/sh\nexit 0\n'), (self.features, b'features\n')):
                member = tarfile.TarInfo(f'{self.top}/{name}')
                member.size = len(body)
                archive.addfile(member, io.BytesIO(body))
            if extra is not None:
                archive.addfile(extra)
        checksums = {self.archive.name: hashlib.sha256(self.archive.read_bytes()).hexdigest(),
                     'OpenAbstractions-Setup-0.9.0.exe': 'a' * 64}  # sample version
        sums = self.bootstrap.canonical_checksums(checksums)
        (self.download / self.bootstrap.SUMS).write_bytes(sums)
        (self.download / self.bootstrap.SIGNATURE).write_bytes((signer or self.signer).detached(sums))

    def run_installer(self, args, **kwargs):
        self.assertEqual(args[0], '/bin/sh')
        installer = Path(args[1])
        self.assertEqual(installer.read_bytes(), b'#!/bin/sh\nexit 0\n')
        self.assertEqual((installer.parent / self.features).read_bytes(), b'features\n')
        self.assertEqual(args[2:], ['--with', 'mcpgateway'])
        return subprocess.CompletedProcess(args, 7)

    def install(self):
        return self.bootstrap._install_archive(self.archive, ['--with', 'mcpgateway'], self.key)

    def test_bootstrap_without_approved_release_key_stops_before_read_or_execution(self):
        diagnostics = io.StringIO()
        with mock.patch.object(self.bootstrap.sys, 'platform', 'linux'), \
                mock.patch.object(self.bootstrap.os, 'geteuid', return_value=1000, create=True), \
                mock.patch.object(self.bootstrap, 'APPROVED_KEY', None), \
                mock.patch.object(self.bootstrap, '_copy_input') as read, \
                mock.patch.object(self.bootstrap.subprocess, 'run') as run, contextlib.redirect_stderr(diagnostics):
            self.assertEqual(self.bootstrap.main([str(self.archive)]), 1)
        self.assertIn('no approved OpenAbstractions Linux release key', diagnostics.getvalue())
        read.assert_not_called()
        run.assert_not_called()

    def test_valid_signed_archive_invokes_feature_installer_from_private_snapshot(self):
        with mock.patch.object(self.bootstrap.subprocess, 'run', side_effect=self.run_installer) as run:
            self.assertEqual(self.install(), 7)
        run.assert_called_once()
        self.assertFalse(Path(run.call_args.args[0][1]).exists())

    def test_mutated_archive_never_extracts_or_runs_any_installer(self):
        with self.archive.open('ab') as stream:
            stream.write(b'changed archive')
        with mock.patch.object(self.bootstrap.subprocess, 'run') as run, \
                mock.patch.object(self.bootstrap, '_extract_installer') as extract:
            with self.assertRaisesRegex(ValueError, 'archive differs from SHA256SUMS'):
                self.install()
        run.assert_not_called()
        extract.assert_not_called()

    def test_unverified_signature_refuses_even_with_expected_checksum(self):
        signature = self.download / self.bootstrap.SIGNATURE
        cases = {'another key': lambda: self.write_archive(signer=self.openpgp.TestKey()),
                 'changed checksums': lambda: (self.download / self.bootstrap.SUMS).write_bytes(
                     (self.download / self.bootstrap.SUMS).read_bytes().replace(b'a' * 64, b'b' * 64)),
                 'missing signature': signature.unlink}
        for name, change in cases.items():
            self.write_archive()
            change()
            with self.subTest(name), mock.patch.object(self.bootstrap.subprocess, 'run') as run, \
                    mock.patch.object(self.bootstrap, '_extract_installer') as extract:
                with self.assertRaises((ValueError, OSError)):
                    self.install()
                run.assert_not_called()
                extract.assert_not_called()

    def test_matching_archive_checksum_does_not_admit_links_or_traversal(self):
        link = tarfile.TarInfo(f'{self.top}/payload/.local/link')
        link.type = tarfile.SYMTYPE
        link.linkname = '/outside'
        traversal = tarfile.TarInfo(f'{self.top}/payload/../../outside')
        for extra in (link, traversal):
            with self.subTest(member=extra.name):
                self.write_archive(extra)
                with mock.patch.object(self.bootstrap.subprocess, 'run') as run:
                    with self.assertRaisesRegex(ValueError, 'invalid member'):
                        self.install()
                run.assert_not_called()

    @unittest.skipUnless(sys.platform == 'linux' and Path('/usr/bin/gpg').is_file(), 'system gpg on Linux')
    def test_in_house_verifier_accepts_real_gpg_signature_and_refuses_another_key(self):
        signers = {}
        for name in ('approved', 'other'):
            home = self.download / f'gnupg-{name}'
            home.mkdir(mode=0o700)
            env = dict(os.environ, GNUPGHOME=str(home))
            self.addCleanup(subprocess.run, ['gpgconf', '--kill', 'all'], env=env, capture_output=True, timeout=SCRIPT_TIMEOUT)
            gpg = ['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase', '']
            subprocess.run([*gpg, '--quick-gen-key', f'OA throwaway {name} <{name}@test.invalid>', 'ed25519', 'sign', '1d'],
                           env=env, check=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
            listing = subprocess.run(['gpg', '--batch', '--with-colons', '--list-keys'], env=env, check=True,
                                     capture_output=True, text=True, timeout=SCRIPT_TIMEOUT).stdout
            primary = next(line.split(':')[9] for line in listing.splitlines() if line.startswith('fpr:'))
            keyring = self.download / f'{name}.gpg'
            keyring.write_bytes(subprocess.run(['gpg', '--batch', '--export', primary], env=env, check=True,
                                               capture_output=True, timeout=SCRIPT_TIMEOUT).stdout)
            signature = self.download / f'{name}.asc'
            subprocess.run([*gpg, '--local-user', primary + '!', '--detach-sign', '--output', str(signature),
                            str(self.download / self.bootstrap.SUMS)], env=env, check=True, capture_output=True, timeout=SCRIPT_TIMEOUT)
            signers[name] = (primary, keyring, signature)
        primary, keyring, _ = signers['approved']
        approved = self.bootstrap.ApprovedKey(primary, keyring, hashlib.sha256(keyring.read_bytes()).hexdigest())
        detached = self.download / self.bootstrap.SIGNATURE
        def install(signer):
            shutil.copyfile(signers[signer][2], detached)
            return self.bootstrap._install_archive(self.archive, [], approved)
        self.assertEqual(install('approved'), 0)
        with self.assertRaisesRegex(ValueError, 'does not verify'):
            install('other')

    @unittest.skipUnless(sys.platform == 'linux', 'the public archive entry runs on Linux')
    def test_shell_entry_routes_to_bootstrap(self):
        result = subprocess.run(
            ['sh', str(HERE / 'linux' / 'install.sh'), '--archive', '--help'],
            capture_output=True, text=True, timeout=SCRIPT_TIMEOUT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Install from a verified OpenAbstractions Linux archive', result.stdout)


if __name__ == "__main__":
    unittest.main()
