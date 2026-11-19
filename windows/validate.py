import argparse
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from feature_invariants import FEATURE_NAMES, check_installed_declarations, check_login_source  # noqa: E402
from catalog_components import catalog_members  # noqa: E402

# The vocabulary payload.tsv's "feature" column draws from; shared with
# installer/posix/payload.tsv through feature_invariants.py. Windows never
# has a row naming "path" — Path installs nothing of its own, only the
# PathEntry component group nested under Tools — so it never appears as a
# payload.tsv feature, which FILELESS records below.
FEATURES = FEATURE_NAMES
FILELESS = {"Path"}
# A feature whose name is held and whose components do not exist yet. It
# installs nothing, is hidden from the feature list, and is at level 0, so
# nobody ticks a box that does nothing. Every rule below that asks what a
# feature installs skips these and asks instead that they stay empty.
HELD = set()
# What each feature's tick is when the list opens, as INSTALLLEVEL is 1 by
# default: 1 on, 1000 off, 0 hidden and never installed. The number lives in
# abstraction.wxs and is recorded here so a level nobody meant to change is a
# failure rather than a silent change of what a default install contains.
LEVELS = {"Service": 1, "Tools": 1, "Path": 1, "Developer": 1000,
          "LocalStores": 1, "ModelHost": 1, "McpGateway": 1}
KINDS = {"gobuild", "copy", "authored"}
# build.py's GOARCH keys. Not imported from build.py: build.py imports rows
# from this module, and importing back would be circular. The two are kept
# in step by hand, the same way payload.tsv's own kind vocabulary is.
SUBSYSTEMS = {"console", "windows"}
WIDTH = 7
DECLARATIONS = "tools/declarations/"

MACHINE, USER = "ALLUSERS", "NOT ALLUSERS"
SCOPES = {"for everyone": True, "just for me": False}
# Each registry-keyed component comes once per scope with its own GUID
# (abstraction.wxs, RegistryRootForMe). These GUIDs are the ones 0.8.0 and
# earlier installed in both scopes. A Predecessor component keeps each one,
# conditioned on PREDECESSOR, so the late removal of a same-scope predecessor
# leaves the values this version wrote.
PREDECESSOR = "WIX_UPGRADE_DETECTED"
PREDECESSOR_GUIDS = {"8821E881-5E73-465E-904E-EF7FC1223A5C": "RegistryRootPredecessor",
                     "E5D9EA35-65C8-4930-9FC0-06120E9F39BE": "PanelStartMenuPredecessor",
                     "13905645-2D4B-4ADA-89BF-0A12F6ABA2C2": "ModelHostMarkerPredecessor",
                     "0B0C2E74-9A5E-4F1C-8B24-3D6A1E5F7C08": "McpGatewayMarkerPredecessor"}
# The machine installation owns its service registration. Per-user activation
# is checked through StartUserRuntime; confirmed applications own account login.
ARMS = {True: "SupervisorServiceMarker"}
SUPERVISOR_ACTIONS = ("RegisterSupervisor", "RollbackSupervisor", "UnregisterSupervisor",
                      "BeginMachineUpgradeExclusion", "EndMachineUpgradeExclusion", "RestartPreviousSupervisor")
UPGRADE_CONDITIONS = {"machine": "ALLUSERS AND WIX_UPGRADE_DETECTED AND NOT REMOVE",
                      "user": "NOT ALLUSERS AND WIX_UPGRADE_DETECTED AND NOT REMOVE",
                      "machine removal": 'ALLUSERS AND REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE',
                      "user removal": 'NOT ALLUSERS AND REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE'}
# The early script, in order. For each scope: register the rollback
# activation, hold the upgrade exclusion, then register its release on commit.
# A rollback action runs only once the script has reached it, so it comes
# before begin: a begin-upgrade that fails after taking the exclusion (an OA
# process that does not stop in time) still releases it and starts the host,
# instead of leaving every activation refused until msiexec ends.
# InstallExecute flushes all twelve before any file is replaced, and rollback
# runs them in reverse: release and activate after the files are restored. The
# begin-upgrade closes remaining identified OA processes after holding the
# exclusion. Restart Manager gets its earlier opportunistic pass at
# InstallValidate. (action, scope, ExeCommand, Execute, Impersonate, Return)
UPGRADE_CHAIN = (
    ("RestartPreviousSupervisor", "machine", 'service start --machine --programs "[OaPackagePrograms]"', "rollback", "no", "ignore"),
    ("BeginMachineUpgradeExclusion", "machine",
     'service begin-upgrade --machine "[APPLICATIONFOLDER]." --related "[WIX_UPGRADE_DETECTED]" --chain "[OAUPGRADECHAIN]" '
     '--incoming "[ProductCode]" "[ProductVersion]"', "deferred", "no", "check"),
    ("EndMachineUpgradeExclusion", "machine",
     'service end-upgrade --machine --incoming "[ProductCode]" --folder "[APPLICATIONFOLDER]." --programs "[OaPackagePrograms]"',
     "commit", "no", "check"),
    ("RestartPreviousUserSupervisor", "user",
     'service start --related "[WIX_UPGRADE_DETECTED]" --programs "[OaPackagePrograms]"', "rollback", "yes", "ignore"),
    ("BeginUserUpgradeExclusion", "user",
     'service begin-upgrade --user "[APPLICATIONFOLDER]." --related "[WIX_UPGRADE_DETECTED]" '
     '--incoming "[ProductCode]" "[ProductVersion]"', "deferred", "yes", "check"),
    ("EndUserUpgradeExclusion", "user",
     'service end-upgrade --user --incoming "[ProductCode]" --folder "[APPLICATIONFOLDER]." --programs "[OaPackagePrograms]"',
     "commit", "yes", "check"),
    # A real removal holds the same exclusion for its own folder, so no
    # client activation restarts the host from an image being removed
    # (owner's PC, 2026-11-01).
    ("RestartRemovedSupervisor", "machine removal",
     'service start --machine --folder "[APPLICATIONFOLDER]." --programs "[OaPackagePrograms]"', "rollback", "no", "ignore"),
    ("BeginMachineRemovalExclusion", "machine removal",
     'service begin-removal --machine "[APPLICATIONFOLDER]."', "deferred", "no", "check"),
    ("EndMachineRemovalExclusion", "machine removal", "service end-upgrade --machine", "commit", "no", "check"),
    ("RestartRemovedUserSupervisor", "user removal",
     'service start --user "[APPLICATIONFOLDER]." [ProductVersion] --programs "[OaPackagePrograms]"', "rollback", "yes", "ignore"),
    ("BeginUserRemovalExclusion", "user removal",
     'service begin-removal --user "[APPLICATIONFOLDER]."', "deferred", "yes", "check"),
    ("EndUserRemovalExclusion", "user removal", "service end-upgrade --user", "commit", "yes", "check"),
)
UPGRADE_BINARY = "payload/tools/openabstractions.exe"
# Verify the installed files during the upgrade, before any installed program
# may run. After commit and predecessor removal, the machine registration is
# reasserted from the same package Binary. Each row gives the executable ref
# and scope attributes expected in the compiled authoring source.
LATE_REMOVAL = (
    ("VerifyMachinePrograms", "deferred", "check", "InstallFiles",
     "ALLUSERS AND WIX_UPGRADE_DETECTED AND NOT REMOVE", "BinaryRef", "UpgradeSupervisorCode", "no",
     'service verify-programs --machine "[APPLICATIONFOLDER]." --programs "[OaPackagePrograms]"'),
    ("VerifyUserPrograms", "deferred", "check", "VerifyMachinePrograms",
     "NOT ALLUSERS AND WIX_UPGRADE_DETECTED AND NOT REMOVE", "BinaryRef", "UpgradeSupervisorCode", "yes",
     'service verify-programs --user "[APPLICATIONFOLDER]." --programs "[OaPackagePrograms]"'),
    ("RollbackSupervisor", "rollback", "ignore", "VerifyUserPrograms",
     'ALLUSERS AND NOT Installed AND NOT (REMOVE="ALL") AND NOT WIX_UPGRADE_DETECTED', "FileRef", "openabstractions.exe", "no", "host unregister"),
    ("RegisterSupervisor", "deferred", "check", "RollbackSupervisor",
     'ALLUSERS AND NOT Installed AND NOT (REMOVE="ALL") AND NOT WIX_UPGRADE_DETECTED', "FileRef", "openabstractions.exe", "no", "host register"),
    ("RegisterSupervisorAfterRemoval", "immediate", "check", "RemoveExistingProducts",
     "ALLUSERS AND WIX_UPGRADE_DETECTED AND NOT REMOVE", "BinaryRef", "UpgradeSupervisorCode", None,
     'host register --folder "[APPLICATIONFOLDER]." --programs "[OaPackagePrograms]"'),
    # Starting the runtime never fails the install (session 0 ended 1722/1603).
    ("StartUserRuntime", "immediate", "ignore", "RegisterSupervisorAfterRemoval",
     'NOT ALLUSERS AND NOT (REMOVE="ALL") AND NOT UPGRADINGPRODUCTCODE', "BinaryRef", "UpgradeSupervisorCode", "yes",
     'service start-installed --user "[APPLICATIONFOLDER]." --programs "[OaPackagePrograms]" --require-unelevated'),
)
UPGRADE_MESSAGES = {
    "binary": "abstraction.wxs: the upgrade actions must run the embedded incoming openabstractions.exe "
              f"(Binary UpgradeSupervisorCode = {UPGRADE_BINARY}), and the old product must be removed only "
              "after InstallFinalize",
    "flush": "abstraction.wxs: the early InstallExecute must follow the last exclusion action, "
             "EndUserRemovalExclusion, so the exclusion is held before RemoveFiles and InstallFiles",
    "stop": "abstraction.wxs: use the bounded begin-upgrade exclusion/stop owner; "
            "separate unscoped stop commands are refused and restart paths remain idempotent activations",
    "RestartPreviousUserSupervisor": "abstraction.wxs: a failed per-user upgrade must activate the previous runtime "
                                     "from an impersonated rollback action in the early script",
}


def rows(name):
    out = []
    for line in (HERE / name).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith(">"):
            continue
        out.append([f.strip() for f in line.split("\t") if f.strip()])
    return out[1:]


def untag(el):
    return el.tag.split("}")[-1]


UNREGISTER_CONDITION = 'ALLUSERS AND REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE'


def check_panel_upgrade_registration(root):
    """Only reassert the installed Panel after a predecessor's shared-key removal."""
    actions = {el.get('Id'): el for el in root.iter() if untag(el) == 'CustomAction'}
    sequence = {el.get('Action'): el for el in root.iter() if untag(el) == 'Custom'}
    bad = []
    anchor = 'StartUserRuntime'
    for scope, hive in (('Machine', 'HKLM'), ('User', 'HKCU')):
        condition = (('ALLUSERS' if scope == 'Machine' else 'NOT ALLUSERS') +
                     ' AND WIX_UPGRADE_DETECTED AND NOT REMOVE AND NOT UPGRADINGPRODUCTCODE AND ((&Tools=3) OR (!Tools=3))')
        for value, kind, data in (('Program', 'REG_SZ', '"[#panel.exe]"'), ('Installed', 'REG_DWORD', '1')):
            name = 'Restore' + scope + 'Panel' + value
            expected = {'Id': name, 'Directory': 'System64Folder', 'Execute': 'immediate', 'Return': 'check',
                        'ExeCommand': f'"[System64Folder]reg.exe" ADD "{hive}\\Software\\OpenAbstractions\\Abstraction\\Panel" /v {value.lower()} /t {kind} /d {data} /f /reg:64'}
            action, row = actions.get(name), sequence.get(name)
            if (action is None or action.attrib != expected or row is None or
                    row.attrib != {'Action': name, 'After': anchor, 'Condition': condition}):
                bad.append(f'abstraction.wxs: {name} must restore only the current Panel in its exact scope after {anchor}')
            anchor = name
    presenter = sequence.get('StartMachinePresenter')
    presenter_action = actions.get('StartMachinePresenter')
    presenter_expected = {'Id': 'StartMachinePresenter', 'BinaryRef': 'UpgradeSupervisorCode', 'Execute': 'immediate',
                          'Impersonate': 'yes', 'Return': 'ignore',
                          'ExeCommand': 'service start-installed --machine "[APPLICATIONFOLDER]." --programs "[OaPackagePrograms]"'}
    if presenter is None or presenter.get('After') != anchor or presenter_action is None or presenter_action.attrib != presenter_expected:
        bad.append('abstraction.wxs: the embedded machine presenter start must follow checked Panel registration restoration')
    return bad


def check_supervisor_removal(root):
    actions = {el.get("Id"): el for el in root.iter() if untag(el) == "CustomAction"}
    action = actions.get("UnregisterSupervisor")
    if action is None or action.get("Return") != "check":
        return ["abstraction.wxs: supervisor removal must propagate shutdown failure before payload removal"]
    sequence = next((el for el in root.iter()
                     if untag(el) == "Custom" and el.get("Action") == "UnregisterSupervisor"), None)
    if sequence is None or sequence.get("Before") != "RemoveFiles":
        return ["abstraction.wxs: checked supervisor removal must precede RemoveFiles"]
    # A successor removes this product after it has registered the shared
    # service name for itself. Deleting the service there is what a shipped
    # 0.1.5 does to us; this package does it to nobody.
    if sequence.get("Condition") != UNREGISTER_CONDITION:
        return ["abstraction.wxs: supervisor removal must run for a real uninstall only, under exactly "
                f"{UNREGISTER_CONDITION!r}, so a successor's registration survives this product's removal"]
    return []


# A machine install gives the capability of each app whose box declaration
# carries the ancestor-attributes widening one non-inherited attributes entry
# on the system drive's root and the profiles folder, and removal takes the
# entries back (provider kit KIT-S7, ruling 49 item 1). Each row is (action,
# Execute, Return, After, Before, Condition, command); every one runs as
# LocalSystem and returns its verdict. Grant uses the package's Binary table
# copy so a pre-existing installed file cannot supply the running program.
SANDBOX_ROOTS = (
    ("RollbackSandboxRoots", "rollback", "check", "RegisterSupervisor", None,
     'ALLUSERS AND Privileged AND NOT Installed AND NOT (REMOVE="ALL") AND NOT WIX_UPGRADE_DETECTED',
     "host sandbox-roots revoke"),
    ("GrantSandboxRoots", "deferred", "check", "RollbackSandboxRoots", None,
     'ALLUSERS AND Privileged AND NOT (REMOVE="ALL")', "host sandbox-roots grant"),
    ("RemoveAccountSandboxes", "deferred", "check", None, "RevokeSandboxRoots",
     'ALLUSERS AND Privileged AND REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE', "service remove-sandboxes --all-accounts"),
    ("RevokeSandboxRoots", "deferred", "check", None, "RemoveFiles",
     'ALLUSERS AND Privileged AND REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE', "host sandbox-roots revoke"),
)


# A real removal takes back the sandboxes a crashed session left in the
# removing account's runtime state, as that account, before the program goes.
LEFTOVER_SANDBOXES = ("RemoveLeftoverSandboxes", "service remove-sandboxes",
                      'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE AND NOT (AdminUser AND NOT ALLUSERS)')


# Machine actions that run the Binary-table copy of openabstractions.exe as
# LocalSystem: the repair of a squatted %ProgramData%\abstraction before
# CreateFolders (MACHINE-FOLDER-SQUATTED), and the deletion of the machine
# sandbox records once a machine removal commits (provider kit KIT-S9, ruling
# 2026-11-26 item 3). Each row is (action, Execute, Return, After, Before,
# Condition, command).
MACHINE_FOLDER_ACTIONS = (
    ("RepairMachineFolder", "deferred", "check", None, "CreateFolders",
     'ALLUSERS AND Privileged AND NOT (REMOVE="ALL")', "service repair-machine-folder"),
    ("RemoveSandboxRecords", "commit", "ignore", "RevokeSandboxRoots", None,
     'ALLUSERS AND Privileged AND REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE', "service remove-sandboxes --records"),
)


def check_sandbox_roots(root):
    def find(tag, key, value):
        return next((el for el in root.iter() if untag(el) == tag and el.get(key) == value), None)

    bad = []
    action, command, condition = LEFTOVER_SANDBOXES
    element, row = find("CustomAction", "Id", action), find("Custom", "Action", action)
    if (element is None or element.get("FileRef") != "openabstractions.exe" or element.get("ExeCommand") != command
            or element.get("Execute") != "immediate" or element.get("Return") != "check"
            or element.get("Impersonate") is not None or row is None or row.get("Before") != "RemoveFiles"
            or row.get("After") is not None or row.get("Condition") != condition):
        bad.append(f"abstraction.wxs: {action} must be an immediate action running installed openabstractions.exe "
                   f"`{command}` as the removing account with return=check, before RemoveFiles under exactly "
                   f"{condition!r}, so a crashed session's grants do not outlive the program")
    for action, execute, returns, after, before, condition, command in SANDBOX_ROOTS:
        element = find("CustomAction", "Id", action)
        row = find("Custom", "Action", action)
        grant = action == "GrantSandboxRoots"
        expected = {"FileRef": None if grant else "openabstractions.exe",
                    "BinaryRef": "UpgradeSupervisorCode" if grant else None,
                    "ExeCommand": command, "Execute": execute,
                    "Impersonate": "no", "Return": returns}
        if (element is None or any(element.get(k) != v for k, v in expected.items())
                or row is None or row.get("After") != after or row.get("Before") != before
                or row.get("Condition") != condition):
            source = "the Binary-table" if grant else "installed"
            bad.append(f"abstraction.wxs: {action} must be a {execute} LocalSystem action running {source} "
                       f"openabstractions.exe `{command}` with return={returns}, scheduled "
                       f"{'after ' + after if after else 'before ' + before} under exactly {condition!r}: "
                       "the sandbox root entries are written only by a machine install, and a machine removal "
                       "takes them and every account's sandbox grants back with a verdict")
    for action, execute, returns, after, before, condition, command in MACHINE_FOLDER_ACTIONS:
        element = find("CustomAction", "Id", action)
        row = find("Custom", "Action", action)
        expected = {"BinaryRef": "UpgradeSupervisorCode", "FileRef": None, "ExeCommand": command, "Execute": execute,
                    "Impersonate": "no", "Return": returns}
        if (element is None or any(element.get(k) != v for k, v in expected.items())
                or row is None or row.get("After") != after or row.get("Before") != before
                or row.get("Condition") != condition):
            bad.append(f"abstraction.wxs: {action} must be a {execute} LocalSystem action running the Binary-table "
                       f"openabstractions.exe `{command}` with return={returns}, scheduled "
                       f"{'after ' + after if after else 'before ' + before} under exactly {condition!r}: "
                       "a machine install repairs %ProgramData%\\abstraction before its folders are created, and "
                       "a committed machine removal deletes the machine sandbox records")
    return bad


# Providers whose programs install read-only engine folders (inference
# CONTRACT.md INF-F3), by the action that gives the removing account's folders
# back before the feature's removal deletes the program: its feature, the
# build variable that gates the feature, and the program.
ENGINE_UNLOCK = {
    "UnlockModelHostEngine": ("ModelHost", "ModelHost", "modelhostd.exe"),
}


def engine_unlock_condition(feature):
    """A real removal of the feature, never a successor's upgrade, and never
    an elevated removal of a per-user install: that program lives where the
    account can rewrite it and must not run at high integrity."""
    return f"(&{feature}=2) AND (!{feature}=3) AND NOT UPGRADINGPRODUCTCODE AND NOT (AdminUser AND NOT ALLUSERS)"


def gating(text, attribute, value):
    """The build variables of the <?if?> blocks around each line that carries
    attribute="value"."""
    stack, found = [], []
    for line in text.splitlines():
        for d in re.finditer(r"<\?(if|endif)\b(.*?)\?>", line):
            if d.group(1) == "endif":
                if stack:
                    stack.pop()
                continue
            v = re.search(r"\$\(var\.(\w+)\)", d.group(2))
            stack.append(v.group(1) if v else "?")
        if f'{attribute}="{value}"' in line:
            found.append(list(stack))
    return found


def check_engine_unlock(root, text):
    def find(tag, key, value):
        return next((el for el in root.iter() if untag(el) == tag and el.get(key) == value), None)

    bad = []
    for action, (feature, var, program) in ENGINE_UNLOCK.items():
        element = find("CustomAction", "Id", action)
        row = find("Custom", "Action", action)
        condition = engine_unlock_condition(feature)
        ok = (element is not None and element.get("FileRef") == program
              and element.get("ExeCommand") == "engine unlock" and element.get("Execute") == "immediate"
              and element.get("Return") == "ignore" and element.get("Impersonate") is None
              and row is not None and row.get("Before") == "RemoveFiles" and row.get("After") is None
              and row.get("Condition") == condition)
        if not ok:
            bad.append(f"abstraction.wxs: {action} must be an immediate action running installed {program} "
                       f"`engine unlock` with return=ignore, scheduled before RemoveFiles under exactly "
                       f"{condition!r}, so the account's read-only engine folders stay removable after the provider goes")
        places = gating(text, "Id", action) + gating(text, "Action", action)
        if not places or any(var not in stack for stack in places):
            bad.append(f"abstraction.wxs: {action} and its sequence row must sit inside <?if $(var.{var}) = yes ?>, "
                       f"the gate of {program}")
    return bad


def check_early_upgrade_bundle(root, bundle=None, go_source=None):
    """Bind Burn's pre-MSI stop to the existing incoming supervisor owner."""
    bundle = bundle if bundle is not None else ET.parse(HERE/'apps/bundle.wxs').getroot()
    go_source = go_source if go_source is not None else (HERE.parent/'serve/userrelated_windows.go').read_text(encoding='utf-8')
    bad = []
    expected = dict(Id='BeginCoreUpgrade', SourceFile='$(var.UpgradeBinary)', PerMachine='yes', Vital='no', Cache='remove',
                    DetectCondition='false', InstallCondition='OACorePrior = 5 AND WixBundleAction = 6',
                    InstallArguments='service begin-upgrade --machine --installed --chain [OAUpgradeChain]',
                    UninstallArguments='$(var.UpgradeRollbackArguments)')
    chains = [e for e in bundle.iter() if untag(e) == 'Chain']
    early = [e for e in bundle.iter() if e.get('Id') == 'BeginCoreUpgrade']
    core = [e for e in bundle.iter() if untag(e) == 'MsiPackage' and e.get('Id') == 'OpenAbstractions']
    if (len(early) != 1 or early[0].attrib != expected or len(core) != 1 or len(chains) != 1
            or early[0] not in list(chains[0]) or core[0] not in list(chains[0])
            or list(chains[0]).index(early[0]) + 1 != list(chains[0]).index(core[0])):
        bad.append('bundle.wxs: exact per-machine non-vital early upgrade owner must immediately precede core MSI')
    if len(core) != 1 or [e.attrib for e in core[0] if untag(e) == 'MsiProperty'] != [{'Name':'OAUPGRADECHAIN','Value':'[OAUpgradeChain]'}]:
        bad.append('bundle.wxs: core MSI must receive OAUpgradeChain')
    props = [e for e in root.iter() if untag(e) == 'Property' and e.get('Id') == 'OAUPGRADECHAIN']
    if len(props) != 1 or props[0].attrib != {'Id':'OAUPGRADECHAIN','Secure':'yes'}:
        bad.append('abstraction.wxs: OAUPGRADECHAIN must be Secure')
    payloads = [e for e in bundle.iter() if untag(e) == 'Payload' and e.get('Name') == 'oa_bundle_actions.dll']
    if len(payloads) != 1 or payloads[0].get('SourceFile') != '$(var.BundleActions)' or payloads[0].get('{http://wixtoolset.org/schemas/v4/wxs/bal}BAFunctions') != 'yes':
        bad.append('bundle.wxs: every bundle must carry its BAFunctions DLL')
    code = next(e.get('UpgradeCode') for e in root.iter() if untag(e) == 'Package')
    searches = [e for e in bundle.iter() if untag(e) == 'ProductSearch']
    if len(searches) != 1 or searches[0].attrib != {'UpgradeCode':code,'Result':'state','Variable':'OACorePrior'}:
        bad.append('bundle.wxs: native core state search must use the core UpgradeCode')
    if f'const coreUpgradeCode = "{{{code}}}"' not in go_source:
        bad.append('serve: core UpgradeCode must match abstraction.wxs')
    return bad


def check_upgrade_shutdown(root):
    def find(tag, key=None, value=None):
        return next((el for el in root.iter() if untag(el) == tag
                     and (key is None or el.get(key) == value)), None)

    bad = []
    major = find("MajorUpgrade")
    binary = find("Binary", "Id", "UpgradeSupervisorCode")
    if (major is None or major.get("Schedule") != "afterInstallFinalize"
            or binary is None or binary.get("SourceFile") != UPGRADE_BINARY):
        bad.append(UPGRADE_MESSAGES["binary"])
    # No custom action ends a process: not by name, not by command.
    for element in (el for el in root.iter() if untag(el) == "CustomAction"):
        words = (element.get("ExeCommand") or "").split()
        if element.get("Id", "").startswith("Stop") or "stop" in words[:2] or "taskkill" in (element.get("ExeCommand") or ""):
            bad.append(f"{UPGRADE_MESSAGES['stop']} ({element.get('Id')} runs {element.get('ExeCommand')!r})")
    previous = "InstallInitialize"
    for action, scope, command, execute, impersonate, returns in UPGRADE_CHAIN:
        element = find("CustomAction", "Id", action)
        row = find("Custom", "Action", action)
        expected = {"BinaryRef": "UpgradeSupervisorCode", "ExeCommand": command,
                    "Execute": execute, "Impersonate": impersonate, "Return": returns}
        ok = (element is not None and element.get("FileRef") is None
              and all(element.get(k) == v for k, v in expected.items())
              and row is not None and row.get("After") == previous and row.get("Before") is None
              and row.get("Condition") == UPGRADE_CONDITIONS[scope])
        if not ok:
            token = "the installing user's token" if impersonate == "yes" else "an administrator token"
            bad.append(UPGRADE_MESSAGES.get(action, (
                f"abstraction.wxs: {action} must be a {execute} action with {token} and return={returns}, "
                f"running `{command}` from the embedded incoming openabstractions after {previous} for {scope} upgrades")))
        previous = action
    flush = find("InstallExecute")
    if flush is None or flush.get("After") != previous or flush.get("Before") is not None:
        bad.append(UPGRADE_MESSAGES["flush"])
    for action, execute, returns, after, condition, reference, file, impersonate, command in LATE_REMOVAL:
        element = find("CustomAction", "Id", action)
        row = find("Custom", "Action", action)
        other = "FileRef" if reference == "BinaryRef" else "BinaryRef"
        if (element is None or element.get("Execute") != execute or element.get("Return") != returns
                or element.get(reference) != file or element.get(other) is not None
                or element.get("Impersonate") != impersonate or element.get("ExeCommand") != command
                or row is None or row.get("After") != after or row.get("Before") is not None
                or row.get("Condition") != condition):
            bad.append(f"abstraction.wxs: {action} must be an {execute} action with {reference}={file} "
                       f"`{command}` and return={returns}, after {after} under exactly {condition!r}")
    return bad


# Per-user activation's reviewed condition. The elevated refusal is exactly this
# condition with AdminUser, so it fires wherever activation would refuse the token.
START_USER_RUNTIME_CONDITION = 'NOT ALLUSERS AND NOT (REMOVE="ALL") AND NOT UPGRADINGPRODUCTCODE'


def check_elevated_scope(root):
    def find(tag, key, value):
        return next((el for el in root.iter() if untag(el) == tag and el.get(key) == value), None)

    def scheduled(action):
        return [(untag(sequence), el) for sequence in root.iter()
                if untag(sequence) in ("InstallExecuteSequence", "InstallUISequence")
                for el in sequence if untag(el) == "Custom" and el.get("Action") == action]

    bad = []
    detection = find("Property", "Id", "MSIUSEREALADMINDETECTION")
    if detection is None or detection.get("Value") != "1":
        bad.append("abstraction.wxs: AdminUser must report the installing token (MSIUSEREALADMINDETECTION=1); "
                   "otherwise a policy-elevated standard user is refused")
    start = find("CustomAction", "Id", "StartUserRuntime")
    start_rows = scheduled("StartUserRuntime")
    if (start is None or "--require-unelevated" not in (start.get("ExeCommand") or "").split()
            or len(start_rows) != 1 or start_rows[0][1].get("Condition") != START_USER_RUNTIME_CONDITION):
        bad.append("abstraction.wxs: per-user activation must keep --require-unelevated under its reviewed condition")
    refusal = find("CustomAction", "Id", "RefuseElevatedPerUserInstall")
    if refusal is None or set(refusal.attrib) != {"Id", "Error"} or "ALLUSERS=1" not in refusal.get("Error", ""):
        bad.append("abstraction.wxs: RefuseElevatedPerUserInstall must be an error action naming ALLUSERS=1")
    rows = scheduled("RefuseElevatedPerUserInstall")
    expected = "AdminUser AND " + START_USER_RUNTIME_CONDITION
    if (len(rows) != 1 or rows[0][0] != "InstallExecuteSequence" or rows[0][1].get("Before") != "CostInitialize"
            or rows[0][1].get("After") is not None or rows[0][1].get("Condition") != expected):
        bad.append("abstraction.wxs: an elevated per-user install must be refused in InstallExecuteSequence "
                   f"before CostInitialize under exactly {expected!r}")
    return bad


IDENTIFIER_TAGS = {"File", "Component", "Feature", "Directory", "Property", "CustomAction"}
IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,71}$")


def check_wix_identifiers(root):
    """Every File/Component/Feature/Directory/Property/CustomAction Id, against
    WiX's identifier rule: letters, digits, underscore and period; no hyphen;
    72 characters at most; the first character a letter or underscore. A
    hyphenated Id compiles here and fails only when WiX links it (WIX0014,
    59f1eb7c fixed two); this finds it without WiX installed."""
    bad = []
    for el in root.iter():
        tag = untag(el)
        if tag not in IDENTIFIER_TAGS:
            continue
        ident = el.get("Id")
        if ident is None or IDENTIFIER_RE.match(ident):
            continue
        bad.append(f"abstraction.wxs: {tag} Id={ident!r} is not a legal WiX identifier "
                   f"(letters, digits, underscore, period; no hyphen; 72 characters at "
                   f"most; first character a letter or underscore)")
    return bad


def gated_sources(text):
    stack, gated = [], {}
    for line in text.splitlines():
        for d in re.finditer(r"<\?(if|endif)\b(.*?)\?>", line):
            if d.group(1) == "endif":
                if stack:
                    stack.pop()
                continue
            v = re.search(r"\$\(var\.(\w+)\)", d.group(2))
            stack.append(v.group(1) if v else "?")
        m = re.search(r'Source="payload/([^"]+)"', line)
        if m and stack:
            gated[m.group(1)] = stack[-1]
    return gated


def scoped(root):
    where, conditions = {}, {}
    for group in (el for el in root.iter() if untag(el) == "ComponentGroup"):
        for c in (x for x in group.iter() if untag(x) == "Component"):
            cid = c.get("Id") or next(
                (f.get("Id") for f in c if untag(f) == "File"), "?")
            where[cid] = group.get("Id")
            conditions[cid] = c.get("Condition")
    return where, conditions


def installs(condition, machine):
    if condition is None:
        return True
    if condition == PREDECESSOR:
        return False
    return machine if condition == MACHINE else not machine


def check_predecessors(root):
    """Only the recorded Predecessor components take PREDECESSOR, each with
    its retired GUID, and every one of them is present."""
    bad, found = [], {}
    for c in (x for x in root.iter() if untag(x) == "Component"):
        if c.get("Condition") != PREDECESSOR:
            continue
        guid = (c.get("Guid") or "").strip("{}").upper()
        if PREDECESSOR_GUIDS.get(guid) != c.get("Id"):
            bad.append(f"abstraction.wxs: component {c.get('Id')} is conditioned on {PREDECESSOR!r} "
                       f"without a retired GUID. Only a Predecessor keeps a GUID 0.8.0 installed in both scopes")
        found[guid] = c.get("Id")
    for guid, cid in PREDECESSOR_GUIDS.items():
        if guid not in found:
            bad.append(f"abstraction.wxs: {cid} ({guid}) is missing. A same-scope upgrade would then "
                       f"delete the registry values and Start link this version wrote")
    return bad


def wxs_features(root):
    groups, features = {}, {}
    for el in root.iter():
        tag = untag(el)
        if tag == "ComponentGroup":
            groups[el.get("Id")] = [
                f.get("Source", "")[len("payload/"):]
                for f in el.iter()
                if untag(f) == "File"
            ]
        elif tag == "Feature":
            features[el.get("Id")] = [
                r.get("Id") for r in el.iter() if untag(r) == "ComponentGroupRef"
            ]
    return groups, features


def feature_elements(root):
    return {el.get("Id"): el for el in root.iter() if untag(el) == "Feature"}


def check_feature_levels(root, features):
    """Every feature's tick when the list opens, against LEVELS."""
    bad = []
    elements = feature_elements(root)
    for fid, element in elements.items():
        level = element.get("Level")
        if fid not in LEVELS:
            bad.append(f"abstraction.wxs: feature {fid} has no recorded default in validate.py's "
                       f"LEVELS. What a default install contains is decided here and recorded there")
            continue
        if level != str(LEVELS[fid]):
            bad.append(f"abstraction.wxs: feature {fid} is Level={level!r}, and validate.py records "
                       f"its default as {LEVELS[fid]}. A level is a change to what a default install "
                       f"contains, so the two say it together or neither says it")
        if (fid in HELD) != (element.get("Display") == "0"):
            bad.append(f"abstraction.wxs: feature {fid} is {'held' if fid in HELD else 'offered'} and "
                       f"Display={element.get('Display')!r}. A held feature is hidden from the feature "
                       f"list; an offered one is in it")
    for fid in HELD:
        if features.get(fid):
            bad.append(f"abstraction.wxs: held feature {fid} references {features[fid]}. It installs "
                       f"nothing until the program behind it exists")
    return bad


def folders(root):
    parent = {}
    for el in root.iter():
        for child in el:
            if untag(child) in ("Directory", "StandardDirectory"):
                parent[child.get("Id")] = (el.get("Id"), child.get("Name"))
    return parent


def under_root(parent, directory):
    names, seen = [], set()
    while directory in parent and directory != "APPLICATIONFOLDER":
        if directory in seen:
            return None
        seen.add(directory)
        directory, name = parent[directory]
        names.append(name)
    return "/".join(reversed(names)) if directory == "APPLICATIONFOLDER" else None


def installed_at(root, parent):
    where = {}
    for group in (el for el in root.iter() if untag(el) == "ComponentGroup"):
        for component in (c for c in group.iter() if untag(c) == "Component"):
            directory = component.get("Directory") or group.get("Directory")
            for f in (x for x in component.iter() if untag(x) == "File"):
                source = f.get("Source", "")[len("payload/"):]
                name = f.get("Name") or source.rsplit("/", 1)[-1]
                where[source] = (directory, under_root(parent, directory), name)
    return where


def built(msi, wix, root, gated):
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "decompiled.wxs"
        r = subprocess.run([wix, "msi", "decompile", str(msi), "-o", str(out)],
                           capture_output=True, text=True)
        if r.returncode:
            return [f"{msi.name}: wix msi decompile failed: {r.stderr.strip() or r.stdout.strip()}"]
        inside = {el.get("Id") for el in ET.parse(out).getroot().iter() if untag(el) == "File"}
    want = {el.get("Id"): el.get("Source", "")[len("payload/"):]
            for el in root.iter() if untag(el) == "File"}
    bad = [f"{msi.name}: carries file {fid}, which abstraction.wxs does not install"
           for fid in sorted(inside - set(want))]
    bad += [f"{msi.name}: carries {member}, a catalog component that installs from its own installer"
            for member in catalog_members(sorted(want.get(fid, fid) for fid in inside))]
    for fid, path in want.items():
        if fid in inside:
            continue
        if path in gated:
            print(f"note  {msi.name} leaves out {path}, which this build was not given")
        else:
            bad.append(f"{msi.name}: {path} is in abstraction.wxs and not in the package")
    if not bad:
        print(f"ok    {msi.name} carries {len(inside)} of the {len(want)} files abstraction.wxs installs")
    return bad


def main():
    ap = argparse.ArgumentParser(description="Check installer/ against itself, and a built MSI against it.")
    ap.add_argument("msi", nargs="*", type=Path, help="a built package to check as well")
    ap.add_argument("--wix", default="wix", help="the wix executable, for reading an MSI")
    a = ap.parse_args()

    bad = []
    wxs = HERE / "abstraction.wxs"
    text = wxs.read_text(encoding="utf-8")
    root = ET.fromstring(text)
    groups, features = wxs_features(root)
    gated = gated_sources(text)

    sources = {r[0]: r for r in rows("sources.tsv")}
    unpinned = []
    for sid, repo, ref in sources.values():
        if ref == "-":
            if repo != "-":
                unpinned.append(f"{sid} {repo}")
            continue
        if not re.fullmatch(r"[0-9a-f]{40}", ref):
            bad.append(f"sources.tsv: {sid} pinned to {ref!r}, which is not a 40-hex commit")

    short = [r for r in rows("payload.tsv") if len(r) != WIDTH]
    for r in short:
        bad.append(f"payload.tsv: {r[1] if len(r) > 1 else r} has {len(r)} fields, want {WIDTH}")
    if short:
        for line in bad:
            print("FAIL ", line)
        return 1

    payload, authored = {}, {}
    for feature, path, kind, source, frm, sign, subsystem in rows("payload.tsv"):
        if kind == "authored":
            authored[path] = frm
        if kind == "gobuild" and subsystem not in SUBSYSTEMS:
            bad.append(f"payload.tsv: {path} subsystem={subsystem} — a gobuild row is "
                       f"{' or '.join(sorted(SUBSYSTEMS))}")
        if kind != "gobuild" and subsystem != "-":
            bad.append(f"payload.tsv: {path} subsystem={subsystem} — {kind} is not a link "
                       f"and has no subsystem")
        if feature not in FEATURES:
            bad.append(f"payload.tsv: {path} claims feature {feature!r}")
        if kind not in KINDS:
            bad.append(f"payload.tsv: {path} claims kind {kind!r}")
        if source not in sources:
            bad.append(f"payload.tsv: {path} names source {source!r}, absent from sources.tsv")
        oa_pe = kind == "gobuild" or (source, path) in {
            ("ipclibrary", "tools/abstraction_ipc.dll"),
            ("appmodellibrary", "tools/abstraction_facade_appmodel.dll"),
        }
        if sign not in {"yes", "no"} or ((sign == "yes") != (oa_pe and path.endswith((".exe", ".dll")))):
            bad.append(f"payload.tsv: {path} sign={sign} — only a PE file can be an Authenticode target")
        if path in payload:
            bad.append(f"payload.tsv: {path} listed twice")
        if source == "UNRESOLVED" and path not in gated:
            bad.append(f"payload.tsv: {path} has no publishable source and is not gated in abstraction.wxs")
        payload[path] = (feature, sign)

    placed = {}
    for fid, refs in features.items():
        for ref in refs:
            if ref not in groups:
                bad.append(f"abstraction.wxs: feature {fid} references absent component group {ref}")
                continue
            for path in groups[ref]:
                if path in placed:
                    bad.append(f"abstraction.wxs: {path} installed by two features")
                placed[path] = fid

    for gid in groups:
        if not any(gid in refs for refs in features.values()):
            bad.append(f"abstraction.wxs: component group {gid} is referenced by no feature")

    expected = set(FEATURES.values()) | FILELESS | HELD
    if set(features) != expected:
        bad.append(f"abstraction.wxs: features are {sorted(features)}, want {sorted(expected)}")
    bad.extend(check_feature_levels(root, features))
    bad.extend(check_installed_declarations(placed, placed, authored, HERE, DECLARATIONS))
    bad.extend(check_wix_identifiers(root))

    where, conditions = scoped(root)
    for cid, condition in conditions.items():
        if condition not in (None, MACHINE, USER, PREDECESSOR):
            bad.append(f"abstraction.wxs: component {cid} is conditioned on {condition!r}. This "
                       f"package has two scopes, so a condition here is absent, {MACHINE!r}, "
                       f"{USER!r} or {PREDECESSOR!r}, and every rule below reads them")
    bad.extend(check_predecessors(root))

    member = {fid: [c for c, g in where.items() if g in refs]
              for fid, refs in features.items()}
    for fid, members in member.items():
        if fid in HELD:
            continue
        for name, machine in SCOPES.items():
            if not any(installs(conditions[c], machine) for c in members):
                bad.append(f"abstraction.wxs: feature {fid} installs nothing {name}. A feature a "
                           f"person reads and ticks installs something, or it is not offered")

    for machine, arm in ARMS.items():
        want = MACHINE if machine else USER
        if arm not in member.get("Service", []):
            bad.append(f"abstraction.wxs: the Service feature has no {arm}, so one scope installs "
                       f"the supervisor and nothing that ever starts it")
        elif conditions[arm] != want:
            bad.append(f"abstraction.wxs: {arm} is conditioned on {conditions[arm]!r}, want "
                       f"{want!r}. Each scope gets its own arm and never the other's, or an "
                       f"install quietly does less than it said")

    sequenced = {el.get("Action"): el.get("Condition", "")
                 for el in root.iter() if untag(el) == "Custom"}
    bad.extend(check_supervisor_removal(root))
    bad.extend(check_sandbox_roots(root))
    bad.extend(check_engine_unlock(root, text))
    bad.extend(check_upgrade_shutdown(root))
    bad.extend(check_panel_upgrade_registration(root))
    bad.extend(check_early_upgrade_bundle(root))
    bad.extend(check_elevated_scope(root))
    try:
        check_login_source(text)
    except ValueError as err:
        bad.append("abstraction.wxs: " + str(err))
    for action in SUPERVISOR_ACTIONS:
        if action not in sequenced:
            bad.append(f"abstraction.wxs: {action} is sequenced nowhere")
        elif not sequenced[action].startswith(MACHINE + " "):
            bad.append(f"abstraction.wxs: {action} runs when {sequenced[action]!r}. It reaches the "
                       f"service manager, so it runs under {MACHINE} and nothing else: anywhere "
                       f"else it is a per-user install failing 1603")

    absent = re.search(r'<\?define Absent = "([^"]*)" \?>', text)
    if not absent:
        bad.append("abstraction.wxs: nothing defines Absent, so a build that dropped files "
                   "produces a package that does not say it is incomplete")
    else:
        named = {m for m in re.findall(r"\$\(var\.No(\w+)\)", absent.group(1))}
        for var in sorted(set(gated.values()) - named):
            bad.append(f"abstraction.wxs: payload files are gated on {var} and no sentence about "
                       f"{var} reaches ARPCOMMENTS. A build may carry less than its own text "
                       f"says; it may not do so silently")
        for var in sorted(named - set(gated.values())):
            bad.append(f"abstraction.wxs: ARPCOMMENTS carries No{var} and no payload file is "
                       f"gated on {var}")
        for var in sorted(named & set(gated.values())):
            if not re.search(rf'<\?define No{var} = "[^"]+" \?>', text):
                bad.append(f"abstraction.wxs: No{var} is never given a sentence, so a build "
                           f"without {var} leaves it out and says nothing")

    for path, (feature, _) in payload.items():
        if path not in placed:
            bad.append(f"{path} is in payload.tsv and in no component")
        elif placed[path] != FEATURES[feature]:
            bad.append(f"{path} is feature {feature} in payload.tsv and {placed[path]} in abstraction.wxs")
    for path in placed:
        if path not in payload:
            bad.append(f"{path} is installed by abstraction.wxs and is in no payload.tsv row")

    parent = folders(root)
    where = installed_at(root, parent)
    for path, (directory, folder, name) in where.items():
        if folder is None:
            bad.append(f"abstraction.wxs: {path} is installed into {directory}, which is not "
                       f"under APPLICATIONFOLDER")
            continue
        lands = f"{folder}/{name}" if folder else name
        if lands != path:
            bad.append(f"abstraction.wxs: {path} lands at {lands}, and payload.tsv's path "
                       f"column is where it lands")

    on_path = set()
    for env in (el for el in root.iter() if untag(el) == "Environment"):
        if env.get("Name") != "PATH":
            continue
        m = re.fullmatch(r"\[(\w+)\]", env.get("Value", ""))
        if not m:
            bad.append(f"abstraction.wxs: PATH entry {env.get('Id')} is {env.get('Value')!r}, "
                       f"and a PATH entry is one resolved Directory so that moving the "
                       f"executables moves it")
            continue
        folder = under_root(parent, m.group(1))
        if folder is None:
            bad.append(f"abstraction.wxs: PATH entry {env.get('Id')} names {m.group(1)}, "
                       f"which is not a directory under APPLICATIONFOLDER")
        else:
            on_path.add(folder)
    for path, (_, folder, _) in where.items():
        if path.endswith(".exe") and folder not in on_path:
            bad.append(f"{path} is an executable in {folder or 'the install root'!s} and no "
                       f"PATH entry names that folder: a program a person types is on PATH")
    for folder in on_path:
        if not any(f == folder for _, f, _ in where.values()):
            bad.append(f"abstraction.wxs: PATH carries {folder or 'the install root'!s}, "
                       f"which no installed file lands in")

    bad += [f"payload.tsv: {member} is a catalog component, which installs from its own installer"
            for member in catalog_members(sorted(payload))]
    targets = sorted(p for p, (_, sign) in payload.items() if sign == "yes")

    for line in bad:
        print("FAIL ", line)
    if bad:
        return 1
    print(f"ok    abstraction.wxs parses, {len(payload)} files across {len(features)} features")
    print(f"ok    every file has a source in sources.tsv and one feature that installs it")
    print(f"ok    every feature installs something in both scopes, each scope starts the "
          f"supervisor its own way, and whatever a build can drop, ARPCOMMENTS names")
    print("features, their default and what they install:")
    tick = {1: "on", 1000: "off", 0: "held, hidden, never installed"}
    for fid in sorted(features):
        files = sorted(p for p, f in placed.items() if f == fid)
        level = LEVELS[fid]
        carries = ", ".join(files) if files else "no files"
        print(f"      {fid:<13} level {level:<4} {tick.get(level, '?'):<30} {carries}")
    for s in unpinned:
        print(f"note  {s} carries no commit yet: a --src checkout is unpinned; a --bin "
              f"build needs a separately qualified prebuilt executable")
    print("signing targets, by MSI architecture:")
    for package in ("abstraction-x64.msi", "abstraction-arm64.msi"):
        print(f"      {package}")
        for t in targets:
            if package == "abstraction-arm64.msi" and t == "tools/abstraction_ipc.dll":
                continue
            print(f"        {t}{'   (gated: absent unless supplied by source or prebuilt binary)' if t in gated else ''}")

    for path in a.msi:
        bad += built(path, a.wix, root, gated)
    for line in bad:
        print("FAIL ", line)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
