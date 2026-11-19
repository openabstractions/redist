# Windows package layout

The Windows redistributable installs the shared OA runtime, the
`openabstractions` operator command and the Abstraction Panel. Per-user install
is the default and starts a runtime for that user. A machine-scope installation
registers the same per-user runtime host for interactive accounts.

Release availability, signatures and qualification belong to the selected
redist release. This page describes the source candidate's two MSI layouts,
`abstraction-x64.msi` and `abstraction-arm64.msi` as signed build intermediates.
Public releases after 0.4.0 name these payloads with the release version, for
example `abstraction-0.8.0-x64.msi` and `abstraction-0.8.0-arm64.msi`.
Qualification evidence, the
build steps and the validation checks for this package are in
[QUALIFICATION.md](QUALIFICATION.md).

## Reset saved settings before a fresh installation

After uninstalling OA and closing the runtime and Panel, keep the native
`openabstractions.exe` tool from the distribution. Run `openabstractions.exe
factory-reset` to inspect the exact current-account plan. Run it with
`factory-reset --apply` to move the listed settings to reversible backups.
The tool prints the manifest and exact restore command. Use `factory-reset --all`
to preview all OA-owned current-account local state and native credential
deletions, and `factory-reset --all --apply` to perform that scope. OS secret
deletion is irreversible and partial effects are reported; no plaintext secrets
are exported. Default mode preserves models, downloads,
content, jobs, outputs, caches and OS credential values are preserved. No
development tools are needed. Machine configuration and other accounts are
outside this reset. Setup installation receipts are retained.

## What you get

    OpenAbstractions\
      tools\      openabstractions.exe, openabstractionsw.exe, the panel — the one folder on PATH
                  inventoryd.exe, modelhostd.exe, residencyd.exe and openabstractions-mcp.exe, when their features are ticked
        declarations\  local-stores.json with its provider feature
        engines\       reduced llama.cpp b10825 Windows x64 bundle, derivation receipt and license notices with ModelHost
      examples\   three folders, each one runnable .cmd
      dev\        USING.txt, and the curl adapter header when packed

`tools\declarations\` holds the installed OA providers' declaration files,
such as local-stores with its inventoryd program. Core installation registers no third-party server merely
at its documented default port. Product endpoint records and explicit operator
entries supply those model servers; an explicitly saved offline server remains
registered. The POSIX package follows the same rule.

`payload.tsv`'s `path` column is that layout: `validate.py` fails a package that
installs a file anywhere else, fails an executable in a folder no `PATH` entry
names, and fails a `PATH` entry that is anything but the resolved `tools\`
directory itself — so the programs cannot move out from under `PATH`.

## Helper release metadata

Source builds may supply the paired `build.py` options
`--agent-release-channel stable --agent-release-version MAJOR.MINOR.PATCH.SEQUENCE`.
The catalogue producer records the helper's actual tool declarations and empty
static requests, needs and activation verbs in the private `OA_AGENT_RELEASE`
PE resource before linking and signing. Each ordered component is 0–65535.
The release owner supplies both values explicitly. An omitted pair preserves
legacy metadata and fresh Update review; the builder derives no release order
from a filename, clock or source hash. Prebuilt executables retain their bytes.

## Scope

The package is **dual-purpose**: `Scope="perUserOrMachine"`, and the person
chooses.

| chosen | goes to | `PATH` | markers | what runs the runtime host | needs |
|---|---|---|---|---|---|
| **Just me** (the default) | `%LOCALAPPDATA%\Programs\OpenAbstractions` | the user's `PATH` | `HKCU` | immediate activation, a Startup shortcut for subsequent sign-ins, and on-demand activation by `openabstractions start` or an SDK | nothing |
| Everyone | `%ProgramFiles%\OpenAbstractions` | the machine `PATH` | `HKLM` | a per-user service: your own session, no password stored, restarted when it dies | administrator |

Per-user is the default and stays installable with no rights at all, because
`METHOD.md` §14 lets a layer require *a helper process the library can start
itself, user-scope* and lets it require *a system service needing admin* only
as an upgrade. Asked for all users from a token without the rights, Windows
refuses by name — error 1925, *you do not have sufficient privileges to
complete this installation for all users of the machine* — and installs
nothing.

`openabstractions serve supervisor` owns the Windows runtime's lifetime in both
scopes. It starts `openabstractions.exe serve runtime --supervised` in a
kill-on-close job object, restarts it after 2 s, 10 s and 30 s, and exits with
failure on the fourth consecutive failure. It exits cleanly when a runtime
already answers the user's endpoint, so every activation below is idempotent.
`openabstractionsw.exe` is the same program linked with no console, and it is
the image every automatic start runs. In 0.8, `serve supervisor` replaces the
one-release `serve host` alias; Setup's shortcut and service template already
use the canonical command.

**Installed for everyone: a per-user service.** A template registered with
`SERVICE_USER_OWN_PROCESS`, which the operating system clones into every
interactive session as `<name>_<luid>`, running as that person with no password
stored and restarted when it dies (3 s, 10 s, 30 s). Its image is
`openabstractionsw.exe serve supervisor --service`. Registering the template needs an
administrator once; a deferred custom action runs `openabstractions host
register` during a fresh install, and `host unregister` deletes the template and
every instance on removal. A custom action is used because `ServiceInstall`
cannot express the type. The installing session is served on demand by
`openabstractions start` or an SDK; the SCM instance takes over at the next
sign-in.

**Installed just for you:** installation runs `openabstractionsw.exe start
--require-unelevated` after finalization. `start` refuses an elevated token,
launches `openabstractionsw.exe serve supervisor` detached and waits for readiness. A
Startup shortcut runs `openabstractionsw.exe serve supervisor` at subsequent sign-ins.
The host holds a hidden session window, so Restart Manager and sign-out end it
gracefully, and it calls `RegisterApplicationRestart`. A host that exits is
started again by the next `openabstractions start`, SDK activation or sign-in.
The Go and C++ facades and the Go logging SDK activate an installed runtime
whose endpoint is absent, once within the call's budget.

**Just for you, the Panel also gets a Startup shortcut**, running
`Abstraction Panel.exe --background`: the native Asks presenter that polls for
pending questions in the unlocked session (Panel window behavior (`../monitor/README.md`)).
Installed for everyone, the installer adds no such
shortcut; the runtime's reconciler (`serve/runtime_logon_windows.go`)
owns the presenter's sign-in entry and writes it for an account once that
account confirms an application registration; on a per-machine install this
is still unobserved, and `applications@3 ReadSignInStart` reports it. The setup step's one answer confirms
the apps it names (research/first-run/DECISION.md §4). To enable it sooner,
add a shortcut to `Abstraction Panel.exe --background` to your Startup folder
(Win+R, `shell:startup`). Existing `--tray` shortcuts select the same background mode.
Open Abstraction Panel or OpenAbstractions Setup from Start when needed.
The runtime host owns service work; this session process presents Asks dialogs.

Host diagnostics, including the token's elevation, are in
`%LOCALAPPDATA%\openabstractions\host\host.log`. Use `openabstractions status
--json` to inspect capability readiness; installed registration, a running
process and successful identity verification each have separate evidence.

There is **no scheduled task;** the background supervisor above is the only
automatic starter of the runtime host.

**Sandbox root entries (installed for everyone).** The official OpenCode CLI
resolves its folder by reading the attributes of every ancestor from the drive
root down, which a box cannot do on `C:\` and `C:\Users`. OpenCode's box
declaration therefore carries the `ancestor-attributes` widening, and its box
carries OpenCode's own capability, derived from `openabstractions.app.opencode`
(provider kit KIT-S7, ruling 49 item 1). Every other box carries none. A
machine install runs `openabstractions host sandbox-roots grant` as
LocalSystem after the files are in place: one non-inherited entry on the
system drive's root and one on the profiles folder, `SYNCHRONIZE` and
`FILE_READ_ATTRIBUTES` on the folder itself and nothing it holds, for each
declaring app's capability. The provider kit's `roots_windows.go` is the one
writer: it uses `SetKernelObjectSecurity`, which changes that folder alone;
icacls and `SetSecurityInfo` would re-propagate inheritance through the whole
drive. grant first takes back the entries of capabilities its machine record
(`%ProgramData%\abstraction\sandbox\roots.json`) lists and no declaration
names, and the entry every sandbox carried before 0.9.0. `host sandbox-roots
revoke` runs on a real removal and on the rollback of a fresh install, and
removes each entry by SID, rights and flags; a successor's upgrade keeps them.
`host sandbox-roots show` reports both folders without an administrator. Each
action returns its verdict: a failure names the folder and the capability,
fails the installer step and is also logged to
`%ProgramData%\abstraction\upgrade-v1\installer-actions.txt`. A revoke that
failed keeps the capability in the record, and the next install removes the
entry. A per-user install writes neither entry; the sandboxed start then names
both folders and the official CLI stops at `lstat 'C:\'`. The account's own
folders above a granted path are granted per session and removed at its exit.
Removing the entries altogether, once OpenCode's native-realpath fix is
released and pinned, is a 0.10.0 ticket.

**The protected-operation helper (installed for everyone only).** A machine
install also places `tools\openabstractions-system.exe`, the one program OA
raises a Windows administrator prompt for, after the person's yes in OA's own
prompt (facade FAC-H1..FAC-H4). Its only operation reads one bounded page of
the Windows Security log (logging LOG-N1). It sits under `Program Files`, where
only administrators can change it, and the runtime and the Panel refuse to use
a copy anywhere else. A per-user install leaves it out, and the Security log
then stays refused with a sentence naming the machine-wide installation.

## Features

| feature | `ADDLOCAL` name | default | what it is |
|---|---|---|---|
| Background service | `Service` | on, cannot be unticked | `openabstractions` and its windowless link `openabstractionsw`, and whatever starts the runtime host: a per-user service for everyone, a Startup shortcut for just you |
| Examples and the panel | `Tools` | on | three examples that run `openabstractions status`, `download` and `jobs` against this install, plus Abstraction Panel |
| Add to PATH | `Path` | on, a tick of its own | `tools\` on `PATH`; untick it and the programs are still installed |
| Find existing models | `LocalStores` | on | `inventoryd`, the `abstraction.storage/inventory-source@1` provider, and the declaration file that declares it |
| Local chat | `ModelHost` | on | `modelhostd`, its lender `residencyd` (model residency, when the build has it) and, on Windows x64, OA's 27-file llama.cpp b10825 Vulkan bundle (24 publisher files and the app-local Visual C++ runtime) for Setup to stage after approval; Windows ARM64 has the provider but no reviewed bundled engine |
| Assistant connection (MCP) | `McpGateway` | on | `openabstractions-mcp`, the local stdio MCP server |
| Developer files | `Developer` | off | `USING.txt` with the Go module paths and client package names, and the optional curl adapter header when a build carries it |

A provider is a separate process the runtime launches or attaches to, and it
versions with the runtime it serves. Each one is a feature of this package
rather than an installer of its own (`VISION.md` 2026-09-22). The feature
places the program in `tools\` and its declaration file in
`tools\declarations\`; the runtime reads that directory at start and lists
what it finds as declared by the installation. Removing the feature removes
both, so no declaration outlives the program it named. An operator who
withdraws one has that withdrawal recorded in the runtime's own state, and
reinstalling the feature does not bring the provider back.

A declaration file names its program the way the Panel is named: a file name,
resolved beside the installed runtime. The install folder is chosen when the
package is installed and cannot be written into a file the package carries.
`validate.py` fails a declaration whose program is not a file the same feature
installs beside the runtime.

**Find existing models** (`LocalStores`), on by default. `inventoryd` reads Ollama, Hugging
Face, Lemonade, LM Studio, ComfyUI, FastFlowLM, Jan, StabilityMatrix, Pinokio,
SwarmUI and the ASUS AI apps, and reports what each one holds
and which program's own index says it uses each thing. It reads listings,
sizes and index files; it hashes nothing and writes in no store. Reading is
the line the rights model draws and it is the line this default follows. The
declaration accepts every store name those adapters fix (`snapshot.Stores`);
the runtime serves a described
store only when an `abstraction.storage/inventory.provide` rule for it exists
as well. The runtime writes that rule for the installed `inventoryd` on each
declared store when it reads the declaration, and leaves a rule the person
already set, a deny included. Operator programs hold
`abstraction.storage/inventory.read` on the composed inventory by
installation, which Setup uses to find a model the machine already holds.
They also hold `abstraction.storage/content.read` on exactly the SHA-256 of
each model file Setup's reviewed catalog pins, so the inventory shows Setup
a hashed copy of one; every other digest stays unreadable to them.

**Local chat** (`ModelHost`), on by default in this Windows package. On x64, the MSI carries
`tools\engines\llama-b10825-oa-win-vulkan-x64.zip`, a deterministic bundle
derived from the reviewed publisher archive. It holds only the 27 files that
`modelhostd` permits in the staged engine directory: 24 publisher files,
including the LLVM notice, and the 3 Microsoft Visual C++ runtime files the
publisher's build imports, deployed app-locally because a clean Windows lacks
them. The publisher's RPC server and command-line tools are absent. The
derivation receipt and publisher MIT license sit beside it. Setup checks the
bundle against the provider's separate exact size and SHA-256 pin, then stages
the engine after the person approves the chat setup. The original publisher
ZIP lacks the runtime and is refused as an install source.
`build.py` refuses a package in which any staged program, library or engine
bundle member imports a Visual C++ runtime DLL that is not beside it
(`runtime_imports.py`).
The MSI does not start or install the engine, and it carries no model. On
Windows ARM64 the ModelHost feature still installs `modelhostd`, but there is
no reviewed ARM64 engine archive or default chat engine to stage. Calls made
before an engine is staged refuse with `engine:none`. `modelhostd` serves
chat and embeddings from a model file this machine holds on that pinned build,
and video on the pinned stable-diffusion.cpp `sd-server`. It serves them
through the runtime like any other provider and holds each residency under a
lease of `abstraction.resource/leases@1`, which lets the card be asked back. Its
PyTorch video and image engine runs on a PyTorch environment the person
supplies and is moving to its own provider module
([contract](https://github.com/openabstractions/abstraction-provider-modelhost/blob/main/CONTRACT.md)).
Its declaration is written by `openabstractions models host` rather than by
this package, because the hosted object and staged engine path are selected
at setup time; nothing runs until a model is hosted. When the declaration
lands, the runtime writes the program two
rules: `abstraction.resource/hold` on `card:0` and on `awake`. Deny the card
rule and the host holds nothing. The provider-held wake is 0.4.0's stated
provisional exception, which a wake lease held for the requesting
application replaces after research (VISION 2026-10-02).

**Catalog engines install on their own** (owner 2026-11-28). The core
carries no app or engine the Panel's catalog offers
(`catalog_components.json`). `validate.py`, `build.py`, the Setup builder and
the POSIX packager refuse a core package that carries one. Each catalog
engine has its own Windows x64 installer, built by
`engines/build_engine.py` from `engines/engines.tsv`:

    py -3.12 installer/engines/build_engine.py --engine lemonade --version X.Y.Z --out DIR

"Lemonade Image for OpenAbstractions" places `lemonaded.exe` and its
declaration `lemonade-image.json`, and "Diffusers Image for OpenAbstractions"
places `pytorchd.exe`, in the installed core's `tools\` folder and scope:
everyone's installation when the machine has one, the account's otherwise.
The program has the standing of every program in that folder, and the runtime
reads the declaration as the installation's. Installing an engine starts
nothing and downloads no model; Setup in the Panel installs the engine's
backends and models after the person agrees. Setup finds the engine by its
program beside the Panel and, when it is missing, names its installer. An
upgrade from 0.8.1 removes the `lemonaded.exe` the old core carried and
leaves the engine and models it set up; installing Lemonade Image for
OpenAbstractions brings the provider back to them. Removing the engine
package runs `lemonaded engine unlock` first, as the core's removal did.

Each engine package carries its provider module's own version and installs on
a core of its `min_core` or newer; it finds the core by the core MSI's
UpgradeCode and refuses an older core, or none, with one sentence naming the
version it needs (decisions/RULING-2026-11-28-engine-installers.md). Its
provider repository's release run publishes it on that repository's releases
page, the `download` column. `build_engine.py --panel` writes that page and
`min_core` into the shared table (`mcp-gateway/product/
engine_installers_generated.go`), and the Catalog row of a missing engine
names its installer with a "Get engine" button that opens the page.
`engines/release_engine.py` is that release run's build and sign (`--sign
none|stub|certum`; it signs the program, packages it and signs the MSI) and
writes `engine-release.json` and `SHA256SUMS`; attaching them to the release
needs the owner's yes. `release/preview.py` builds every engine package beside
the core (`engines/preview_steps.py`), and its Sandbox check installs Lemonade
Image for OpenAbstractions on the fresh core and on the upgrade from the
previous release.

**Assistant connection (MCP)** (`McpGateway`), on by default. `openabstractions-mcp` is a local stdio MCP
server an assistant starts by its absolute path; the runtime never starts it,
and it ships no declaration. Installing it grants it nothing. Its rights are
the Panel's kind — rules an operator writes for one exact executable path —
and `mcp-gateway/README.md` names them: `abstraction.facade/application.read`
on each `app:<name>` it should see, `abstraction.router/inventory.read` on
`abstraction.router/inventory`, `abstraction.inference/complete` on each
`host:<name>` it may use, and `abstraction.job/acceptance.submit` on
`abstraction.job/acceptance@1` for durable work. Do not copy the runtime's own
broad installation grants onto it.

## OpenAbstractions Setup

`OpenAbstractions-Setup-<version>.exe` is a WiX Burn bundle that installs this
package and, as one optional step, the showcase applications' own per-user
MSIs (VISION 2026-10-06). `apps/build_app.py` builds an application MSI from
the release's application ZIP and `adopters/<app>/application-manifest.json`;
it installs to `%LOCALAPPDATA%\Programs\OpenAbstractions\apps\<id>` and starts the
Panel the core package records, where the person confirms the registration.
It reads that Panel only from the registry, never from the command line.
The application's MSI owns these program and manifest files independently of
the runtime's resettable state under `%LOCALAPPDATA%\openabstractions`.
Without OpenAbstractions it refuses and names the release page,
https://github.com/openabstractions/redist/releases/latest; it downloads
nothing.
`apps/build_bundle.py` builds the bundle from a chain file that pins every
package by SHA-256 and size. The shared preview/release command
(`build_bundle.setup_command`) projects the core-only Setup chain;
application packages install from the Panel Catalog. The bundle's strings
come from `bundle.wxl`, which the builder writes from the pinned
HyperlinkTheme strings with Setup's own words in place
(`build_bundle.STRINGS`). After the build it reads the bundle's own manifest and checks
the chain order and each package's size and SHA-512 against the pinned files.
These build helpers produce unsigned development fixtures. The hosted release
workflow signs each MSI before this helper pins the chain, then signs the Burn
engine and outer Setup through `windows_signing.py`. Required final verification
and promotion bind the exact signed bytes and public certificate policy.

    py -3.12 apps/build_bundle.py --chain chain.json --bal-ext WixToolset.BootstrapperApplications.wixext.dll --util-ext WixToolset.Util.wixext.dll --upgrade-binary payload/tools/openabstractions.exe --actions-dll oa_bundle_actions.dll --actions-receipt native-receipt.json --actions-receipt-sha256 <admitted-sha256> --out out

Before using a development bundle:

- **Scope preflight:** `py -3.12 apps/build_bundle.py --installed-scope`
  reports an installed OpenAbstractions the per-machine core cannot upgrade.
- **Upgrade over the previous preview:** install the new bundle over the
  previous one with no uninstall first. A fresh install plans every core
  feature from its default; only an upgrade plans them from the installed
  core, and a feature that core never registered takes its fresh default.
- **Finish:** the success page shows **Finish** and the ticked **Open
  OpenAbstractions** box, with no other launch button. Finish opens the setup
  question on a fresh install and the Panel when setup is already done. Try
  Finish ticked and unticked after an install, a change and a repair: each
  press closes Setup. The page has no other close button, so a Finish that
  leaves Setup open means only the window's X closes it.

The bundle installs this package per-machine, with one administrator prompt,
like a redistributable, and the runtime serves every account (owner,
2026-10-06). Its core chain uses `ForcePerMachine` to pass `ALLUSERS=1` to the
dual-purpose MSI. The application MSIs stay per-user, and each
prefers the Panel a machine-wide installation records over a per-user one.
Run on its own, this package still defaults to Just me.
Windows Installer upgrades within one installation context only. When Setup
installs the core and finds a per-user core of this account, it removes that
product with no window before its chain executes, then installs per machine
(install-scope ruling C, 2026-11-22). The removal deletes the per-user program
folder and its start entries; the account's state under
`%LOCALAPPDATA%\openabstractions` and `%APPDATA%` stays. When the removal
fails, Setup stops before it changes anything and its log names the product.
The bundle asks for administrator rights whenever it needs them and never
fails with access denied (owner, 2026-10-31): every per-machine package in this
per-user bundle is cached only while it runs (`Cache="remove"`), inside the
elevated step Burn starts for it.
The core is a permanent, visible package of the bundle, like a redistributable:
removing or upgrading a bundle never uninstalls it, and the person removes it
from Apps.

**Settings → Apps shows one entry, OpenAbstractions** (owner, 2026-10-31):

| Registration | In Apps | Removed by |
|---|---|---|
| OpenAbstractions (the core MSI) | shown | Apps; removes the runtime and Panel for every app |
| OpenAbstractions Setup (the bundle) | hidden: modify and remove disabled, so Burn registers it as a system component | nothing to remove: it carries only the permanent core |
| an application's OA integration, such as OpenCode with OA | hidden | its independent Catalog installation/removal owner |
| an official application, such as OpenCode | its own entry | its own uninstaller |

The hidden bundle stays registered, so the next Setup upgrades it and keeps
its package cache. After the core's removal, an application's OA integration
stays installed and says OpenAbstractions is unavailable in the application.

The screens the person sees, one per state:

- First install: "Read the license terms." with its link, the "I agree" box, **Install** and **Cancel**.
- Already installed (a registered bundle run again): "OpenAbstractions is installed", the caption "To remove it, open Settings > Apps > Installed apps.", **Repair** and **Cancel**.
- Progress: "Installing OpenAbstractions", the package being installed (first "Preparing…"), the progress bar and **Cancel**. While Windows checks the core installer before its first progress, which took about two minutes with Smart App Control on, the line reads "Windows is checking the installer…" over a moving bar. **Cancel** asks "Cancel installing OpenAbstractions?".
- Files in use: "Close these apps to continue:", then "Close them and reopen them afterwards" or "Keep them open and restart later".
- Success: "OpenAbstractions is ready" (after a repair, "OpenAbstractions is repaired") and **Finish**. After an install, change or repair, a ticked **Open OpenAbstractions** box sits above it. Finish closes Setup and opens the Panel in the installing account when the box is ticked. Model setup starts from Models or an app request. **Restart** appears only when Windows needs one, and then the box does not. The box is also hidden while Setup runs as administrator, where the setup step refuses to run. Each press of Finish writes one line to the Setup log: `Finish opened OpenAbstractions (--finish --update)`, `Finish closed Setup without opening OpenAbstractions`, or the launch error.
- Failure: "OpenAbstractions wasn't installed", "Try again. The log file shows what went wrong." with the log link, the error message, **Close**, plus **Restart** only when Windows needs one.
- Restart, when Windows needs one: "Restart your computer to finish."

## Commands

`openabstractions` is the one command. `openabstractions download` submits a
download to the installed runtime and copies the result out;
`openabstractions jobs list|show|wait|cancel|result` observes and controls the
work it submitted; `openabstractions status` reports readiness. None of them
names a store: they resolve the runtime's services the way an application does.
`jobd`, `jobdw`, `dl`, `jobctl` and the Python file-store packages leave the
package in 0.2.0 ([docs/REMOVED.md](https://github.com/openabstractions/abstractions/blob/main/docs/REMOVED.md)).

    msiexec /i abstraction-x64.msi

    msiexec /i abstraction-x64.msi /qn ADDLOCAL=Service,Tools,Path,LocalStores

    msiexec /i abstraction-x64.msi /qn ADDLOCAL=ALL REMOVE=Developer

Add a feature to an installation that does not have it:

    msiexec /i abstraction-x64.msi /qn ADDLOCAL=McpGateway

Settings → Apps offers Uninstall alone for this package (`ARPNOMODIFY`), and
Setup repairs it. Nothing here is advertised and nothing is permanent, so a
feature left out today is added later without reinstalling the product, and
`REMOVE=LocalStores` takes a feature away with its declaration file.

`APPLICATIONFOLDER=` overrides the install folder. `ALLUSERS=1` asks for the
machine scope.

The `openabstractions` console command also runs individual capabilities in
the foreground: `openabstractions serve logging`, `openabstractions serve
config` and `openabstractions serve router-v1`. The installed runtime supervises
its configured capabilities without them.

## Uninstall

Remove the product from **Settings → Apps** (search **Abstraction**), or run:

    msiexec /x abstraction-x64.msi

Add `/qn` for a silent removal. A quiet removal can report success while a
reboot is still pending; [QUALIFICATION.md](QUALIFICATION.md) records the
observed case and how the removal log shows it.

Antivirus, an indexer or a provisioning daemon can hold a product file for a
moment, and Restart Manager cannot close such a program. Before Windows
Installer checks for files in use, a removal waits up to 20 seconds, with
backoff, while a service or critical process outside OpenAbstractions holds a
file of the installation (`service await-release`). When one still holds a
file, the removal goes on and the person reads "<program> is using
OpenAbstractions files. Restart your computer to finish removing
OpenAbstractions." in a window under the full installer UI, and in
`installer-actions.txt` always.

The model host and the Lemonade image provider make the engine folders they
install read-only for the account (inference CONTRACT.md INF-F3), and removal
leaves those folders as user data. Before either program goes, a removal of
its core feature or engine package runs `modelhostd engine unlock` or `lemonaded engine unlock` as
the removing user, which gives that account's engine folders back so they can
be deleted. Other accounts' folders stay read-only; each account can run the
same command before the removal. A successor's upgrade runs neither, and a
failure never stops the removal. An elevated removal of a per-user install
skips both commands and leaves the engine folders locked; run
`modelhostd engine unlock` and `lemonaded engine unlock` unelevated before it.
A removal rolled back after the unlock, or followed by a new install, leaves the
engine folders writable. The model host's next start hashes its engine folder
and makes it read-only again when every file matches the pin. The Lemonade
provider's next launch refuses its folders, and Setup offers the Lemonade step
again.

A machine removal runs `openabstractions service remove-sandboxes
--all-accounts` and then `openabstractions host sandbox-roots revoke` as
LocalSystem before the files go. The first reaches every account: each
account's sandboxes are listed in `%ProgramData%\abstraction\sandbox\accounts`
(provider kit KIT-S9), and the command removes every entry naming a listed
sandbox's container from each recorded path and everything below a folder
grant. It adds nothing and restores no snapshot, and it skips and names a
record an account forged. The second takes the sandbox root entries back (see
[Scope](#scope)). An object either cannot change names its path and fails the
removal. Run `icacls C:\` before and after to see the root entries
go. Once the removal commits, `openabstractions service remove-sandboxes
--records` deletes `%ProgramData%\abstraction\sandbox` as LocalSystem,
following no link, and names each object it cannot delete in
`installer-actions.txt`. A failed or rolled-back removal keeps the folder for
the next install's repair. Each account's AppContainer profiles stay with that
account until its own removal.

Before Windows Installer creates its folders, a machine install runs
`openabstractions service repair-machine-folder` as LocalSystem. Any account
can create `%ProgramData%\abstraction` first and own it. The command moves
such a folder, or a link or file in its place, aside as itself to
`abstraction.untrusted-<time>` and creates a new folder that Administrators
own, with the installer's access list. A handle the other account kept open
then names the moved folder. An administrator's folder keeps its place: it
gets the installer's access list, and each child no administrator owns is
moved aside the same way. A child that cannot be moved fails the install. The
command deletes nothing, follows no link and names each change in
`installer-actions.txt`.

A sandboxed session takes its own grants back at exit. A session that crashed
and was never opened again leaves its manifest in the account's runtime state
(`apps\<app>\sandbox.json` or `boxes\<app>\<workspace id>\sandbox.json`).
Before the program goes, a real removal runs `openabstractions service
remove-sandboxes` as the removing account. That command removes each leftover
sandbox using its manifest's recorded access lists: the file grants, the
attribute entries on the account's own folders and the profile. A sandbox a
session still runs in is left for that session to remove. A manifest whose
snapshots cannot be restored is narrowed instead: every entry naming its
container goes. Only a sandbox whose entries remain fails the removal. The command refuses an elevated token with one line: a manifest is
data in the account's own folder, and restoring its snapshots with
administrator rights would let a forged one set any access list. Under a
machine removal the all-account sweep above takes every account's grants back
instead, narrowing only.

## Upgrade

Setup closes OA's own identified processes before Windows Installer starts.
It does this under the upgrade exclusion, which the MSI continues through a
per-run chain token. The package stops nothing. Restart Manager reports only
other applications. It stays on (`MSIRESTARTMANAGERCONTROL=0`,
`MSIRMSHUTDOWN=0`). The early script, flushed by an
`InstallExecute` before any file is replaced, holds the upgrade exclusion
(`service begin-upgrade`), registers its release at commit (`service
end-upgrade`) and registers the rollback activation (`service start --related`
per-user, `service start --machine` for everyone). While the exclusion is held,
`start`, `serve supervisor` and `service upgrade-check` from the folders being
replaced exit 1 and name the upgrade exclusion, and SDK activation reports an
upgrade in progress. The Panel and the presenter started from those folders exit
3 before they open anything, so a copy started after the early stop never
reappears in Windows' files-in-use question.
The rollback activation releases the record and runs the previous version's own
activation: `jobdw.exe start --runtime` for 0.1.6 and 0.1.7,
`openabstractionsw.exe start` from 0.2.0, and `sc start` of stopped per-session
instances for everyone. Restart Manager restarts a host that registered for
restart when the transaction ends; that and `StartUserRuntime` meet at one
endpoint and one of them exits. Every installer command appends its failure to
`upgrade-v1\installer-actions.txt` beside its scope's exclusion record, because
Windows Installer discards custom action output.

Running the bare MSI with msiexec retains Windows' files-in-use handling.

When a package finds files in use, the Setup log names the package, the
holders Windows reported and the answer:
`OpenAbstractions: package <id> reports files in use (Restart Manager, answer
<n>): ...`.

This change's upgrade journeys are requalified from the latest predecessor
build only; older predecessors are not requalified. The disposable full-UI
journey first checks that the Burn log carries the per-run token on the early
ExePackage command line; propagation to the elevated engine remains pending
that separate run. No own/foreign-holder installed journey runs on the owner's PC.

`RemoveExistingProducts` runs after `InstallFinalize`: the predecessor is removed
once this version is committed, so a failure at any earlier point leaves the
previous version installed, registered and restartable. The predecessor's own
uninstall then runs in its own transaction, which removes its `jobd.exe`,
`dl.exe` and `jobctl.exe`; a shipped 0.1.5 or 0.1.6 also deletes the shared
service on its way out. Nothing deferred can run after `InstallFinalize`, so a
machine upgrade registers the host from `RegisterSupervisorAfterRemoval`, an
immediate checked action scheduled after the removal, and the in-transaction
`RegisterSupervisor`/`RollbackSupervisor` pair is limited to installs with no
predecessor. Per-user activation follows that action.

Downloads a predecessor's `dl` or `jobd` left unfinished in the legacy job store
(`%USERPROFILE%\.abstraction` by default) are abandoned at upgrade. Their
records and partial files stay where they are; nothing reads or finishes them,
and removal leaves them as user data.

## Returning to 0.3.x

The 0.4.0 runtime writes its permissions to
`%LOCALAPPDATA%\openabstractions\runtime-v1\rights\decisions.json` as
`rights-decisions@7`, which holds the "Defaults for all apps" switches. A
0.3.x runtime reads only `rights-decisions@2`. It keeps running with that file
and answers every permission check `unavailable`: no app is allowed anything
and the Panel cannot change a rule. Removing 0.4.0 leaves the file in place,
and a 0.3.x installed afterwards meets it.

Installing 0.4.0 or later again restores every rule and answer the file holds.
To stay on 0.3.x, rename the `rights` folder beside the file, for example to
`rights-0.4`, while no runtime is installed: after removing 0.4.0 and before
installing 0.3.x, or after removing 0.3.x again. The next 0.3.x start writes
its installation rules into a new `rights` folder. The rules and answers
recorded under 0.4.0 stay in the renamed folder. Renaming it back while no
runtime is installed, then installing 0.4.0, returns them and discards what
was set under 0.3.x.

Credentials need the same step. A state first created by 0.4.0 keeps its
secrets in DPAPI-sealed files under `credentials\items`, bound by the file
`credentials-windows-backend` beside the `credentials` folder. A 0.3.x runtime
reads secrets only from Windows Credential Manager, so it would report every
credential registered under 0.4.0 as `lost`. Move the `credentials` folder and
the `credentials-windows-backend` file aside together with `rights`, for
example to `credentials-0.4` and `credentials-windows-backend-0.4`, at the
same time and with no runtime installed. Moving all three back before
installing 0.4.0 again returns the credentials.

Questions need it too. The 0.4.0 runtime keeps apps' questions and the record
of every answer in `asks\application.json` as `asks-application@9`; 0.3.x
reads only `asks-application@1`, and an earlier 0.4.0 build only up to
`@8`. Such a runtime refuses the whole file and starts without its question
service: no app can ask, no question is shown and none can be answered, while
everything else runs. Move the `asks` folder aside with the others, for
example to `asks-0.4`, with no runtime installed; the older runtime starts a
new one. Moving it back before installing this version again returns the
pending questions and the answer record.

For 0.8, the same file is written as `asks-application@12`. Version `@10`
added program fingerprints; `@11` keeps a typed responder's actual answering
program; `@12` records canonical native ownership for new application, choice
and notification admissions. Existing records retain their original ownership.
Canonical versions `@1` through `@11` remain readable and migrate on
their next edit. A runtime that understands only an earlier profile refuses
the newer file and starts without its question service. Before downgrading,
move `asks` aside with the other folders as above, for example to `asks-0.8`,
with no runtime installed. Moving it back before installing 0.8 again returns
the retained questions and answer record.
