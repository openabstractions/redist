OpenAbstractions 0.9.0 includes the shared runtime, the Panel and tools built
from pinned module versions. Release assets and installation steps are listed below.

[Windows Setup](https://github.com/openabstractions/redist/releases/download/v0.9.0/OpenAbstractions-Setup-0.9.0.exe)
· [All release assets](https://github.com/openabstractions/redist/releases/tag/v0.9.0)
· [SHA256SUMS](https://github.com/openabstractions/redist/releases/download/v0.9.0/SHA256SUMS)

## Release 0.9.0

Changes since 0.8.1. 0.9.0 ships for Windows and macOS. Linux packages come
with 0.9.1.

- **Install engines and app integrations on their own.** Setup installs the
  runtime and the Panel. The Lemonade and PyTorch engines come from their
  provider releases as `OpenAbstractions-Lemonade-0.9.0.msi` and
  `OpenAbstractions-PyTorch-0.9.0.msi`. The ComfyUI and OpenCode integrations are
  attached to this release. The Panel's Catalog installs each of them. An
  application that adopts OA can bring the runtime along in its own installer.
- **Connect apps through an OpenAI-compatible address.** The Panel shows the
  address and copies it for the app you are connecting.
- **Keep models on a NAS.** Models can be read from a NAS share and removed from
  this PC while they stay available there.
- **Message agents across chats.** Claude, Codex and OpenCode chats send each
  other messages and answer questions through OA.
- **Keep chats connected through an update.** Open agent chats reconnect by
  themselves after an OA upgrade.
- **See unexpected permission changes.** When saved permissions change outside
  OA, the Panel's Activity page reports "Permissions changed unexpectedly".

### Application and SDK changes

- Client packages are published to PyPI (`abstraction-rights`, `abstraction-job`,
  `abstraction-config`, `abstraction-download` and `abstraction-ipc`) and to npm
  under `@openabstractions`. `@openabstractions/ipc` installs its native library
  for your platform as an optional dependency.
- Go modules are tagged `v0.9.0`.

**Known limits.** **Remove** cannot delete files that require Administrator
access. On Windows, an ordinary runtime host starts when an application needs it;
after a host exits, the next request starts it again. Smart App Control can block
supplier programs, including the bundled llama.cpp engine and parts of the
official OpenCode installer. OA reports the refusal, and the affected model or
installation remains unavailable.

The redistributable carries native programs and the Windows app packages listed
below. Package publication, signing and installed checks are reported by the
release's attached facts and checksums.

## Updating application code

Use named constants for closed options and an enum's `String()` method when a
Go wire word is needed. A Go `string(value)` conversion produces a Unicode
character from the numeric enum value. Existing JSON wire words stay
unchanged. Extensible catalogues retain unknown words. Inference guarantees
have named constants; unsupported guarantees receive a typed refusal before
provider work begins. Match client package versions to the release's module
pins.

## Candidate build targets

[`tools.tsv`](https://github.com/openabstractions/redist/blob/v0.9.0/tools.tsv) names the module versions and packages consumed by the
build workflow. These are workflow build targets, not a promise that every optional
program appears in a final asset; installer feature selection can omit optional
components.

| Program | Role | Build targets |
|---|---|---|
| `openabstractions` | Runtime host and CLI | Windows, Linux, macOS |
| `openabstractionsw` | Windowless Windows runtime host | Windows |
| `Abstraction Panel` | Runtime status and control UI | Windows, macOS |
| `inventoryd` | Local model-store inventory provider | Windows, Linux, macOS |
| `modelhostd` | Local model-file provider | Windows, Linux, macOS |
| `openabstractions-mcp` | stdio MCP gateway | Windows, Linux, macOS |

The POSIX installer includes local-store inventory by default. Model host and
MCP gateway are optional selections. Windows selections follow MSI feature
configuration.

## Installing

**Windows.** Compare `OpenAbstractions-Setup-0.9.0.exe` with `SHA256SUMS`, then
run it. Setup installs the runtime and the Panel. The Panel's Apps Catalog
installs the engines, installs OpenCode through its official installer and adds
the OpenAbstractions integration to an existing ComfyUI. Install ComfyUI from its official source
first. `opencode-0.9.0.msi` and `comfyui-0.9.0.msi` are the integration packages
the Catalog uses; they are also attached to the release.

OpenAbstractions downloads the `pytorch-*-inputs.zip` and `pytorch-*-source.zip`
files, their manifest and the `vc-runtime-*.zip` when needed. These support files
need no manual installation.

The direct core installers are `abstraction-0.9.0-x64.msi` and
`abstraction-0.9.0-arm64.msi`. For an MSI, the default *Just me* scope installs under
`%LOCALAPPDATA%\Programs\OpenAbstractions` without administrator rights.
*Everyone* installs under `%ProgramFiles%\OpenAbstractions` and requires
elevation. Programs live in `tools\`; runnable examples live in `examples\`.

**Add to PATH is optional.** Select it to use the commands from a new terminal;
leave it unchecked to invoke them by full path. A *Just me* install starts the
runtime immediately. Subsequent Windows sign-in registration follows confirmed
Applications and their conditional login policy. The runtime host restarts a
runtime that fails, and the next
`openabstractions start` or application that needs it starts a host that exited.
An elevated install registers a Windows per-user service. In 0.8.0, ordinary
user requests start the runtime host detached; Windows does not restart that
host automatically after a crash. The next request starts it again. Uninstall through
Windows' installed-apps settings or `msiexec /x <package.msi>`.

**Linux.** 0.9.0 carries no Linux package. Linux packages come with 0.9.1.

**macOS.** When attached to the release, the universal `.pkg` carries both
x86_64 and arm64 programs and installs for the current user. Consult the
appended asset/signing state before downloading: a successful build alone does
not mean a package was signed, notarised or attached.

## Checking what you downloaded

Download [SHA256SUMS](https://github.com/openabstractions/redist/releases/download/v0.9.0/SHA256SUMS)
beside the 0.9.0 assets. In that folder:

    sha256sum -c --ignore-missing SHA256SUMS

In PowerShell, a single-file comparison can use:

    (Get-FileHash OpenAbstractions-Setup-0.9.0.exe -Algorithm SHA256).Hash.ToLower()
    Select-String -SimpleMatch OpenAbstractions-Setup-0.9.0.exe -Path SHA256SUMS

Checksums establish agreement with the published checksum file, not independent
proof of origin. Signing, notarisation, attached assets and platform verification
must be read as per-release facts. The **Signatures** section appended below
states the signing outcome; consult the linked release build for its install
and uninstall checks. Building an architecture does not prove installation on
that architecture. Do not infer a Windows install result from Linux verification,
or an installed macOS service from a signed package.


## Installing from an elevated session

A Windows install for your account (*Just me*) started from an elevated
administrator prompt, or from a deployment tool running elevated, stops before
any file is copied. Running the MSI with no install scope selects *Just me*, so
it is refused the same way. The runtime does not start with administrator
rights, and the message names both remedies: run the installer without
administrator rights to install for your account, or pass `ALLUSERS=1` to
install for everyone. Release 0.1.6 copied the files first and then failed
with Error 1722 / 1603.

## Downgrading to an earlier release

Job providers from release 0.1.6 and earlier cannot open a job store after
this release has retried a job attempt or recorded a lost result in it.
Downgrading to such a release then fails the storage preflight with
`unsupported owner field "Features"`. A store that never retried an attempt or
lost a result stays compatible with the earlier release.

Once this release has run, release 0.1.7 cannot open the job store: its
preflight refuses it with `unsupported storage feature journal-labels@1`,
because this release records job labels. A failed upgrade is unaffected,
because the new runtime never runs and 0.1.7 keeps working. Reinstalling 0.1.7
after this release has run leaves accepted work unavailable until this release
is installed again.

## Limitations

- `openabstractions download` and `jobs result` move a result through the
  runtime in 64 KiB exchanges; a large model takes many exchanges.
- Removal preserves user data. Resume across upgrades depends on the job and provider;
  retained-data checks alone do not establish transfer recovery.
- CI runner checks do not establish behavior on every user's machine.

## Source

Programs are built from public modules; packaging does not build them from a
private source tree.

- [abstraction-download](https://github.com/openabstractions/abstraction-download)
- [abstraction-job](https://github.com/openabstractions/abstraction-job)
- [abstractions: service host and panel](https://github.com/openabstractions/abstractions)
