# OpenAbstractions Linux release signing

The OpenPGP primary fingerprint is `E8FFC69027CE1B87A27E45F2FD8E120B98954D8E`.
The owner approved this public key in OA 4971. The binary public keyring
`release-key.gpg` has SHA-256
`d5bc54032438aa9bcbdb8aa5967db44267f8ba54a3eb16530e46a061dac3d834`.

The Linux package ruling (`decisions/RULING-2026-11-28-linux-packages.md`)
assigns the signing key to the protected Redist `signing` environment.

## Release-owner consent

The selected native cut rechecks the completed rehearsal, acknowledged
`candidate_artifacts` intent, and frozen files. Its signing step precedes the
read-only promotion preflight. It derives an envelope with the qualified
Redist parent, protected workflow, one-use native claim ID, and file pins.

The release owner personally runs the existing command in their attached
Windows terminal.

```powershell
py -3.12 scripts/oa.py release-run --resume CUT_ID
```

The first call records the challenge. Resume the same cut and type the short
cut ID at the controlling-console prompt after checking the exact cut, parent
and envelope hashes, and file count. The native journal binds that answer to
the current signing claim before the first staging or dispatch effect.
The runner authenticates the pinned GitHub owner before the prompt and after
the answer, then records that owner with the consent. The signing step
reauthenticates the same owner before consuming the approval.
The runner discards queued console input immediately before the prompt and
refuses redirected or headless input. OA 5001 accepts same-user console-key
injection as a residual risk for 0.9.0.

The Redist `signing` environment admits the exact `release/0.9.0` branch. The
workflow pins both `GITHUB_ACTOR` and `GITHUB_TRIGGERING_ACTOR` to the approved
owner. Redist reads back the envelope and the native claim for one exact
Actions run and its first attempt. It checks the reconstructed checksum
document before importing the key. Redist returns the exact signed artifact
and public-key verification proof for the native terminal receipt.

The native checkout retains its private journal, file paths, and terminal
receipt. Each verified claim settles by restoring its exact claim child to the
qualified parent on the same release ref before another claim can stage.
One confirmation covers the exact claims shown in carrier, adopter MSI,
and Linux order. A claim derived later needs a fresh confirmation. The
current native signing step owns the Linux claim.
Public promotion awaits signature intake. Approved runner pins and live
signing are pending.

## Install a signed release

Obtain the following from the exact `openabstractions/redist` source commit
identified by the release website. The release tag must resolve to that commit.

- `posix/linux/install.sh`
- `posix/linux/verified_install.py`
- `posix/linux/release-key.gpg`

Keep those files together with their original names. Separately download
`openabstractions-0.9.0-linux-x64.tar.gz`, `SHA256SUMS` and `SHA256SUMS.asc` from
the matching GitHub release assets into one directory. Run the bootstrap as
your regular user with Python 3.12 or later available.

```sh
sh ./install.sh --archive ~/Downloads/openabstractions-0.9.0-linux-x64.tar.gz
```

The bootstrap verifies the detached signature over the checksum list with its
own OpenPGP verifier and the release key pinned in the bootstrap. It then checks
the archive against the list before extraction. It refuses a missing or invalid
signature, and it needs no system GPG.

The release key must be unexpired at install time. Its self-certification
expires on 2029-12-01 at 16:16 UTC. Renew the expiry and publish the updated
`release-key.gpg` before that date, because every published bootstrap refuses
an expired key.
