#!/bin/sh
# Abstraction, per user, no root. Installs into your home directory and
# registers a systemd *user* service for the shared runtime, matching the
# Windows package, which is per-user with no elevation for the same reason: the
# runtime that finishes your accepted work runs as you.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ "${1-}" = --archive ]; then
    shift
    [ -f "$here/verified_install.py" ] || {
        echo "install.sh: --archive requires the independently obtained release bootstrap" >&2
        exit 1
    }
    exec python3 -I "$here/verified_install.py" "$@"
fi
payload=$here/payload
legacy_share=$HOME/.local/share/abstraction
legacy_manifest=$legacy_share/MANIFEST
share_path=.local/share/abstraction
layout=legacy
if [ -d "$payload/.local/share/openabstractions" ]; then
    share_path=.local/share/openabstractions
    layout=current
    [ -f "$payload/$share_path/FEATURES" ] && [ ! -e "$payload/.local/share/abstraction" ] || {
        echo "install.sh: invalid Linux package layout" >&2
        exit 1
    }
fi
share=$HOME/$share_path
bin=$HOME/.local/bin
manifest=$share/MANIFEST
features=$payload/$share_path/FEATURES

# The optional providers of VISION 2026-09-22. FEATURES in the payload says
# which feature puts each file there and what each one's default is: a provider
# that only reads is installed unless this person says otherwise, and one that
# writes elsewhere is installed only when asked for. --with and --without name
# a feature; service, the runtime itself, is always installed and is not one
# of them.
usage() {
	echo "usage: install.sh [--with FEATURE]... [--without FEATURE]..." >&2
	echo "       optional features in this package, and their defaults:" >&2
	if [ -f "$features" ]; then
		while read -r kind feature state; do
			[ "$kind" = default ] || continue
			[ "$feature" != service ] || continue
			echo "           $feature ($state by default)" >&2
		done < "$features"
	fi
}
selected=" service "
if [ -f "$features" ]; then
	while read -r kind feature state; do
		[ "$kind" = default ] || continue
		[ "$state" = on ] || continue
		case "$selected" in *" $feature "*) ;; *) selected="$selected$feature ";; esac
	done < "$features"
fi
known() {
	[ -f "$features" ] || return 1
	while read -r kind feature _; do
		[ "$kind" = default ] && [ "$feature" = "$1" ] && [ "$1" != service ] && return 0
	done < "$features"
	return 1
}
while [ $# -gt 0 ]; do
	case $1 in
	--with|--without)
		[ $# -ge 2 ] || { echo "install.sh: $1 names a feature" >&2; usage; exit 2; }
		known "$2" || { echo "install.sh: this package has no feature called $2" >&2; usage; exit 2; }
		selected=$(printf '%s' "$selected" | sed "s/ $2 / /")
		[ "$1" = --without ] || selected="$selected$2 "
		shift 2;;
	-h|--help) usage; exit 0;;
	*) echo "install.sh: unknown argument $1" >&2; usage; exit 2;;
	esac
done

if [ "$(id -u)" = 0 ]; then
	echo "install.sh: this package is per-user. Run it as the person who will use it, not as root." >&2
	exit 1
fi
# Linux below 6.5 cannot tell the runtime which program is calling, so the
# runtime would refuse every protected call. The install stops here instead.
kernel=$(uname -r)
major=${kernel%%.*}
minor=${kernel#*.}
minor=${minor%%[!0-9]*}
case "$major.$minor" in
[0-9]*.[0-9]*) ;;
*) major=0 minor=0;;
esac
if [ "$major" -lt 6 ] || { [ "$major" -eq 6 ] && [ "$minor" -lt 5 ]; }; then
	echo "install.sh: this computer runs Linux kernel $kernel, and OpenAbstractions needs Linux kernel 6.5 or newer." >&2
	exit 1
fi
if [ ! -d "$payload" ]; then
	echo "install.sh: no payload beside this script. Unpack the tarball and run it from inside." >&2
	exit 1
fi


# Exact predecessor package bytes only, including its LF and CRLF forms.
# Changed endpoint records belong to the person and remain untouched.
retired_default_host() {
    case "$1:$2" in
        comfyui.json:3ea792ffa92b857fd72560562894b080e9d63cfd48d3bb0a489adba9d7ec48c6|comfyui.json:5e2b293cad42b4f1df5c30b39a5f19d56a868eb29ba0bbea3d0e47c2cfdb43d2) return 0;;
        lemonade.json:beb97c82132d806cd9ce18381a8590399ea283a75e5b0ebffb129303e4a0ca2c|lemonade.json:28ea4da85a22e35932b1a18d60b1157a8df1ca6fcec1cd832ed6f2de93058e6d) return 0;;
        lmstudio.json:b4e0808006e2494577db016219f02d302096f7c22ec4ed5afb53792c2650a885|lmstudio.json:8ab6e76b9a52bd6d9418a2d5e8fb702707f4ef5e44c1f608b16f0b9ac44f80ce) return 0;;
        ollama.json:37890f65cdd55fb0162104ebc718d5fafd5995afe13a4d5d5cc7bbc81068628b|ollama.json:80b9f420b68f5c4feb72a46ed73b04754cd266c979190a274a6ae884af4e1594) return 0;;
    esac
    return 1
}

[ -n "$HOME" ] && [ "$HOME" != / ] && [ "$(CDPATH= cd -- "$HOME" && pwd -P)" = "$HOME" ] || { echo "canonical user home required" >&2; exit 1; }
. "$payload/$share_path/lifecycle.sh"
desktop_path=
if [ "$layout" = current ]; then
    claim_package_home
    proposed=${XDG_DATA_HOME:-$HOME/.local/share}/applications/$desktop_name
    valid_path "$proposed" "$proposed" || {
        echo "install.sh: XDG_DATA_HOME needs a canonical directory inside the user home" >&2
        exit 1
    }
fi
valid_path "$share/uninstall.sh"
validate_manifest "$manifest"
if [ "$layout" = current ]; then
    valid_path "$legacy_share/uninstall.sh"
    validate_manifest "$legacy_manifest"
    desktop_path=$(manifest_desktop "$manifest")
    desktop_path=${desktop_path:-$proposed}
fi
command -v timeout >/dev/null 2>&1 || { echo "install.sh: timeout is required" >&2; exit 1; }
# Prepare every candidate byte and backup before replacing installed files.
# The ledger commits last; traps undo replacement failures before activation.
command -v sha256sum >/dev/null 2>&1 || { echo "sha256sum is required" >&2; exit 1; }
legacy_digest=-
if [ "$layout" = current ] && [ -f "$legacy_manifest" ]; then
    legacy_digest=$(file_hash "$legacy_manifest")
fi
new_share=no
[ -d "$share" ] || new_share=yes
mkdir -p "$share"
stage=$(mktemp -d "$share/.install.XXXXXX")
committed=no
ledger_changing=no
: > "$stage/changed"
cleanup_install() {
    status=$?
    trap - EXIT INT TERM
    if [ "$committed" = no ]; then
        restored=yes
        while IFS= read -r rel; do
            dst=$HOME/$rel
            if [ -f "$stage/backup/$rel" ]; then
                mv -f -- "$stage/backup/$rel" "$dst" || restored=no
            else
                rm -f -- "$dst" || restored=no
            fi
        done < "$stage/changed"
        if [ "$ledger_changing" = yes ]; then
            if [ -f "$stage/previous-manifest" ]; then
                mv -f -- "$stage/previous-manifest" "$manifest" || restored=no
            else
                rm -f -- "$manifest" || restored=no
            fi
        fi
        if [ "$restored" != yes ]; then
            echo "installation rollback failed; backups retained at $stage" >&2
            exit 1
        fi
    fi
    rm -rf -- "$stage"
    if [ "$committed" = no ] && [ "$new_share" = yes ]; then
        rmdir -- "$share" 2>/dev/null || true
    fi
    exit "$status"
}
trap cleanup_install EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
[ ! -f "$manifest" ] || cp -p -- "$manifest" "$stage/previous-manifest"
( cd "$payload" && find . -type f -print ) > "$stage/raw-files"
sed 's|^\./||' "$stage/raw-files" > "$stage/unsorted-files"
LC_ALL=C sort "$stage/unsorted-files" > "$stage/all-files"
# Only the files of the features this run installs. A file FEATURES does not
# name belongs to service, the runtime itself, which is always installed; a
# feature turned off here is a file that never lands and never enters the
# removal ledger.
: > "$stage/files"
while IFS= read -r rel; do
	owner=service
	if [ -f "$features" ]; then
		while read -r kind feature path; do
			if [ "$kind" = file ] && [ "$path" = "$rel" ]; then owner=$feature; break; fi
		done < "$features"
	fi
	case "$selected" in *" $owner "*)
	    if [ "$layout" = current ]; then
	        rel=$(installed_rel "$rel")
	    fi
	    printf '%s\n' "$rel" >> "$stage/files";;
	esac
done < "$stage/all-files"
: > "$stage/MANIFEST"
if [ "$layout" = current ]; then
    if ! grep -F -x -- "${desktop_path#"$HOME/"}" "$stage/files" >/dev/null ||
       ! grep -F -x -- '.local/bin/Abstraction Panel' "$stage/files" >/dev/null; then
        echo "install.sh: the Linux package must include the Panel and its desktop entry" >&2
        exit 1
    fi
    printf 'desktop %s\n' "$desktop_path" >> "$stage/MANIFEST"
fi
while IFS= read -r rel; do
    dst=$HOME/$rel
    valid_path "$dst" "$desktop_path"
    if [ "$layout" = current ] && [ -f "$dst" ] && ! owned_file "$dst" "$manifest" "$legacy_manifest"; then
        echo "install.sh: existing file is modified or has no package receipt: $dst" >&2
        exit 1
    fi
    mkdir -p "$stage/new/$(dirname -- "$rel")" "$stage/backup/$(dirname -- "$rel")"
    from=$rel
    if [ "$layout" = current ]; then
        from=$(payload_rel "$rel")
    fi
    cp -- "$payload/$from" "$stage/new/$rel"
    case $rel in .local/bin/*|*.sh) chmod 755 "$stage/new/$rel";; *) chmod 644 "$stage/new/$rel";; esac
    if [ -f "$dst" ]; then cp -p -- "$dst" "$stage/backup/$rel"; fi
    digest=$(file_hash "$stage/new/$rel")
    printf '%s\nsha256 %s %s\n' "$dst" "$digest" "$dst" >> "$stage/MANIFEST"
done < "$stage/files"
# Stop the previous installation only after validating destinations. Check
# the candidate writer before replacing payload or committing a new ledger.
managed=no
if command -v systemctl >/dev/null 2>&1 && manager show-environment >/dev/null 2>&1; then
    managed=yes
    if [ "$layout" = current ]; then
        verify_unit_ownership "$manifest" "$legacy_manifest"
    fi
    stop_installed
elif [ -f "$manifest" ] && grep -q '^timer yes$' "$manifest" ||
     { [ "$layout" = current ] && [ -f "$legacy_manifest" ] && grep -q '^timer yes$' "$legacy_manifest"; }; then
    echo "install.sh: registered user manager unavailable; payload retained" >&2
    exit 1
fi
candidate=$payload/.local/bin/openabstractions
if ! timeout --kill-after=2s 20s "$candidate" storage check; then
    echo "install.sh: candidate cannot safely open retained runtime state; installed payload retained, services remain stopped" >&2
    exit 1
fi

# Unchanged predecessor files can retire during the replacement transaction.
# Changed files remain recorded as retired, so the new uninstaller
# can recognize their ownership only if the original bytes return later.
: > "$stage/retired-paths"
retire_ledger() {
    ledger=$1
    [ -f "$ledger" ] || return 0
    while IFS= read -r entry || [ -n "$entry" ]; do
        case "$entry" in
            /*) path=$entry; hash=$(manifest_hash "$ledger" "$path");;
            'retired '*) item=${entry#* }; hash=${item%% *}; path=${item#* };;
            *) continue;;
        esac
        rel=${path#"$HOME/"}
        if grep -F -x -- "$rel" "$stage/files" "$stage/retired-paths" >/dev/null; then
            continue
        fi
        printf '%s\n' "$rel" >> "$stage/retired-paths"
        remove=no
        if [ "$layout" = current ] && [ -f "$path" ] && [ "$hash" != - ] && [ "$(file_hash "$path")" = "$hash" ]; then
            remove=yes
        fi
        case "$rel" in
            .local/bin/declarations/comfyui.json|.local/bin/declarations/lemonade.json|.local/bin/declarations/lmstudio.json|.local/bin/declarations/ollama.json)
                if [ -f "$path" ] && retired_default_host "${path##*/}" "$(file_hash "$path")"; then
                    remove=yes
                fi;;
        esac
        if [ "$remove" = yes ]; then
            valid_path "$path" "$desktop_path"
            mkdir -p "$stage/backup/$(dirname -- "$rel")"
            cp -p -- "$path" "$stage/backup/$rel"
            printf '%s\n' "$rel" >> "$stage/changed"
            rm -f -- "$path"
            echo "ok    removed retired file $path"
        else
            printf 'retired %s %s\n' "$hash" "$path" >> "$stage/MANIFEST"
        fi
    done < "$ledger"
}
retire_ledger "$manifest"
if [ "$layout" = current ]; then
    retire_ledger "$legacy_manifest"
fi
printf 'timer %s\n' "$managed" >> "$stage/MANIFEST"
while IFS= read -r rel; do
    dst=$HOME/$rel
    valid_path "$dst" "$desktop_path"
    if [ "$layout" = current ]; then
        backup=$stage/backup/$rel
        if [ -f "$backup" ]; then
            [ -f "$dst" ] && [ "$(file_hash "$dst")" = "$(file_hash "$backup")" ] || {
                echo "install.sh: existing file changed during replacement: $dst" >&2
                exit 1
            }
        elif [ -e "$dst" ]; then
            echo "install.sh: destination appeared during replacement: $dst" >&2
            exit 1
        fi
    fi
    mkdir -p "$(dirname -- "$dst")"
    printf '%s\n' "$rel" >> "$stage/changed"
    mv -f -- "$stage/new/$rel" "$dst"
done < "$stage/files"
ledger_changing=yes
mv -f -- "$stage/MANIFEST" "$manifest"
committed=yes
if [ "$legacy_digest" != - ] && [ -f "$legacy_manifest" ]; then
    validate_manifest "$legacy_manifest"
    if [ "$(file_hash "$legacy_manifest")" != "$legacy_digest" ]; then
        echo "install.sh: predecessor MANIFEST changed during replacement; retained for inspection" >&2
        exit 1
    fi
    rm -f -- "$legacy_manifest"
    rmdir -- "$legacy_share/dev" "$legacy_share" 2>/dev/null || true
fi
n=$(wc -l < "$stage/files" | tr -d ' ')
echo "ok    $n files under $HOME"
echo "ok    features installed:$selected"

timer=no
if [ "$managed" = yes ]; then
	manager daemon-reload
	# Record manager ownership before a partial registration can fail.
    # Manager ownership was committed with the candidate ledger.
    disable_retired
    # Start once, never enable: the unit stays installed for demand start, and
    # only the runtime's Applications-driven reconciler enables it at login,
    # while a confirmed app is registered (TD94). An upgrade keeps whatever
    # login state the reconciler last wrote.
    manager start abstraction-runtime.service
    manager is-active --quiet abstraction-runtime.service
    # Startup includes listener initialization; poll read-only readiness within one budget.
    timeout --kill-after=2s 15s sh -c '
        until "$1" status --timeout 1s; do sleep 0.2; done
    ' sh "$bin/openabstractions"
    echo "ok    user runtime started; status probe completed"
	timer=yes
else
	echo "note  no systemd user manager on this machine, so nothing starts the runtime"
	echo "note  in the background. Run it in a terminal you keep open:"
	echo "note      $bin/openabstractions serve runtime"
fi


case ":$PATH:" in
*":$bin:"*) : ;;
*)
	echo "note  $bin is not on your PATH. Add this to your shell profile:"
	echo "note      export PATH=\"\$HOME/.local/bin:\$PATH\""
	echo "note  Deliberately not written for you: an installer that edits a shell"
	echo "note  profile is an installer nobody can fully remove."
	;;
esac

echo
if [ "$layout" = legacy ]; then
    echo "UNSIGNED. Nothing in this package is signed, and nothing verifies where it"
    echo "came from. Check the SHA256SUMS published beside it against what you have."
fi
echo
echo "To remove everything this put on the machine, run exactly:"
echo "    $share/uninstall.sh"
