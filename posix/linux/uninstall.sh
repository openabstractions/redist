#!/bin/sh
# Removes exactly what install.sh recorded, and nothing it did not.
set -eu

share=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
manifest=$share/MANIFEST
home=${HOME:-/}
[ -n "$HOME" ] && [ "$HOME" != / ] && [ "$(CDPATH= cd -- "$HOME" && pwd -P)" = "$HOME" ] || { echo "canonical user home required" >&2; exit 1; }
case "$share" in
    "$HOME/.local/share/abstraction") layout=legacy;;
    "$HOME/.local/share/openabstractions") layout=current;;
    *) echo "uninstall.sh: unrecognized installation share; payload retained" >&2; exit 1;;
esac
if [ "$layout" = current ] && [ "$(id -u)" = 0 ]; then
    echo "uninstall.sh: remove the package as the installing user" >&2
    exit 1
fi
if [ "$layout" = current ] && [ "$(CDPATH= cd -- "$share" && pwd -P)" != "$share" ]; then
    echo "uninstall.sh: the package share needs a canonical path" >&2
    exit 1
fi
[ ! -L "$share/lifecycle.sh" ] && [ -f "$share/lifecycle.sh" ] || { echo "uninstall.sh: installation helper unavailable; payload retained" >&2; exit 1; }
. "$share/lifecycle.sh"
if [ "$layout" = current ]; then
    claim_package_home
fi
if [ ! -f "$manifest" ]; then
    echo "uninstall.sh: no MANIFEST beside this script; refusing to guess what to delete." >&2
    exit 1
fi
valid_path "$share/uninstall.sh"
validate_manifest "$manifest"
desktop_path=$(manifest_desktop "$manifest")

# Reads paths on standard input. Every directory between a removed file and the
# home directory, deepest first, so an empty tree three levels deep goes away
# instead of one level of it. rmdir refuses a directory that is not empty, which
# is the whole safety property here.
data_home=${desktop_path%/applications/$desktop_name}
prune() {
	while IFS= read -r f; do
		# The person's alternate XDG data home keeps its applications and
		# icons directories; only the icon theme folders below them go.
		stop=$home
		if [ -n "$desktop_path" ] && [ "$data_home" != "$HOME/.local/share" ]; then
			case "$f" in
				"$desktop_path") continue;;
				"$data_home/icons/hicolor/"*) stop=$data_home/icons;;
			esac
		fi
		d=${f%/*}
		while [ -n "$d" ] && [ "$d" != "$stop" ] && [ "$d" != "$home" ] && [ "$d" != "/" ]; do
			echo "$d"
			d=${d%/*}
		done
	done | sort -ru | while IFS= read -r d; do rmdir -- "$d" 2>/dev/null || true; done
}

command -v timeout >/dev/null 2>&1 || { echo "uninstall.sh: timeout is required" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "sha256sum is required" >&2; exit 1; }
systemd=no
if command -v systemctl >/dev/null 2>&1 && manager show-environment >/dev/null 2>&1; then
    systemd=yes
    if [ "$layout" = current ]; then
        verify_unit_ownership "$manifest"
    fi
    stop_installed
    disable_retired
    load=$(manager show abstraction-runtime.service --property=LoadState --value)
    if [ "$load" != not-found ]; then manager disable abstraction-runtime.service; fi
elif grep -q '^timer yes$' "$manifest"; then
    echo "uninstall.sh: registered user manager unavailable; payload retained" >&2
    exit 1
fi

# Validate the full ledger before removal. Current package entries and
# retired entries require matching bytes. The installed helper and script
# stay until after the manager has accepted the unregister.
removed=$(mktemp)
trap 'rm -f -- "$removed"' EXIT
remove_active() {
    if [ "$layout" = current ] && [ -f "$1" ] && ! owned_file "$1" "$manifest"; then
        echo "preserved installed file (modified or no original hash): $1" >&2
        return 0
    fi
    valid_path "$1" "$desktop_path"
    rm -f -- "$1"
    printf '%s\n' "$1" >> "$removed"
}
while IFS= read -r entry || [ -n "$entry" ]; do
    case "$entry" in
        /*)
            if [ "$layout" = current ] && { [ "$entry" = "$share/lifecycle.sh" ] || [ "$entry" = "$share/uninstall.sh" ]; }; then
                continue
            fi
            remove_active "$entry";;
        'retired '*) item=${entry#* }; hash=${item%% *}; path=${item#* }
            if [ -f "$path" ]; then
                valid_path "$path" "$desktop_path"
                actual=-
                if [ "$hash" != - ]; then actual=$(file_hash "$path"); fi
                if [ "$hash" != - ] && [ "$actual" = "$hash" ]; then
                    rm -f -- "$path"; printf '%s\n' "$path" >> "$removed"
                else
                    echo "preserved retired file (modified or no original hash): $path" >&2
                fi
            fi;;
    esac
done < "$manifest"
prune < "$removed"

if [ "$systemd" = yes ]; then
	manager daemon-reload
fi

if [ "$layout" = current ]; then
    remove_active "$share/lifecycle.sh"
    remove_active "$share/uninstall.sh"
    rm -f -- "$manifest"
else
    rm -f -- "$manifest" "$share/uninstall.sh"
fi
echo "$share/." | prune

echo "ok    removed installed programs and registrations; user data retained:"
echo "        ~/.local/share/openabstractions/runtime-v1    managed runtime state"
echo "        ~/.cache/openabstractions                     runtime logs/cache"
echo "        ~/.abstraction                                legacy job store"
echo "        ~/.config/abstraction                         configuration"
echo "      XDG directory overrides and configured external stores keep their own locations."
echo "      Remove retained data separately only when you intend to discard it."
