# Shared by the tarball installer and installed uninstaller.
desktop_name=com.openabstractions.Panel.desktop
desktop_payload=.local/share/applications/$desktop_name
# The Panel's hicolor icons share the desktop entry's XDG data home.
icon_name=com.openabstractions.Panel.png
icon_sizes='48 128 256 512'
icon_payload=.local/share/icons/hicolor

# The home inode exists before a fresh install and outlives an uninstall.
# Both operations hold the same kernel claim until their shell exits.
claim_package_home() {
    command -v flock >/dev/null 2>&1 || { echo "flock is required for the Linux package" >&2; return 1; }
    exec 9< "$HOME"
    flock -n 9 || { echo "cannot claim the user package directory; payload retained" >&2; return 1; }
}

valid_desktop_location() {
    case "$1" in
        "$HOME/.abstraction/"*|"$HOME/.local/share/abstraction/"*|"$HOME/.local/share/openabstractions/"*) return 1;;
        "$HOME/"*"/applications/$desktop_name"|"$HOME/applications/$desktop_name") return 0;;
        *) return 1;;
    esac
}

# The XDG data home of a desktop entry path, relative to the home directory
# with a trailing slash; empty when the data home is the home directory.
data_rel() {
    case "${1%/applications/$desktop_name}" in
        "$HOME") ;;
        *) d=${1%/applications/$desktop_name}; printf '%s/' "${d#"$HOME/"}";;
    esac
}

# Where a payload file lands, and the payload file a destination came from.
# The desktop entry and the icons follow the recorded desktop location.
installed_rel() {
    case "$1" in
        "$desktop_payload") printf '%s\n' "${desktop_path#"$HOME/"}";;
        "$icon_payload"/*) printf '%sicons/hicolor/%s\n' "$(data_rel "$desktop_path")" "${1#"$icon_payload/"}";;
        *) printf '%s\n' "$1";;
    esac
}
payload_rel() {
    icons=$(data_rel "$desktop_path")icons/hicolor/
    case "$1" in
        "${desktop_path#"$HOME/"}") printf '%s\n' "$desktop_payload";;
        "$icons"*) printf '%s/%s\n' "$icon_payload" "${1#"$icons"}";;
        *) printf '%s\n' "$1";;
    esac
}

# A Panel icon is one of the shipped sizes under the default data home or
# under the data home of the recorded desktop entry.
valid_icon_location() (
    data=$HOME/.local/share
    if [ -n "${2-}" ] && valid_desktop_location "$2"; then data=${2%/applications/$desktop_name}; fi
    for size in $icon_sizes; do
        for base in "$HOME/.local/share" "$data"; do
            [ "$1" = "$base/icons/hicolor/${size}x$size/apps/$icon_name" ] && exit 0
        done
    done
    exit 1
)

# A manifest identifies package paths. Runtime state under the new share is
# outside that inventory, even if a damaged manifest names it.
valid_path() (
    f=$1
    case "$f" in
        "$HOME/.local/bin/openabstractions"|"$HOME/.config/systemd/user/abstraction-runtime.service") ;;
        "$HOME/.local/bin/inventoryd"|"$HOME/.local/bin/modelhostd"|"$HOME/.local/bin/modelpack"|"$HOME/.local/bin/openabstractions-mcp") ;;
        # Older installations may list the retired standalone programs or timer.
        "$HOME/.local/bin/jobd"|"$HOME/.local/bin/jobctl"|"$HOME/.local/bin/dl"|"$HOME/.config/systemd/user/abstraction-jobd.service"|"$HOME/.config/systemd/user/abstraction-jobd.timer") ;;
        "$HOME/.local/bin/declarations/"*)
            if [ "$layout" = current ]; then
                case "${f#"$HOME/.local/bin/declarations/"}" in
                    local-stores.json|comfyui.json|lemonade.json|lmstudio.json|ollama.json) ;;
                    *) echo "unsafe installation path; payload retained" >&2; exit 1;;
                esac
            fi;;
        "$HOME/.local/bin/Abstraction Panel")
            [ "$layout" = current ] || exit 1;;
        */applications/"$desktop_name")
            [ "$layout" = current ] && valid_desktop_location "$f" &&
                { [ "$f" = "$HOME/$desktop_payload" ] || [ "$f" = "${2-}" ]; } || {
                echo "unsafe or unrecorded desktop entry; payload retained" >&2
                exit 1
            };;
        */icons/hicolor/*/apps/"$icon_name")
            [ "$layout" = current ] && valid_icon_location "$f" "${2-}" || {
                echo "unsafe or unrecorded Panel icon; payload retained" >&2
                exit 1
            };;
        "$HOME/.local/share/abstraction/"*|"$HOME/.local/share/openabstractions/"*)
            if [ "$layout" = current ]; then
                case "${f#"$HOME/.local/share/"}" in
                    abstraction/LICENSE|abstraction/FEATURES|abstraction/dev/USING.txt|abstraction/uninstall.sh|abstraction/lifecycle.sh|\
                    openabstractions/LICENSE|openabstractions/FEATURES|openabstractions/dev/USING.txt|openabstractions/uninstall.sh|openabstractions/lifecycle.sh) ;;
                    *) echo "unsafe installation path; payload retained" >&2; exit 1;;
                esac
            else
                case "$f" in "$HOME/.local/share/abstraction/"*) ;; *) exit 1;; esac
            fi;;
        *) echo "unsafe installation path; payload retained" >&2; exit 1;;
    esac
    case "$f" in */../*|*/./*|*//*|*/..|*/.|*/MANIFEST|*/MANIFEST.*) echo "noncanonical installation path" >&2; exit 1;; esac
    [ ! -L "$f" ] && { [ ! -e "$f" ] || [ -f "$f" ]; } || { echo "nonregular installation path" >&2; exit 1; }
    d=${f%/*}
    while [ "$d" != "$HOME" ]; do
        [ ! -L "$d" ] && { [ ! -e "$d" ] || [ -d "$d" ]; } || { echo "unsafe installation ancestor" >&2; exit 1; }
        d=${d%/*}
        [ -n "$d" ] && [ "$d" != / ] || exit 1
    done
)

valid_hash() {
    [ "$1" = - ] && return 0
    [ ${#1} = 64 ] || return 1
    case "$1" in *[!0123456789abcdef]*) return 1;; esac
}

validate_manifest() (
    ledger=$1
    [ ! -L "$ledger" ] || { echo "symlink MANIFEST refused" >&2; exit 1; }
    [ ! -e "$ledger" ] && exit 0
    [ -f "$ledger" ] || exit 1
    desktop=$(manifest_desktop "$ledger") || exit 1
    [ -z "$desktop" ] || valid_path "$desktop" "$desktop" || exit 1
    while IFS= read -r entry || [ -n "$entry" ]; do
        case "$entry" in
            /*) valid_path "$entry" "$desktop" || exit 1;;
            'sha256 '*|'retired '*) item=${entry#* }; hash=${item%% *}; path=${item#* }
                valid_hash "$hash" && [ "$path" != "$item" ] && valid_path "$path" "$desktop" || exit 1;;
            'desktop '*|'timer yes'|'timer no'|'') ;;
            *) echo "malformed installation MANIFEST; payload retained" >&2; exit 1;;
        esac
    done < "$ledger"
)

manifest_desktop() (
    ledger=$1 desktop=
    if [ -f "$ledger" ]; then
        while IFS= read -r entry || [ -n "$entry" ]; do
            case "$entry" in 'desktop '*)
                [ -z "$desktop" ] && [ "$ledger" = "$HOME/.local/share/openabstractions/MANIFEST" ] || {
                    echo "malformed desktop ownership record; payload retained" >&2
                    exit 1
                }
                desktop=${entry#desktop }
                [ -n "$desktop" ] || exit 1;;
            esac
        done < "$ledger"
    fi
    printf '%s\n' "$desktop"
)

file_hash() (
    output=$(sha256sum < "$1") || { echo "checksum failed; payload retained" >&2; exit 1; }
    digest=${output%% *}
    [ "$digest" != - ] && valid_hash "$digest" || { echo "invalid checksum output" >&2; exit 1; }
    printf '%s\n' "$digest"
)

# Older path-only entries carry no digest. A retired entry cannot authorize
# an overwrite of a file that no longer belongs to the active package.
manifest_hash() (
    ledger=$1 wanted=$2 answer=-
    if [ -f "$ledger" ]; then
        while IFS= read -r entry || [ -n "$entry" ]; do
            case "$entry" in 'sha256 '*) item=${entry#* }; hash=${item%% *}; path=${item#* }
                if [ "$path" = "$wanted" ]; then
                    [ "$answer" = - ] || [ "$answer" = "$hash" ] || exit 1
                    answer=$hash
                fi;; esac
        done < "$ledger"
    fi
    printf '%s\n' "$answer"
)

owned_file() (
    file=$1 first=$2 second=${3-}
    [ -f "$file" ] && [ ! -L "$file" ] || exit 1
    expected=$(manifest_hash "$first" "$file") || exit 1
    if [ "$expected" = - ] && [ -n "$second" ]; then
        expected=$(manifest_hash "$second" "$file") || exit 1
    fi
    [ "$expected" != - ] || exit 1
    actual=$(file_hash "$file") || exit 1
    [ "$expected" = "$actual" ]
)

# timeout bounds manager IPC; systemd owns and stops the service cgroup.
manager() { timeout --kill-after=2s 20s systemctl --user "$@"; }
verify_unit_ownership() (
    for unit in abstraction-jobd.timer abstraction-jobd.service abstraction-runtime.service; do
        load=$(manager show "$unit" --property=LoadState --value) || exit 1
        [ "$load" != not-found ] || continue
        expected=$HOME/.config/systemd/user/$unit
        fragment=$(manager show "$unit" --property=FragmentPath --value) || exit 1
        if [ "$fragment" != "$expected" ] || ! owned_file "$expected" "$@"; then
            echo "systemd registration has no matching package receipt: $unit; payload retained" >&2
            exit 1
        fi
    done
)

stop_unit() {
    unit=$1
    load=$(manager show "$unit" --property=LoadState --value) || return 1
    [ "$load" != not-found ] || return 0
    manager stop "$unit" || return 1
    state=$(manager show "$unit" --property=ActiveState --value) || return 1
    case "$state" in inactive|failed) ;; *) echo "still active: $unit ($state)" >&2; return 1;; esac
    case "$unit" in *.service)
        pid=$(manager show "$unit" --property=MainPID --value) || return 1
        [ "$pid" = 0 ] || { echo "still running: $unit" >&2; return 1; }
        result=$(manager show "$unit" --property=Result --value) || return 1
        case "$result" in success) echo "ok    $unit stopped without manager escalation";;
        *) echo "note  $unit stopped; manager result=$result (graceful completion not established)" >&2;; esac
    esac
}
# abstraction-jobd.timer and its sweep service were registered by 0.1.7 and
# earlier for the removed jobd (docs/REMOVED.md). An upgrade or a removal stops
# them first, because a sweep that fires after the runtime stopped would start
# the retired program again; stop_unit skips a unit the manager does not know.
stop_installed() {
    stop_unit abstraction-jobd.timer &&
    stop_unit abstraction-jobd.service &&
    stop_unit abstraction-runtime.service
}
disable_retired() {
    load=$(manager show abstraction-jobd.timer --property=LoadState --value) || return 1
    [ "$load" = not-found ] || manager disable abstraction-jobd.timer
}
