#!/bin/bash
# protect_claude.sh — hardened
# Password required to close Claude Code terminal session.
#
# Usage:
#   bash ~/protect_claude.sh           # start protected session
#   bash ~/protect_claude.sh --reset   # change password (requires current password)
#   bash ~/protect_claude.sh --remove  # remove lock (requires current password)
#
# Cannot protect against: SIGKILL (kill -9) — no process can trap that.

# ── Absolute paths — prevent PATH hijacking ───────────────────────────────────
SHASUM=/usr/bin/shasum
AWK=/usr/bin/awk
OSASCRIPT=/usr/bin/osascript
RM=/bin/rm
CHMOD=/bin/chmod
STAT=/usr/bin/stat
WHOAMI=/usr/bin/whoami

HASH_FILE="$HOME/.claude_session_password"
MAX_ATTEMPTS=3
LOCKOUT_SECONDS=30

# ── Colour helpers ────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

# ── Hash file integrity check ─────────────────────────────────────────────────
verify_hash_file() {
    # Must exist
    [[ ! -e "$HASH_FILE" ]] && return 1
    # Must not be a symlink
    [[ -L "$HASH_FILE" ]] && echo -e "${RED}SECURITY: hash file is a symlink — aborting.${RESET}" && exit 1
    # Must be a regular file
    [[ ! -f "$HASH_FILE" ]] && echo -e "${RED}SECURITY: hash file is not a regular file — aborting.${RESET}" && exit 1
    # Must be owned by current user
    local owner
    owner=$($STAT -f '%Su' "$HASH_FILE" 2>/dev/null)
    local me
    me=$($WHOAMI)
    [[ "$owner" != "$me" ]] && echo -e "${RED}SECURITY: hash file not owned by you — aborting.${RESET}" && exit 1
    # Must be mode 600
    local mode
    mode=$($STAT -f '%A' "$HASH_FILE" 2>/dev/null)
    [[ "$mode" != "600" ]] && echo -e "${RED}SECURITY: hash file permissions are $mode (must be 600) — aborting.${RESET}" && exit 1
    # Must contain exactly one 64-char hex string
    local content
    content=$(< "$HASH_FILE")
    [[ ! "$content" =~ ^[0-9a-f]{64}$ ]] && echo -e "${RED}SECURITY: hash file corrupted — aborting.${RESET}" && exit 1
    return 0
}

# ── Password setup ────────────────────────────────────────────────────────────
setup_password() {
    echo -e "${BOLD}${CYAN}Claude Session Lock — Password Setup${RESET}"
    echo ""
    local pw1 pw2
    while true; do
        read -r -s -p "  New password: " pw1; echo
        read -r -s -p "  Confirm:      " pw2; echo
        if [[ "$pw1" != "$pw2" ]]; then
            echo -e "  ${RED}Passwords don't match.${RESET}"; echo; continue
        fi
        if [[ ${#pw1} -lt 6 ]]; then
            echo -e "  ${RED}Minimum 6 characters.${RESET}"; echo; continue
        fi
        break
    done
    local tmpfile
    tmpfile=$(mktemp "$HOME/.claude_session_password.XXXXXX")
    printf '%s' "$pw1" | $SHASUM -a 256 | $AWK '{print $1}' > "$tmpfile"
    $CHMOD 600 "$tmpfile"
    mv "$tmpfile" "$HASH_FILE"
    unset pw1 pw2
    echo -e "  ${GREEN}Password saved.${RESET}"; echo
}

# ── Verify a password string against stored hash ──────────────────────────────
# Usage: check_password "plaintext" "stored_hash"
check_password() {
    local entered_hash
    entered_hash=$(printf '%s' "$1" | $SHASUM -a 256 | $AWK '{print $1}')
    [[ "$entered_hash" == "$2" ]]
}

# ── Terminal password dialog (GUI, with attempt lockout) ──────────────────────
ask_password_gui() {
    local stored="$1"
    local attempts=0

    while (( attempts < MAX_ATTEMPTS )); do
        local pw
        pw=$($OSASCRIPT <<'APPLESCRIPT' 2>/dev/null
try
    set dlg to display dialog "🔒 Enter password to close Claude Code session:" ¬
        default answer "" ¬
        with hidden answer ¬
        buttons {"Keep Open", "Close Session"} ¬
        default button "Close Session" ¬
        cancel button "Keep Open" ¬
        with title "Claude Session Lock"
    return text returned of dlg
on error
    return ""
end try
APPLESCRIPT
        )

        # Empty = "Keep Open" / cancelled → deny
        [[ -z "$pw" ]] && return 1

        if check_password "$pw" "$stored"; then
            unset pw
            return 0
        fi

        unset pw
        (( attempts++ ))
        local remaining=$(( MAX_ATTEMPTS - attempts ))

        if (( attempts < MAX_ATTEMPTS )); then
            $OSASCRIPT -e "display alert \"Wrong password. $remaining attempt(s) remaining.\" as warning buttons {\"OK\"} default button \"OK\" giving up after 4" 2>/dev/null
        else
            $OSASCRIPT -e "display alert \"Too many wrong attempts. Locked for ${LOCKOUT_SECONDS}s.\" as critical buttons {\"OK\"} default button \"OK\" giving up after 5" 2>/dev/null
            sleep "$LOCKOUT_SECONDS"
            attempts=0  # reset after lockout
        fi
    done
    return 1
}

# ── CLI password prompt (for --reset / --remove) ──────────────────────────────
ask_password_cli() {
    local stored="$1"
    local attempts=0
    while (( attempts < MAX_ATTEMPTS )); do
        local pw
        read -r -s -p "  Current password: " pw; echo
        if check_password "$pw" "$stored"; then
            unset pw
            return 0
        fi
        unset pw
        (( attempts++ ))
        echo -e "  ${RED}Wrong password.${RESET}"
        if (( attempts >= MAX_ATTEMPTS )); then
            echo -e "  ${RED}Too many attempts. Locked for ${LOCKOUT_SECONDS}s.${RESET}"
            sleep "$LOCKOUT_SECONDS"
            attempts=0
        fi
    done
}

# ── Flags ─────────────────────────────────────────────────────────────────────
if [[ "$1" == "--reset" ]]; then
    verify_hash_file || { echo "No password set. Use script without flags to set one."; exit 1; }
    readonly STORED_RESET=$(< "$HASH_FILE")
    echo "Verify current password before changing."
    ask_password_cli "$STORED_RESET" || exit 1
    setup_password
    echo "Password changed."
    exit 0
fi

if [[ "$1" == "--remove" ]]; then
    verify_hash_file || { echo "No password set."; exit 1; }
    readonly STORED_REMOVE=$(< "$HASH_FILE")
    echo -e "${YELLOW}Remove lock — verify current password first.${RESET}"
    ask_password_cli "$STORED_REMOVE" || exit 1
    $RM -f "$HASH_FILE"
    echo "Lock removed."
    exit 0
fi

# ── First-run setup ───────────────────────────────────────────────────────────
if [[ ! -f "$HASH_FILE" ]]; then
    echo -e "${YELLOW}No session password set. Set one now.${RESET}"; echo
    setup_password
fi

verify_hash_file

# Load stored hash as readonly — cannot be overwritten later in this process
readonly STORED=$(< "$HASH_FILE")

# ── Signal handlers ───────────────────────────────────────────────────────────
SCRIPT_PATH="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"

handle_close() {
    if ask_password_gui "$STORED"; then
        exit 0
    fi
    # macOS sends SIGHUP and closes the window atomically — we cannot prevent
    # closure once the user confirmed Terminal's native "close?" dialog.
    # Reopen a new protected session so access is not lost.
    nohup "$OSASCRIPT" -e "
delay 0.4
tell application \"Terminal\"
    activate
    do script \"bash $(printf '%q' "$SCRIPT_PATH")\"
end tell" > /dev/null 2>&1 &
    disown $!
}

# SIGINT in wrapper: ignore (goes to foreground claude process already)
# Re-enable after claude exits so read/loop work normally
handle_sigint() {
    : # swallow — prevents Ctrl+C killing the wrapper loop
}

trap 'handle_close'  SIGHUP SIGTERM
trap 'handle_sigint' SIGINT

# ── Banner ────────────────────────────────────────────────────────────────────
clear
echo -e "${BOLD}${CYAN}╔══════════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}${CYAN}║  🔒  Claude Session Lock — Hardened           ║${RESET}"
echo -e "${BOLD}${CYAN}║                                               ║${RESET}"
echo -e "${BOLD}${CYAN}║  Password required to close this terminal     ║${RESET}"
echo -e "${BOLD}${CYAN}║  Max $MAX_ATTEMPTS attempts · ${LOCKOUT_SECONDS}s lockout              ║${RESET}"
echo -e "${BOLD}${CYAN}║                                               ║${RESET}"
echo -e "${BOLD}${CYAN}║  --reset    change password                   ║${RESET}"
echo -e "${BOLD}${CYAN}║  --remove   remove lock                       ║${RESET}"
echo -e "${BOLD}${CYAN}╚══════════════════════════════════════════════╝${RESET}"
echo ""

# ── Main loop ─────────────────────────────────────────────────────────────────
while true; do
    claude
    echo ""
    echo -e "${YELLOW}── Claude session ended ──${RESET}"
    echo -e "   Close this window to exit (password required)."
    echo -e "   Press ${BOLD}Enter${RESET} to restart Claude."
    echo ""
    read -r  # no eval — just waits for Enter, then loops back to restart claude
done
