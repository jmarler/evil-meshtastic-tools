#!/usr/bin/env bash
# demo.sh — the whole jam demo in one tmux window: TUI on top, real device
# logs underneath
#
# Runs on the Mac host (not a guest). One tmux session, three panes: the
# evil_jam_demo.py TUI across the top, victim1's and victim2's real firmware
# log reception underneath, side by side. No window-switching during the
# demo -- everything the audience needs to see is one screen.
#
# The bottom two panes are raw firmware log output, not anything our own
# tooling asserts or infers. Two line types are tailed, both meaningful:
#
#   - "[RadioIf] Can not send yet, busyRx" -- a burst of these appearing in
#     real time is the positive, visible signal: the radio interface itself
#     reporting channel activity during the jam window. A skeptical audience
#     can watch new warning lines appear the instant the jam fires, which
#     reads far more convincingly live than an absence of other lines would.
#   - "[Router] Received text msg" -- confirms genuine over-the-air reception
#     resuming once the burst ends. Filtering on the "[Router]" tag
#     specifically matters here: the identical log line also fires tagged
#     "[ServerAPI]" with from=0x0 whenever a node locally echoes its OWN
#     just-submitted outgoing message back to whatever client is connected to
#     it -- that's not real over-the-air reception, and would keep appearing
#     during a jam even if nothing is actually getting through. Confirmed
#     against firmware source: both tags come from the identical LOG_INFO
#     call in TextMessageModule.cpp -- the bracketed prefix is stamped by
#     whichever OSThread (Router vs the phone/API thread) happens to be
#     running when it fires, not the call site.
#
# Real samples of both look like:
#   HH:MM:SS  busyRx (jammed?)
#   HH:MM:SS  RX  from=0x........  msg=victim2-beacon 2
#
# The attacker's own jam-fire/done log line is deliberately NOT tailed here:
# the TUI's own red "TRANSMITTING JAM" banner already shows that side clearly,
# and cutting a third narrow log pane means victim1/victim2 each get a full
# half-width column instead of a third -- much less line-wrapping for the
# panes that carry the actual evidence.
#
# Each log line is trimmed remotely (sed) down to just clock time, sender,
# and message content -- the syslog date/hostname/service/PID/internal-seq
# prefix is noise for a demo audience and roughly doubles wrap-inducing width.
#
# Usage: ./demo.sh [attacker-ip] [victim1-ip] [victim2-ip] [jam-ms]
set -euo pipefail

SESSION="jam-demo"
SSH_KEY="${SSH_KEY:-$HOME/.ssh/id_ed25519}"
ATTACKER_IP="${1:-192.168.64.2}"
VICTIM1_IP="${2:-192.168.64.3}"
VICTIM2_IP="${3:-192.168.64.4}"
JAM_MS="${4:-8000}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if ! command -v tmux >/dev/null 2>&1; then
    echo "ERROR: tmux not found. Install it (e.g. 'brew install tmux') and re-run." >&2
    exit 1
fi

ssh_tail() {
    local ip="$1"
    # Outer single quotes only bundle this into one LOCAL shell argument --
    # they do not survive to the remote shell (ssh re-parses the words it
    # receives fresh on the far end), so the grep pattern needs its own
    # quotes that are literally part of the transmitted string (escaped
    # double quotes). The trailing sed strips everything through the PID
    # bracket for both matched line shapes: "INFO  | HH:MM:SS SEQ [Router]
    # Received text msg from=0x.., id=0x.., msg=X" becomes
    # "HH:MM:SS  RX  from=0x..  msg=X", and "WARN  | HH:MM:SS SEQ [RadioIf]
    # Can not send yet, busyRx" becomes "HH:MM:SS  busyRx (jammed?)".
    echo "ssh -o StrictHostKeyChecking=no -i ${SSH_KEY} meshtoad@${ip} 'sudo journalctl -u meshtasticd -f | grep --line-buffered -iE \"\\[Router\\] Received text msg|\\[RadioIf\\] Can not send yet, busyRx\" | sed --unbuffered -E \"s/^.*\\| ([0-9:]+) [0-9]+ \\[Router\\] Received text msg from=(0x[0-9a-f]+), id=0x[0-9a-f]+, msg=(.*)\$/\\1  RX  from=\\2  msg=\\3/; s/^.*\\| ([0-9:]+) [0-9]+ \\[RadioIf\\] Can not send yet, busyRx.*\$/\\1  busyRx (jammed?)/\"'"
}

# Last 4 hex digits of the node's own ID (its default short name too, unless
# someone's manually renamed it), so pane titles are unambiguous even if IPs
# get reassigned. "????" if the node isn't reachable when this script runs.
last4_id() {
    local ip="$1"
    uv run --with meshtastic python3 -c "
import sys
import meshtastic.tcp_interface
try:
    iface = meshtastic.tcp_interface.TCPInterface(hostname=sys.argv[1])
    num = iface.getMyNodeInfo().get('num', 0)
    iface.close()
    print(f'{num:08x}'[-4:])
except Exception:
    print('????')
" "$ip" 2>/dev/null
}

if tmux has-session -t "$SESSION" 2>/dev/null; then
    echo "==> session '${SESSION}' already exists, killing it first"
    tmux kill-session -t "$SESSION"
fi

echo "==> looking up node IDs"
VICTIM1_ID="$(last4_id "$VICTIM1_IP")"
VICTIM2_ID="$(last4_id "$VICTIM2_IP")"
echo "    victim1=${VICTIM1_ID} victim2=${VICTIM2_ID}"

TUI_CMD="cd '${REPO_ROOT}' && uv run tools/evil_jam_demo.py --attacker-host ${ATTACKER_IP} --victim1-host ${VICTIM1_IP} --victim2-host ${VICTIM2_IP} --jam-ms ${JAM_MS}"

echo "==> building tmux session '${SESSION}': TUI (top), victim1 | victim2 reception logs (bottom)"
tmux new-session -d -s "$SESSION" -n demo "$TUI_CMD"
tmux split-window -v -l 35% -t "${SESSION}:demo" "$(ssh_tail "$VICTIM1_IP")"
tmux split-window -h -t "${SESSION}:demo.1" "$(ssh_tail "$VICTIM2_IP")"

tmux set-option -t "$SESSION" pane-border-status top
tmux select-pane -t "${SESSION}:demo.0" -T "JAM DEMO TUI -- press j to fire"
tmux select-pane -t "${SESSION}:demo.1" -T "VICTIM1 (${VICTIM1_ID}) -- live RF evidence"
tmux select-pane -t "${SESSION}:demo.2" -T "VICTIM2 (${VICTIM2_ID}) -- live RF evidence"
tmux select-pane -t "${SESSION}:demo.0"

echo "==> done. Attach with:"
echo ""
echo "    tmux attach -t ${SESSION}"
echo ""
echo "(detach without killing it: Ctrl-b then d. Quit the TUI with 'q' when done.)"
