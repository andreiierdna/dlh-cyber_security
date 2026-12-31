#!/bin/bash
# 4-cli_scenario_a.sh - investigate scenario A (credential theft chain on
# clin-ws-12) with CLI tools only.
#
# Usage: ./4-cli_scenario_a.sh
# Reads  $ASSETS_DIR/scenarios/scenario_a_credential_theft.json
#        $HANDOFF_DIR/data/enriched_events.json
#        $HANDOFF_DIR/context/asset_inventory.json (lateral movement target name)
# Writes findings/scenario_a_cli.json (finding schema, interface cli)
#
# Chain: Sysmon 10 (process access to lsass.exe), 11 (file created by the same
# process), 3 (network connection to an internal admin port: SMB, RPC, RDP,
# WinRM). time_to_first_answer_seconds: wall clock from the first command
# until the LSASS access is identified.
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
ASSETS_DIR="${ASSETS_DIR:-$HOME/3x04_assets}"
EVENTS="$HANDOFF_DIR/data/enriched_events.json"
INVENTORY="$HANDOFF_DIR/context/asset_inventory.json"
MANIFEST="$ASSETS_DIR/scenarios/scenario_a_credential_theft.json"
SYSMON="Microsoft-Windows-Sysmon/Operational"

die() { echo "error: $*" >&2; exit 1; }

# --- finding writer (identical in tasks 2-9) ---------------------------------
ACTIONS=()
act() { ACTIONS+=("$1"); }
clock() { date +%s.%N; }
iso_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
elapsed() { awk -v a="$1" -v b="$(clock)" 'BEGIN { printf "%d", b - a + 0.5 }'; }
# write_finding SCENARIO INTERFACE START TTFA FIELDS REFS TECHNIQUES HYPOTHESIS CONFIDENCE
# FIELDS, REFS and TECHNIQUES are JSON arrays; ACTIONS supplies the action list.
write_finding() {
    local out="findings/${1}_${2#wazuh_}.json" now
    now=$(iso_now)
    mkdir -p findings
    printf '%s\n' "${ACTIONS[@]}" | jq -R . | jq -s \
        --arg s "$1" --arg i "$2" --arg start "$3" --arg fin "$now" --argjson ttfa "$4" \
        --argjson fields "$5" --argjson refs "$6" --argjson techs "$7" \
        --arg hyp "$8" --arg conf "$9" '
        def check(c; msg): if c then . else error(msg) end;
        check($s | IN("anchor", "scenario_a", "scenario_b", "scenario_c"); "bad scenario_id \($s)")
        | check($i | IN("cli", "wazuh_export"); "bad interface \($i)")
        | check($conf | IN("low", "medium", "high"); "bad confidence \($conf)")
        | check(length <= 20; "\(length) actions, max 20")
        | check([$hyp | scan("[.!?](\\s|$)")] | length <= 2; "hypothesis exceeds 2 sentences")
        | {finding_id: ($s + "_" + $i), scenario_id: $s, interface: $i,
           investigation_start: $start, investigation_end: $fin,
           time_to_first_answer_seconds: $ttfa, actions: .,
           fields_touched: $fields, event_refs: $refs, attack_techniques: $techs,
           hypothesis: $hyp, confidence: $conf, created_at: $fin}' > "$out.tmp"
    mv "$out.tmp" "$out"
    echo "finding     : $out written"
}
# -----------------------------------------------------------------------------

for f in "$MANIFEST" "$EVENTS" "$INVENTORY"; do [[ -s $f ]] || die "not found: $f"; done
SCOPE=$(mktemp)
trap 'rm -f "$SCOPE"' EXIT
hhmmss() { sed -E 's/^.*T([0-9:]+Z)$/\1/' <<< "$1"; }

T0=$(clock)
START=$(iso_now)

act "jq '{host_path, time_window, mitre_techniques}' scenario_a_credential_theft.json"
HOST=$(jq -r '.host_path[0]' "$MANIFEST")
WSTART=$(jq -r '.time_window.start' "$MANIFEST")
WEND=$(jq -r '.time_window.end' "$MANIFEST")
TECHS=$(jq -c '.mitre_techniques' "$MANIFEST")
echo "scenario    : $(basename "$MANIFEST" .json)"
echo "host        : $HOST"
echo "window      : $WSTART -> $WEND"

act "grep -F '\"hostname\":\"$HOST\"' enriched_events.json | jq -c 'select(.timestamp >= \"$WSTART\" and .timestamp <= \"$WEND\")' > scope"
grep -F "\"hostname\":\"$HOST\"" "$EVENTS" |
    jq -c --arg h "$HOST" --arg s "$WSTART" --arg e "$WEND" \
        'select(.hostname == $h and .timestamp >= $s and .timestamp <= $e)' > "$SCOPE" || true
echo "scoped      : $(wc -l < "$SCOPE") events on $HOST in window"
[[ -s $SCOPE ]] || die "no event on $HOST in the scenario window"

act "jq -s 'map(select(.channel == \"$SYSMON\" and (.event_id | IN(10, 11, 3)))) | sort_by(.timestamp)' scope"
CHAIN=$(jq -s --arg c "$SYSMON" \
    'map(select(.channel == $c and (.event_id | IN(10, 11, 3)))) | sort_by(.timestamp)' "$SCOPE")
jq -r '.[] | "  \(.timestamp)  EID \(.event_id | tostring | . + " " * (2 - length))  \(.process_name // "-")  "
            + (if .event_id == 10 then "-> \(.source_fields.TargetImage // "?") access \(.source_fields.GrantedAccess // "?")"
               elif .event_id == 11 then "created \(.file_path // "?")"
               else "-> \(.dst_ip // "?"):\(.dst_port // "?")" end)' <<< "$CHAIN"

LSASS=$(jq -c 'map(select(.event_id == 10 and (.source_fields.TargetImage // "" | ascii_downcase | endswith("\\lsass.exe")))) | first // empty' <<< "$CHAIN")
[[ -n $LSASS ]] || die "no Sysmon 10 access to lsass.exe in scope"
TTFA=$(elapsed "$T0")
read -r L_TS L_PROC L_ACCESS < <(jq -r '[.timestamp, .process_name, (.source_fields.GrantedAccess // "?")] | @tsv' <<< "$LSASS")
echo "EID 10      : lsass.exe accessed by $L_PROC at $(hhmmss "$L_TS") (GrantedAccess $L_ACCESS)"

act "jq 'map(select(.event_id == 11 and .process_name == \"$L_PROC\" and .timestamp >= \"$L_TS\")) | first' chain"
DUMP=$(jq -c --arg p "$L_PROC" --arg t "$L_TS" \
    'map(select(.event_id == 11 and .process_name == $p and .timestamp >= $t)) | first // empty' <<< "$CHAIN")
[[ -n $DUMP ]] || die "no Sysmon 11 file created by $L_PROC after the LSASS access"
# Read paths with -r, not @tsv: @tsv doubles the backslashes of Windows paths.
D_TS=$(jq -r '.timestamp' <<< "$DUMP")
D_FILE=$(jq -r '.file_path' <<< "$DUMP")
echo "EID 11      : $D_FILE created at $(hhmmss "$D_TS")"

act "jq -s 'map(select(.event_id == 1 and .process_name == \"$L_PROC\")) | .command_line' scope"
DUMP_CMD=$(jq -rs --arg p "$L_PROC" 'map(select(.event_id == 1 and .process_name == $p)) | first | .command_line // "-"' "$SCOPE")
echo "EID 1       : $DUMP_CMD"

act "jq 'map(select(.event_id == 3 and (.dst_port | IN(445, 135, 3389, 5985, 5986)) and .timestamp >= \"$D_TS\")) | first' chain"
LATERAL=$(jq -c --arg t "$D_TS" \
    'map(select(.event_id == 3 and (.dst_port | IN(445, 135, 3389, 5985, 5986)) and .timestamp >= $t)) | first // empty' <<< "$CHAIN")
[[ -n $LATERAL ]] || die "no lateral movement connection after the dump"
read -r N_TS N_PROC N_IP N_PORT < <(jq -r '[.timestamp, .process_name, .dst_ip, .dst_port] | @tsv' <<< "$LATERAL")

act "jq '.assets[] | select(.ip == \"$N_IP\") | .hostname' asset_inventory.json"
N_HOST=$(jq -r --arg ip "$N_IP" 'first(.assets[] | select(.ip == $ip) | "\(.hostname) \(.role)") // "unknown"' "$INVENTORY")
echo "EID 3       : $N_PROC -> $N_IP:$N_PORT at $(hhmmss "$N_TS") (${N_HOST})"

PROTO=SMB
case $N_PORT in 135) PROTO=RPC ;; 3389) PROTO=RDP ;; 5985 | 5986) PROTO=WinRM ;; esac
HYP="$L_PROC opened lsass.exe (GrantedAccess $L_ACCESS) on $HOST at $(hhmmss "$L_TS") and wrote $D_FILE at $(hhmmss "$D_TS"), an LSASS memory dump. At $(hhmmss "$N_TS") $N_PROC connected to ${N_HOST%% *} ($N_IP:$N_PORT), consistent with reuse of the dumped credentials for lateral movement over $PROTO."
echo "hypothesis  : LSASS dump via $L_PROC, lateral move to ${N_HOST%% *} via $PROTO"
echo "attack      : $(jq -r 'join(" ")' <<< "$TECHS")"

FIELDS='["hostname","timestamp","channel","event_id","process_name","source_fields.TargetImage","source_fields.GrantedAccess","file_path","command_line","dst_ip","dst_port","record_id"]'
REFS=$(jq -c 'map(.record_id)' <<< "$CHAIN")
echo "elapsed     : $(elapsed "$T0") seconds, ${#ACTIONS[@]} commands (first answer after ${TTFA}s)"
write_finding scenario_a cli "$START" "$TTFA" "$FIELDS" "$REFS" "$TECHS" "$HYP" high
