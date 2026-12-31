#!/bin/bash
# 5-cli_scenario_b.sh - investigate scenario B (off-hours privileged logon on
# PHI workstation clin-ws-07) with CLI tools only.
#
# Usage: ./5-cli_scenario_b.sh
# Reads  $ASSETS_DIR/scenarios/scenario_b_offhours_phi.json
#        $HANDOFF_DIR/data/enriched_events.json
#        $HANDOFF_DIR/context/asset_inventory.json (criticality, data_classification)
#        $RISK_REGISTER (default $HOME/3x02_assets/risk_register.json, optional:
#        clinical_access_whitelist)
# Writes findings/scenario_b_cli.json (finding schema, interface cli)
#
# Business hours are BUSINESS_START <= hour < BUSINESS_END UTC (default 06-18).
# The suspect account is the one that received special privileges (4672).
# Techniques: the manifest list, minus T1530 (cloud storage) unless the
# suspect PowerShell process reaches an INTERNET destination.
# time_to_first_answer_seconds: wall clock until the off-hours privileged
# logon is established.
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
ASSETS_DIR="${ASSETS_DIR:-$HOME/3x04_assets}"
RISK_REGISTER="${RISK_REGISTER:-$HOME/3x02_assets/risk_register.json}"
BUSINESS_START="${BUSINESS_START:-6}"
BUSINESS_END="${BUSINESS_END:-18}"
EVENTS="$HANDOFF_DIR/data/enriched_events.json"
INVENTORY="$HANDOFF_DIR/context/asset_inventory.json"
MANIFEST="$ASSETS_DIR/scenarios/scenario_b_offhours_phi.json"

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

act "jq '{host_path, time_window, mitre_techniques, ambiguity_note}' scenario_b_offhours_phi.json"
HOST=$(jq -r '.host_path[0]' "$MANIFEST")
WSTART=$(jq -r '.time_window.start' "$MANIFEST")
WEND=$(jq -r '.time_window.end' "$MANIFEST")
AMBIGUITY=$(jq -r '.ambiguity_note // empty' "$MANIFEST")

act "jq '.assets[] | select(.hostname == \"$HOST\") | {criticality, data_classification}' asset_inventory.json"
read -r CRIT DCLASS < <(jq -r --arg h "$HOST" \
    'first(.assets[] | select(.hostname == $h)) | [.criticality, .data_classification] | @tsv' "$INVENTORY")
[[ -n ${CRIT:-} ]] || die "$HOST not in asset inventory"
echo "scenario    : $(basename "$MANIFEST" .json)"
echo "host        : $HOST (criticality: $CRIT, data: $DCLASS)"
echo "window      : $WSTART -> $WEND"

act "grep -F '\"hostname\":\"$HOST\"' enriched_events.json | jq -c 'select(.timestamp >= \"$WSTART\" and .timestamp <= \"$WEND\")' > scope"
grep -F "\"hostname\":\"$HOST\"" "$EVENTS" |
    jq -c --arg h "$HOST" --arg s "$WSTART" --arg e "$WEND" \
        'select(.hostname == $h and .timestamp >= $s and .timestamp <= $e)' > "$SCOPE" || true
[[ -s $SCOPE ]] || die "no event on $HOST in the scenario window"
echo "scoped      : $(wc -l < "$SCOPE") events on $HOST in window"

act "jq -s 'map(select((.channel == \"Security\" and (.event_id | IN(4624, 4672))) or (.channel | test(\"Sysmon\")) and .event_id == 1)) | sort_by(.timestamp)' scope"
KEY=$(jq -s 'map(select((.channel == "Security" and (.event_id | IN(4624, 4672)))
                        or ((.channel // "" | test("Sysmon")) and .event_id == 1)))
             | sort_by(.timestamp)' "$SCOPE")

PRIV=$(jq -c 'map(select(.event_id == 4672)) | first // empty' <<< "$KEY")
[[ -n $PRIV ]] || die "no special privilege assignment (4672) in scope"
P_USER=$(jq -r '.user' <<< "$PRIV")
P_TS=$(jq -r '.timestamp' <<< "$PRIV")
P_LIST=$(jq -r '.source_fields.PrivilegeList // "" | [scan("Se[A-Za-z]+")] | join(" ")' <<< "$PRIV")
LOGON=$(jq -c --arg u "$P_USER" --arg t "$P_TS" \
    'map(select(.event_id == 4624 and .user == $u and .timestamp <= $t)) | last // empty' <<< "$KEY")
[[ -n $LOGON ]] || die "no 4624 logon for $P_USER before the privilege assignment"
read -r G_TS G_TYPE G_SRC < <(jq -r '[.timestamp, .logon_type, .src_ip] | @tsv' <<< "$LOGON")
G_HOUR=$((10#$(sed -E 's/^.*T([0-9]{2}).*$/\1/' <<< "$G_TS")))
OFF_HOURS=no
(( G_HOUR < BUSINESS_START || G_HOUR >= BUSINESS_END )) && OFF_HOURS=yes
TTFA=$(elapsed "$T0")

LOGON_NAME=$G_TYPE
case $G_TYPE in 2) LOGON_NAME=Interactive ;; 3) LOGON_NAME=Network ;; 10) LOGON_NAME=RemoteInteractive ;; esac
act "jq '.assets[] | select(.ip == \"$G_SRC\") | .hostname' asset_inventory.json"
G_SRC_HOST=$(jq -r --arg ip "$G_SRC" 'first(.assets[] | select(.ip == $ip) | .hostname) // "unknown host"' "$INVENTORY")
echo "EID 4624    : $P_USER $LOGON_NAME logon at $(hhmmss "$G_TS") from $G_SRC ($G_SRC_HOST)"
echo "EID 4672    : $P_LIST at $(hhmmss "$P_TS")"
OTHERS=$(jq -r --arg u "$P_USER" '[.[] | select(.event_id == 4624 and .user != $u) | .user] | unique | join(", ")' <<< "$KEY")
[[ -n $OTHERS ]] && echo "other 4624  : $OTHERS (no special privileges assigned)"

PROC=$(jq -c --arg t "$G_TS" \
    'map(select(.event_id == 1 and .timestamp >= $t and (.process_name // "" | test("^(powershell|pwsh)\\.exe$"; "i")))) | first // empty' <<< "$KEY")
[[ -n $PROC ]] || die "no PowerShell process creation after the logon"
X_TS=$(jq -r '.timestamp' <<< "$PROC")
X_CMD=$(jq -r '.command_line' <<< "$PROC")
echo "EID 1       : $X_CMD at $(hhmmss "$X_TS")"

act "jq -s 'map(select(.event_id == 3 and .process_name == \"$(jq -r .process_name <<< "$PROC")\" and .timestamp >= \"$X_TS\"))' scope | asset_inventory.json join on dst_ip"
CONN=$(jq -sc --arg p "$(jq -r .process_name <<< "$PROC")" --arg t "$X_TS" \
    'map(select(.event_id == 3 and .process_name == $p and .timestamp >= $t)) | sort_by(.timestamp) | first // empty' "$SCOPE")
DEST="-"
if [[ -n $CONN ]]; then
    read -r C_IP C_PORT C_ZONE < <(jq -r '[.dst_ip, .dst_port, (.dst_zone // "-")] | @tsv' <<< "$CONN")
    C_HOST=$(jq -r --arg ip "$C_IP" 'first(.assets[] | select(.ip == $ip) | "\(.hostname) (\(.data_classification))") // "unknown"' "$INVENTORY")
    DEST="$C_HOST:$C_PORT"
    echo "EID 3       : $(jq -r .process_name <<< "$PROC") -> $C_IP:$C_PORT $C_HOST, zone $C_ZONE"
fi

WHITELISTED=unknown
if [[ -s $RISK_REGISTER ]]; then
    act "jq '[.. | .clinical_access_whitelist? // empty | .[]] | unique' risk_register.json"
    # Entries are DOMAIN\account: compare the account part, case-insensitively.
    if jq -e --arg u "$P_USER" '
        [.. | .clinical_access_whitelist? // empty | .[] | strings | ascii_downcase | split("\\") | last]
        | index($u | ascii_downcase) != null' "$RISK_REGISTER" > /dev/null; then
        WHITELISTED=yes
    else
        WHITELISTED=no
    fi
    echo "whitelist   : $P_USER in clinical_access_whitelist: $WHITELISTED"
fi
echo "off_hours   : $OFF_HOURS ($(hhmmss "$G_TS") vs business hours $(printf '%02d:00-%02d:00' "$BUSINESS_START" "$BUSINESS_END") UTC)"
[[ -n $AMBIGUITY ]] && echo "ambiguity   : $AMBIGUITY"
act "Ambiguity (scenario manifest): $AMBIGUITY"

# T1530 is data from cloud storage: only supported when the suspect process
# itself reaches an INTERNET destination (other processes in scope do not count).
INTERNET=0
[[ -n $CONN && $(jq -r '.dst_zone // ""' <<< "$CONN") == INTERNET ]] && INTERNET=1
TECHS=$(jq -c --argjson internet "$INTERNET" \
    '.mitre_techniques | map(select(. != "T1530" or $internet > 0))' "$MANIFEST")
echo "attack      : $(jq -r 'join(" ")' <<< "$TECHS")"

AUTH="the account is authorized for EHR access"
[[ $WHITELISTED == yes ]] && AUTH="the account is on the clinical access whitelist"
TIMING="outside business hours" RISK="the off-hours timing and the execution policy bypass make"
[[ $OFF_HOURS == yes ]] || { TIMING="during business hours"; RISK="the execution policy bypass makes"; }
HYP="$P_USER logged on to $DCLASS workstation $HOST ($LOGON_NAME, from $G_SRC_HOST) at $(hhmmss "$G_TS"), $TIMING, received $P_LIST and ran $X_CMD, which connected to $DEST. Although $AUTH, $RISK this a probable misuse of valid privileged credentials that must be escalated."
FIELDS='["hostname","timestamp","channel","event_id","user","logon_type","src_ip","source_fields.PrivilegeList","process_name","command_line","dst_ip","dst_port","dst_zone","asset.criticality","record_id"]'
REFS=$(jq -c --arg u "$P_USER" --arg conn "$CONN" '
    [.[] | select(.user == $u) | .record_id]
    + (if $conn == "" then [] else [$conn | fromjson | .record_id] end) | unique' <<< "$KEY")
echo "elapsed     : $(elapsed "$T0") seconds, ${#ACTIONS[@]} commands (first answer after ${TTFA}s)"
write_finding scenario_b cli "$START" "$TTFA" "$FIELDS" "$REFS" "$TECHS" "$HYP" medium
