#!/bin/bash
# 6-cli_scenario_c.sh - investigate scenario C (medical IoT egress from
# med-mri-02) with CLI tools only.
#
# Usage: ./6-cli_scenario_c.sh
# Reads  $ASSETS_DIR/scenarios/scenario_c_medical_egress.json
#        $HANDOFF_DIR/data/network_events.json (network records, NDJSON)
#        $HANDOFF_DIR/context/asset_inventory.json (device IP)
#        $HANDOFF_DIR/context/network_zones.json (zone CIDRs, inter_zone_rules)
#        $IOC_CONTEXT (default: $ASSETS_DIR/3x03_assets/ioc_context.json, else
#        $HOME/3x03_assets/ioc_context.json; optional)
# Writes findings/scenario_c_cli.json (finding schema, interface cli)
#
# Zones are resolved by CIDR, most specific prefix first. Beacons are the
# firewall flows between the device and the destination; IDS alerts on the
# same pair are reported apart. time_to_first_answer_seconds: wall clock until
# the flows are matched and the zone policy verdict is known.
set -euo pipefail
export LC_ALL=C

HANDOFF_DIR="${HANDOFF_DIR:-$HOME/3x00_handoff/evidence_handoff}"
ASSETS_DIR="${ASSETS_DIR:-$HOME/3x04_assets}"
NETWORK="$HANDOFF_DIR/data/network_events.json"
INVENTORY="$HANDOFF_DIR/context/asset_inventory.json"
ZONES="$HANDOFF_DIR/context/network_zones.json"
MANIFEST="$ASSETS_DIR/scenarios/scenario_c_medical_egress.json"
if [[ -z ${IOC_CONTEXT:-} ]]; then
    IOC_CONTEXT="$ASSETS_DIR/3x03_assets/ioc_context.json"
    [[ -s $IOC_CONTEXT ]] || IOC_CONTEXT="$HOME/3x03_assets/ioc_context.json"
fi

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

for f in "$MANIFEST" "$NETWORK" "$INVENTORY" "$ZONES"; do [[ -s $f ]] || die "not found: $f"; done
SCOPE=$(mktemp)
trap 'rm -f "$SCOPE"' EXIT
hhmm() { sed -E 's/^.*T([0-9]{2}:[0-9]{2}).*$/\1Z/' <<< "$1"; }

# zone_of: zone_id of the input IP; the most specific CIDR wins.
# shellcheck disable=SC2016 # jq program: $vars are jq variables
ZONE_JQ='
def ip2n: split(".") | map(tonumber) | .[0] * 16777216 + .[1] * 65536 + .[2] * 256 + .[3];
def in_cidr($c): ($c | split("/")) as [$net, $len] | pow(2; 32 - ($len | tonumber)) as $size
    | ((ip2n / $size) | floor) == (($net | ip2n) / $size | floor);
def zone_of($zones): . as $ip
    | [$zones[] | .zone_id as $z | .cidrs[] | select(. as $c | $ip | in_cidr($c))
       | {zone: $z, len: (split("/")[1] | tonumber)}]
    | max_by(.len) | .zone // "unknown";'

T0=$(clock)
START=$(iso_now)

act "jq '{host_path, time_window, mitre_techniques, zone_violation}' scenario_c_medical_egress.json"
DEVICE=$(jq -r '.host_path[0] | sub(" .*$"; "")' "$MANIFEST")
DST=$(jq -r '.host_path[1] | capture("(?<ip>[0-9]+(\\.[0-9]+){3})").ip' "$MANIFEST")
TECHS=$(jq -c '.mitre_techniques' "$MANIFEST")
act "jq '.assets[] | select(.hostname == \"$DEVICE\") | .ip' asset_inventory.json"
SRC=$(jq -r --arg h "$DEVICE" 'first(.assets[] | select(.hostname == $h) | .ip) // empty' "$INVENTORY")
[[ -n $SRC ]] || die "$DEVICE not in asset inventory"
echo "scenario    : $(basename "$MANIFEST" .json)"

act "grep -F '\"$SRC\"' network_events.json | jq -c 'select(.src_ip == \"$SRC\" and .dst_ip == \"$DST\")' > scope"
grep -F "\"$SRC\"" "$NETWORK" |
    jq -c --arg s "$SRC" --arg d "$DST" 'select(.src_ip == $s and .dst_ip == $d)' > "$SCOPE" || true
[[ -s $SCOPE ]] || die "no network record from $SRC to $DST"
MATCHED=$(wc -l < "$SCOPE")

act "jq --slurpfile z network_zones.json '\"$SRC\", \"$DST\" | zone_of(\$z[0].zones)' + inter_zone_rules lookup"
read -r SRC_ZONE DST_ZONE < <(jq -rn --slurpfile z "$ZONES" --arg s "$SRC" --arg d "$DST" \
    "$ZONE_JQ"' [($s | zone_of($z[0].zones)), ($d | zone_of($z[0].zones))] | @tsv')
POLICY=$(jq -r --arg f "$SRC_ZONE" --arg t "$DST_ZONE" \
    'first(.inter_zone_rules[] | select(.from == $f and .to == $t) | "\(.action) (\(.severity)): \(.notes)") // "no rule"' "$ZONES")
TTFA=$(elapsed "$T0")
DST_PORT=$(jq -rs 'map(.dst_port) | unique | map(tostring) | join(",")' "$SCOPE")
echo "src_ip      : $SRC ($DEVICE, $SRC_ZONE zone)"
echo "dst_ip      : $DST:$DST_PORT ($DST_ZONE zone)"
echo "matched     : $MATCHED records in network_events.json ($(jq -rs 'group_by(.source_type) | map("\(length) \(.[0].source_type)") | join(", ")' "$SCOPE"))"

act "jq -s 'map(select(.source_type == \"firewall\")) | sort_by(.timestamp) | intervals, bytes_out' scope"
jq -rs '
    map(select(.source_type == "firewall")) | sort_by(.timestamp)
    | . as $f | range(0; length) as $i | $f[$i]
    | "beacon_\($i + 1)    : \(.timestamp)  (bytes_out: \(.bytes_out // 0 | . / 1024 | . * 10 | round / 10)KB"
      + (if $i == 0 then ")" else ", interval: \(((.timestamp | fromdate) - ($f[$i - 1].timestamp | fromdate)) / 60 | round) min)" end)' \
    "$SCOPE"
read -r FLOWS F_FIRST F_LAST TOTAL_OUT INTERVALS < <(jq -rs '
    map(select(.source_type == "firewall")) | sort_by(.timestamp)
    | [length, first.timestamp, last.timestamp, (map(.bytes_out // 0) | add),
       ([range(1; length) as $i | ((.[$i].timestamp | fromdate) - (.[$i - 1].timestamp | fromdate)) / 60 | round]
        | unique | map(tostring) | join(","))] | @tsv' "$SCOPE")
ALERTS=$(jq -rs 'map(select(.source_type == "suricata")) | map("\(.timestamp) \(.signature)") | join("; ")' "$SCOPE")
[[ -n $ALERTS ]] && echo "ids alert   : $ALERTS"
echo "zone        : $SRC_ZONE -> $DST_ZONE  $POLICY"

IOC_REP="not checked"
if [[ -s $IOC_CONTEXT ]]; then
    act "jq '.indicators[\"$DST\"]' ioc_context.json"
    IOC_REP=$(jq -r --arg d "$DST" '.indicators[$d] // empty
        | "\(.reputation) (\(.categories // [] | join(",")); \(.threat_actor // "no actor"))"' "$IOC_CONTEXT")
    [[ -n $IOC_REP ]] || IOC_REP="not listed"
    echo "ioc         : $DST $IOC_REP"
fi
echo "attack      : $(jq -r 'join(" ")' <<< "$TECHS")"

PERIOD="every $INTERVALS minutes"
[[ $INTERVALS == *,* ]] && PERIOD="at irregular intervals ($INTERVALS min)"
VERDICT="the zone policy forbids this egress"
[[ $POLICY == BLOCK* ]] || VERDICT="the zone policy has no rule for this path"
HYP="$DEVICE ($SRC, $SRC_ZONE) made $FLOWS firewall-allowed connections to $DST:$DST_PORT $PERIOD from $(hhmm "$F_FIRST") to $(hhmm "$F_LAST"), sending $((TOTAL_OUT / 1024)) KB in total. The destination is $IOC_REP in the IOC feed and $VERDICT, so this is C2 beaconing with probable data exfiltration from a medical device."
CONF=high
[[ $IOC_REP == malicious* && $POLICY == BLOCK* ]] || CONF=medium
FIELDS='["src_ip","dst_ip","dst_port","source_type","timestamp","bytes_out","signature","record_id","zones.cidrs","inter_zone_rules","indicators.reputation"]'
REFS=$(jq -sc 'sort_by(.timestamp) | map(.record_id)' "$SCOPE")
echo "elapsed     : $(elapsed "$T0") seconds, ${#ACTIONS[@]} commands (first answer after ${TTFA}s)"
write_finding scenario_c cli "$START" "$TTFA" "$FIELDS" "$REFS" "$TECHS" "$HYP" "$CONF"
