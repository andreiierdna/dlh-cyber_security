#!/bin/bash
# 8-investigate_B.sh - CLI investigation of INC-*-B with the change-ticket
# question settled on evidence: host, window, actor (ticket owner) and scope
# (approved activity vs observed egress / IOC hits) are checked one by one.
# Any mismatch means the ticket does not cover the activity (TP). The ticket
# and IOC outcomes are written into the finding's actions as
# "ticket_match_outcome: ..." and "matches_ioc: ...".
# shellcheck disable=SC2016  # single-quoted q arguments are jq programs
set -euo pipefail
DIR="$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=shift_env.sh
source "$DIR/shift_env.sh"
# shellcheck source=inv_lib.sh
source "$DIR/inv_lib.sh"

inv_init inv-B B
need_json "$TAG" "$ASSETS_DIR/change_tickets.json"
need_json "$TAG" "$ASSETS_DIR/assets.json"

# Asset context: assets.json first, the pack inventory (enriched .asset) as fallback.
while IFS= read -r h; do
    line=$(q -r --arg h "$h" '.assets[] | select((.hostname | ascii_downcase) == $h)
        | "\(.criticality // "unknown") \(.data_classification // .zone // "unknown") assets.json"' "$ASSETS_DIR/assets.json")
    if [[ -z $line ]]; then
        line=$(qg -m 200 -i -F "$h" "$ENRICHED" | q -r --arg h "$h" 'select(((.hostname // "") | ascii_downcase) == $h
            and .asset != null) | .asset | "\(.criticality // "unknown") \(.zone // "unknown") pack-inventory(not in assets.json)"' |
            head -1 || true)
    fi
    read -r crit dclass src <<< "${line:-unknown unknown none}"
    echo "[$TAG] host: $h (criticality: $crit, data_class: $dclass, source: $src)"
done < <(jq -r '.[]' <<< "$HOSTS")

inv_pull_events
inv_timeline 6
inv_ioc_check
inv_baseline
inv_rules

# Accounts acting in the incident: alert users plus successful-logon users.
ACCOUNTS=$(q -s -c --argjson inc "$INC" '($inc.user_list + map(select(.event_category == "authentication"
    and .event_outcome == "success") | .user // empty)) | map(ascii_downcase) | unique' "$EVENTS")
EXTERNAL=$(q -s -c 'map(select(.dst_ip != null and (.dst_ip | test("^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)") | not)))
    | map("\(.dst_ip):\(.dst_port // "-")") | unique' "$EVENTS")
OUTCOME=$(q -c --argjson inc "$INC" --argjson hosts "$HOSTS" --argjson ext "$EXTERNAL" --argjson hits "$IOC_HITS" '
    [.tickets[] | (.window | split("/")) as $w | select(any(.hosts[]; ascii_downcase as $h | $hosts | index($h)))
     | {ticket_id, owner, approved_activity, note: (.note // ""),
        host: "match",
        window: (if ($w[0] <= $inc.last_seen and $w[1] >= $inc.first_seen) then "match"
                 else "mismatch (incident \($inc.first_seen)..\($inc.last_seen) outside \($w[0])..\($w[1]))" end),
        owner_check: "pending",
        scope: (if ($hits | map(select(.type == "ip")) | length) > 0
                then "mismatch (feed IP \($hits | map(select(.type == "ip") | .value) | unique | join(",")) not in approved activity)"
                elif ($ext | length) > 0 then "mismatch (external egress \($ext[:3] | join(",")) not in approved activity)"
                else "match" end)}]' "$ASSETS_DIR/change_tickets.json")
# Owner check: every acting account must be the ticket owner (site suffix allowed).
OUTCOME=$(q -c --argjson acc "$ACCOUNTS" 'map(.owner as $o | .owner_check =
    (if ($acc | length) == 0 then "unverified (no acting account in the events)"
     elif all($acc[]; . == ($o | ascii_downcase) or (split("_")[0] == ($o | ascii_downcase))) then "match"
     else "mismatch (acting \($acc | join(",")) vs owner \($o))" end))' <<< "$OUTCOME")

TICKET_LINE=""
if [[ $(jq 'length' <<< "$OUTCOME") -eq 0 ]]; then
    TICKET_LINE="ticket_match_outcome: no change ticket lists $(jq -r 'join(",")' <<< "$HOSTS"); activity is not approved change"
    echo "[$TAG] ticket match: NONE for $(jq -r 'join(",")' <<< "$HOSTS")"
    VERDICT="TP (no approved change covers the host)"
else
    jq -r --arg t "$TAG" '.[] | "[\($t)] ticket match: \(.ticket_id) FOUND",
        "[\($t)]   host match:   OK",
        "[\($t)]   window match: \(if .window == "match" then "OK" else "FAIL (\(.window))" end)",
        "[\($t)]   owner match:  \(if .owner_check == "match" then "OK" else "FAIL (\(.owner_check))" end)",
        "[\($t)]   scope match:  \(if .scope == "match" then "OK" else "FAIL (\(.scope))" end)",
        (if .note != "" then "[\($t)]   ticket note:  \(.note)" else empty end)' <<< "$OUTCOME"
    TICKET_LINE=$(jq -r '"ticket_match_outcome: " + (map("\(.ticket_id) host=\(.host) window=\(.window) owner=\(.owner_check) scope=\(.scope)") | join("; "))' <<< "$OUTCOME")
    if jq -e 'any(.[]; .window == "match" and .owner_check == "match" and .scope == "match")' <<< "$OUTCOME" > /dev/null; then
        VERDICT="covered by approved change (FP candidate; triage already marked TP, review)"
    else
        VERDICT="TP (ticket does not cover observed activity scope or actor)"
    fi
fi
OUT_HITS=$(jq -c '[.[] | select(.type == "ip")] | unique_by(.value)' <<< "$IOC_HITS")
jq -r --arg t "$TAG" '.[] | "[\($t)] ioc_match: \(.value) (type: \(.type), confidence: \(.confidence), cluster: HC-RED7)"' <<< "$OUT_HITS"
IOC_LINE=""
[[ $(jq 'length' <<< "$IOC_HITS") -eq 0 ]] ||
    IOC_LINE="matches_ioc: $(jq -r 'map("\(.value) (\(.type), \(.confidence))") | unique | join(", ")' <<< "$IOC_HITS")"
echo "[$TAG] verdict: $VERDICT"

inv_hypothesis
if [[ $CONFIDENCE != high ]]; then
    AMBIGUITY="$AMBIGUITY Ticket outcome: ${TICKET_LINE#ticket_match_outcome: }. A partial ticket match is not coverage; confirm the actor's authorization with the ticket owner before any closure."
fi
inv_write_finding "$WS/investigations/incident_B.json" cli 6 "$TICKET_LINE" "$IOC_LINE" "verdict: $VERDICT"
jq -e 'any(.actions[]; startswith("ticket_match_outcome: "))' "$WS/investigations/incident_B.json" > /dev/null ||
    fail "$TAG" "ticket match outcome not documented in incident_B.json"
