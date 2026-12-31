#!/bin/bash
# 7-investigate_A.sh - CLI investigation of INC-*-A: pull the hosts' events
# around the incident, rebuild the timeline, check the IOC feed and the
# baseline, read the fired rules, and write investigations/incident_A.json
# (Locked Finding Schema, interface cli, >= 6 event_refs, >= 2 techniques).
set -euo pipefail
DIR="$(dirname "${BASH_SOURCE[0]}")"
# shellcheck source=shift_env.sh
source "$DIR/shift_env.sh"
# shellcheck source=inv_lib.sh
source "$DIR/inv_lib.sh"

inv_init inv-A A
inv_pull_events
inv_timeline 6
inv_ioc_check
inv_baseline
inv_rules
inv_hypothesis
inv_write_finding "$WS/investigations/incident_A.json" cli 6
