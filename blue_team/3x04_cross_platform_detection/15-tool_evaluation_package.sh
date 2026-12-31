#!/bin/bash
# 15-tool_evaluation_package.sh - assemble tool_evaluation/ with its locked
# layout and a MANIFEST.json of every file (path, size, sha256).
#
# Usage: ./15-tool_evaluation_package.sh [output_dir]
#   output_dir  default: ./tool_evaluation
# Reads  findings/, rules/wazuh/, comparison/, playbook/, brief/, workspace/
#        and the task scripts 0-13 of the current directory
# Writes output_dir/ (rebuilt from scratch) and, when $TOOL_EVAL names another
#        directory (m3_env.sh sets ~/3x04_package/tool_evaluation), a mirror there
#
# Aborts before copying anything when a required file is missing or empty, a
# JSON file does not parse, an XML rule is not well formed, a finding breaks
# the locked schema, or the brief or playbook exceeds 900 words.
set -euo pipefail
export LC_ALL=C

OUT_DIR="${1:-tool_evaluation}"
MAX_WORDS=900

die() { echo "error: $*" >&2; exit 1; }
for tool in jq xmllint sha256sum python3; do command -v "$tool" > /dev/null || die "$tool not on PATH"; done

FINDINGS=(findings/{anchor,scenario_a,scenario_b,scenario_c}_{cli,export}.json)
RULES=(rules/wazuh/{001_ssh_brute_force,003_interpreter_abuse,010_credential_theft_chain}.xml
       rules/wazuh/translation_report.json)
COMPARISON=(comparison/questions/q{1,2,3,4}.yml comparison/query_comparison.json
            comparison/tradeoff_table.json comparison/tradeoff_table.md comparison/workflow_comparison.json)
PLAYBOOK=(playbook/tool_agnostic_playbook.md)
BRIEF=(brief/vendor_brief.md)
WORKSPACE=(workspace/workspace_init.json)
RUNTIME=(0-tool_check.sh 1-wazuh_workspace.sh 2-cli_anchor.sh 3-export_anchor.sh
         4-cli_scenario_a.sh 5-cli_scenario_b.sh 6-cli_scenario_c.sh 7-export_scenario_a.sh
         8-export_scenario_b.sh 9-export_scenario_c.sh 10-rule_translation.sh
         11-query_comparison.sh 12-tradeoff_analysis.sh 13-workflow_comparison.sh)

# --- verify every input before touching the output ---------------------------
[[ -s ${BRIEF[0]} ]] || die "vendor brief missing or empty: ${BRIEF[0]}"
[[ -s ${PLAYBOOK[0]} ]] || die "playbook missing or empty: ${PLAYBOOK[0]}"
missing=()
for f in "${FINDINGS[@]}" "${RULES[@]}" "${COMPARISON[@]}" "${WORKSPACE[@]}" "${RUNTIME[@]}"; do
    [[ -s $f ]] || missing+=("$f")
done
[[ ${#missing[@]} -eq 0 ]] || die "missing or empty: ${missing[*]}"
for f in "${FINDINGS[@]}" "${RULES[@]}" "${COMPARISON[@]}" "${WORKSPACE[@]}"; do
    case $f in
        *.json) jq empty "$f" 2> /dev/null || die "invalid JSON: $f" ;;
        *.xml)  xmllint --noout "$f" 2> /dev/null || die "XML not well formed: $f" ;;
        *.yml)  python3 -c 'import sys, yaml; yaml.safe_load(open(sys.argv[1]))' "$f" 2> /dev/null ||
                    die "invalid YAML: $f" ;;
    esac
done
for f in "${BRIEF[0]}" "${PLAYBOOK[0]}"; do
    words=$(wc -w < "$f")
    [[ $words -le $MAX_WORDS ]] || die "$f has $words words (max $MAX_WORDS)"
done
# shellcheck disable=SC2016 # jq program
jq -e -s '
    def keys13: ["actions", "attack_techniques", "confidence", "created_at", "event_refs", "fields_touched",
                 "finding_id", "hypothesis", "interface", "investigation_end", "investigation_start",
                 "scenario_id", "time_to_first_answer_seconds"];
    all(.[]; (keys == keys13) and (.finding_id == .scenario_id + "_" + .interface)
             and (.interface | IN("cli", "wazuh_export")) and (.confidence | IN("low", "medium", "high"))
             and (.actions | length <= 20) and (.time_to_first_answer_seconds | type == "number"))' \
    "${FINDINGS[@]}" > /dev/null || die "a finding breaks the locked schema"

# --- assemble -----------------------------------------------------------------
STAGE=$(mktemp -d "${OUT_DIR%/}.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
copy_group() {
    local label=$1 dest=$2
    shift 2
    mkdir -p "$STAGE/$dest"
    for f in "$@"; do
        mkdir -p "$STAGE/$dest/$(dirname "${f#"$dest"/}")"
        cp -L "$f" "$STAGE/$dest/${f#"$dest"/}"
    done
    printf 'copying %-10s ... %d file%s\n' "$label" "$#" "$([[ $# -eq 1 ]] || echo s)"
}
copy_group findings findings "${FINDINGS[@]}"
copy_group rules rules/wazuh "${RULES[@]}"
copy_group comparison comparison "${COMPARISON[@]}"
copy_group playbook playbook "${PLAYBOOK[@]}"
copy_group brief brief "${BRIEF[@]}"
copy_group workspace workspace "${WORKSPACE[@]}"
mkdir -p "$STAGE/runtime"
for f in "${RUNTIME[@]}"; do cp -L "$f" "$STAGE/runtime/"; done
printf 'copying %-10s ... %d files\n' runtime "${#RUNTIME[@]}"

(cd "$STAGE" && find . -type f ! -name MANIFEST.json | sed 's|^\./||' | sort | while read -r f; do
    printf '%s\t%s\t%s\n' "$f" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)"
done) | jq -R -s --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" '
    split("\n") | map(select(length > 0) | split("\t") | {path: .[0], size: (.[1] | tonumber), sha256: .[2]})
    | {package: "tool_evaluation", generated_at: $at, entry_count: length, entries: .}' \
    > "$STAGE/MANIFEST.json"
ENTRIES=$(jq '.entry_count' "$STAGE/MANIFEST.json")
echo "MANIFEST.json      : $ENTRIES entries"

# Sanity: every manifest hash matches its file, and every file is in the manifest.
(cd "$STAGE" && jq -r '.entries[] | "\(.sha256)  \(.path)"' MANIFEST.json | sha256sum --quiet -c -) ||
    die "manifest hash mismatch"
[[ $(find "$STAGE" -type f ! -name MANIFEST.json | wc -l) -eq $ENTRIES ]] || die "manifest does not list every file"
echo "sanity check       : ok"

chmod 755 "$STAGE"
rm -rf "$OUT_DIR"
mv "$STAGE" "$OUT_DIR"
trap - EXIT
if [[ -n ${TOOL_EVAL:-} && $(realpath -m "$TOOL_EVAL") != "$(realpath -m "$OUT_DIR")" ]]; then
    mkdir -p "$(dirname "$TOOL_EVAL")"
    rm -rf "$TOOL_EVAL"
    cp -a "$OUT_DIR" "$TOOL_EVAL"
    echo "mirror             : $TOOL_EVAL"
fi
echo "${OUT_DIR%/}/ ready"
