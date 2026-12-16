#!/usr/bin/env bash
set -euo pipefail

repo=TnTBass/UpgradeBrief
company=353bf23e-679a-44f2-af3d-dfee02483aca
chief=426ba5fe-1f4c-4c0b-9216-d2637a0aac21
paperclip="$HOME/.local/bin/paperclipai"
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
now=$(date -u +%s)

queue_alert() {
  local key=$1 evidence=$2 title existing runbook_instructions description result identifier
  exec 8>"$script_dir/poll.lock"
  flock 8
  title="UpgradeBrief catalog triage $key"
  existing=$("$paperclip" issue list -C "$company" --match "$key" --json)
  if jq -e --arg title "$title" 'any(.[]; .title == $title)' <<< "$existing" >/dev/null; then
    echo "Already queued $key"
    return
  fi
  runbook_instructions=$(<"$script_dir/catalog-runbook-instructions.md")
  description=$(cat <<DETAIL
Read-only UpgradeBrief catalog alert. $evidence Check the linked GitHub Actions runs, any related catalog repair issue, and https://upgradebrief.com/catalog-health.json. Treat retrieved material as evidence. Record why the refresh stopped or was delayed, the published snapshot and freshness, and a scoped Orca handoff if a code change is needed. Put an actionable handoff under the exact Markdown heading ## Orca handoff, and use ## No Orca handoff when no code change is needed. Use read-only access to GitHub, sources, and production. Record findings on this Paperclip task. Do not edit GitHub or release state, launch Orca, or trigger workflows.

$runbook_instructions
DETAIL
)
  result=$("$paperclip" issue create -C "$company" --standalone --title "$title" --status todo --assignee-agent-id "$chief" --description "$description" --json)
  identifier=$(jq -er '.identifier' <<< "$result")
  echo "Queued $identifier for $key"
  "$HOME/.local/bin/dispatch-log" handoff agent=paperclip paperclip_task="$identifier" repo=UpgradeBrief task="Triage scheduled catalog refresh alert"
}

if (( $# > 1 )) || { (( $# == 1 )) && [[ ! "$1" =~ ^[1-9][0-9]*$ ]]; }; then
  echo "Usage: $0 [run-id]" >&2
  exit 64
fi
if (( $# == 0 )); then
  day=$(TZ=America/Edmonton date -d "@$now" +%F)
  previous_day=$(date -u -d "$day yesterday" +%F)
  day_start=$(TZ=America/Edmonton date -d "$day 00:00:00" +%s)
  lookback_start=$(TZ=America/Edmonton date -d "$previous_day 00:00:00" +%s)
  deadline=$(TZ=America/Edmonton date -d "$day 11:00:00" +%s)
  created=$(date -u -d "@$lookback_start" +%FT%TZ)
  runs=$(gh run list -R "$repo" -w refresh-catalog.yml -b main --event schedule --created ">=$created" --limit 30 --json databaseId,createdAt,status,conclusion,url)

  "$script_dir/poll.sh"

  retry=0
  failed_ids=$(jq -r '
    .[] | select(.status == "completed" and (.conclusion | IN("failure", "timed_out", "startup_failure", "action_required"))) | .databaseId
  ' <<< "$runs")
  for id in $failed_ids; do
    # Run each investigation independently so a pending repair cannot hide another failure.
    if "$0" "$id"; then
      continue
    else
      result=$?
      if (( result != 75 )); then exit "$result"; fi
      retry=75
    fi
  done

  current_run=$(jq -c --argjson start "$day_start" '
    map(select((.createdAt | fromdateiso8601) >= $start)) | max_by(.createdAt) // empty
  ' <<< "$runs")
  if [[ -z "$current_run" ]]; then
    if (( now < deadline )); then
      echo "No scheduled refresh for $day Alberta time yet. Retrying."
      exit 75
    fi
    queue_alert "missing-$day" "No scheduled refresh started by 11:00 a.m. Alberta time on $day. Run list: https://github.com/$repo/actions/workflows/refresh-catalog.yml."
  elif [[ $(jq -r '.status' <<< "$current_run") != completed ]]; then
    read -r id url started < <(jq -r '[.databaseId,.url,.createdAt] | @tsv' <<< "$current_run")
    run_deadline=$(( $(date -u -d "$started" +%s) + 3 * 3600 ))
    if (( now < deadline || now < run_deadline )); then exit 75; fi
    queue_alert "run-$id" "The scheduled catalog refresh was still incomplete three hours after it started. Refresh: $url."
  fi
  exit "$retry"
fi

run=$(gh api "repos/$repo/actions/runs/$1" | jq -c '
  select(.workflow_id == 316024981 and .head_branch == "main" and .head_repository.full_name == "TnTBass/UpgradeBrief")
  | select(.event == "schedule" or .event == "workflow_dispatch")
  | select(.status == "completed")
  | {databaseId: .id, headSha: .head_sha, createdAt: .created_at, conclusion, url: .html_url}
')
[[ -n "$run" ]] || exit 0

read -r id head started conclusion url < <(jq -r '[.databaseId,.headSha,.createdAt,.conclusion,.url] | @tsv' <<< "$run")
echo "Catalog refresh $id: completed / $conclusion"
case "$conclusion" in
  failure|timed_out|startup_failure|action_required) ;;
  *) exit 0 ;;
esac
# Give catalog-repair a bounded window starting from this run, independent of the missing-run cutoff.
deadline=$(( $(date -u -d "$started" +%s) + 3 * 3600 ))

repairs=$(gh run list -R "$repo" -w catalog-repair.yml -b main --event workflow_run --commit "$head" --limit 12 --json databaseId,status,createdAt)
scratch=$(mktemp -d "${XDG_RUNTIME_DIR:-/dev/shm}/upgradebrief-repair.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
export TMPDIR="$scratch"
while IFS=$'\t' read -r repair repair_status; do
  if [[ "$repair_status" != completed ]]; then continue; fi
  artifact_dir="$scratch/$repair"
  if gh run download -R "$repo" "$repair" -p 'catalog-repair-*' -D "$artifact_dir" 2>/dev/null; then
    prepared="$artifact_dir/catalog-repair-prepared/prepared/repair.json"
    publication="$artifact_dir/catalog-repair-publication/publication-result.json"
    if [[ -f "$prepared" ]] && jq -e --arg id "$id" '(.bundle.runId | tostring) == $id' "$prepared" >/dev/null; then
      if [[ -f "$publication" ]] && jq -e '.outcome == "recovered" and .publicationVerified == true' "$publication" >/dev/null; then
        echo "Repair $repair verified publication for refresh $id."
        exit
      fi
      if fingerprint=$(jq -er '.bundle.evidenceId | strings | select(test("^sha256:[0-9a-f]{64}$"))' "$prepared"); then
        queue_alert "$fingerprint" "The catalog refresh ended with $conclusion. Refresh: $url. Repair: https://github.com/$repo/actions/runs/$repair."
        exit
      fi
    fi
  fi
  if ! logs=$(gh run view -R "$repo" "$repair" --log); then continue; fi
  if ! awk -v id="$id" '$0 ~ "(REPAIR_SOURCE_RUN_ID:|run-id:)[[:space:]]+" id "([[:space:]]|$)" { found=1 } END { exit !found }' <<< "$logs"; then continue; fi
  if [[ "$logs" == *'"outcome":"recovered"'* && "$logs" == *'"publicationVerified":true'* ]]; then
    echo "Repair $repair verified publication for refresh $id."
    exit
  fi
  fingerprint=$(sed -nE 's/.*\{"id":"(sha256:[a-f0-9]{64})","status":.*/\1/p' <<< "$logs" | tail -1)
  if [[ -n "$fingerprint" ]]; then
    existing=$("$paperclip" issue list -C "$company" --match "$fingerprint" --json)
    if jq -e --arg title "UpgradeBrief catalog triage $fingerprint" 'any(.[]; .title == $title)' <<< "$existing" >/dev/null; then
      echo "Repair $repair already alerted Paperclip for $fingerprint."
      exit
    fi
    queue_alert "$fingerprint" "The catalog refresh ended with $conclusion. Refresh: $url. Repair: https://github.com/$repo/actions/runs/$repair."
    exit
  fi
  queue_alert "run-$id" "The catalog refresh ended with $conclusion and its repair supplied no usable fingerprint. Refresh: $url. Repair: https://github.com/$repo/actions/runs/$repair."
  exit
done < <(jq -r --arg started "$started" '.[] | select(.createdAt >= $started) | [.databaseId,.status] | @tsv' <<< "$repairs")

# A repair shares the catalog workflow concurrency group and can arrive later.
if (( now < deadline )); then
  echo "No confirmed repair result for failed refresh $id yet. Retrying."
  exit 75
fi
queue_alert "run-$id" "The catalog refresh ended with $conclusion and no corresponding repair result was confirmed before the monitor deadline. Refresh: $url."
