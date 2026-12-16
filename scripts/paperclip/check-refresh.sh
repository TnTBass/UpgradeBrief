#!/usr/bin/env bash
set -euo pipefail

repo=TnTBass/UpgradeBrief
company=353bf23e-679a-44f2-af3d-dfee02483aca
chief=426ba5fe-1f4c-4c0b-9216-d2637a0aac21
paperclip="$HOME/.local/bin/paperclipai"
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
now=$(date -u +%s)

queue_alert() {
  local key=$1 evidence=$2 repeat_run=${3:-} title existing runbook_instructions description result identifier
  local task_id marker comments repeat_dir cursor next_cursor
  local -a page=()
  exec 8>"$script_dir/poll.lock"
  flock 8
  title="UpgradeBrief catalog triage $key"
  existing=$("$paperclip" issue list -C "$company" --match "$key" --json)
  existing=$(jq -c --arg title "$title" 'map(select(.title == $title)) | max_by(.createdAt) // empty' <<< "$existing")
  if [[ -n "$existing" ]]; then
    identifier=$(jq -er '.identifier | select(test("^EXP-[1-9][0-9]*$"))' <<< "$existing")
    echo "Already queued $key as $identifier"
    # The originating run may have been picked up by the issue poller first.
    if [[ -z "$repeat_run" ]] || jq -e --arg started "$started" '.createdAt[:19] >= $started[:19]' <<< "$existing" >/dev/null; then
      return
    fi
    repeat_dir="$script_dir/orca-repeat-failures/$identifier"
    if [[ -f "$repeat_dir/$repeat_run" ]]; then return; fi
    task_id=$(jq -er '.id' <<< "$existing")
    marker="<!-- upgradebrief-repeat-refresh:$repeat_run -->"
    cursor=
    while true; do
      comments=$("$paperclip" issue comments "$task_id" --order asc --limit 100 "${page[@]}" --json)
      if jq -e --arg marker "$marker" 'any(.[]; (.body // "" | contains($marker)) and (.deletedAt == null))' <<< "$comments" >/dev/null; then break; fi
      if (( $(jq 'length' <<< "$comments") < 100 )); then
        "$paperclip" issue comment "$task_id" --body "$(printf 'The catalog refresh failed again with the same repair fingerprint.\n\n%s\n\n%s' "$evidence" "$marker")" --json >/dev/null
        echo "Recorded repeat refresh $repeat_run on $identifier"
        break
      fi
      next_cursor=$(jq -er 'last.id' <<< "$comments")
      if [[ "$next_cursor" == "$cursor" ]]; then
        echo "Paperclip comment pagination stopped advancing for $identifier" >&2
        return 1
      fi
      cursor=$next_cursor
      page=(--after-comment-id "$cursor")
    done
    mkdir -p -- "$repeat_dir"
    touch -- "$repeat_dir/$repeat_run"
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

  retry=0
  "$script_dir/poll.sh" || retry=$?
  runs=$(gh run list -R "$repo" -w refresh-catalog.yml -b main --event schedule --created ">=$created" --limit 30 --json databaseId,createdAt,status,conclusion,url)

  failed_ids=$(jq -r '
    .[] | select(.status == "completed" and (.conclusion | IN("failure", "timed_out", "startup_failure", "action_required"))) | .databaseId
  ' <<< "$runs")
  for id in $failed_ids; do
    # Run each investigation independently so a pending repair cannot hide another failure.
    "$0" "$id" || retry=$?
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

run=$(gh api "repos/$repo/actions/runs/$1" | jq -r --arg repo "$repo" '
  select(.path == ".github/workflows/refresh-catalog.yml" and .head_branch == "main" and .head_repository.full_name == $repo)
  | select(.event == "schedule" or .event == "workflow_dispatch")
  | select(.status == "completed")
  | [.id,.created_at,.conclusion,.html_url] | @tsv
')
[[ -n "$run" ]] || exit 0

IFS=$'\t' read -r id started conclusion url <<< "$run"
echo "Catalog refresh $id: completed / $conclusion"
case "$conclusion" in
  failure|timed_out|startup_failure|action_required) ;;
  *) exit 0 ;;
esac
# Give catalog-repair a bounded window starting from this run, independent of the missing-run cutoff.
deadline=$(( $(date -u -d "$started" +%s) + 3 * 3600 ))

# The repair may run on a newer main commit. Its evidence ties it to the refresh run ID.
repairs=$(gh run list -R "$repo" -w catalog-repair.yml -b main --event workflow_run --created ">=$started" --limit 12 --json databaseId,status)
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
        queue_alert "$fingerprint" "The catalog refresh ended with $conclusion. Refresh: $url. Repair: https://github.com/$repo/actions/runs/$repair." "$id"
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
    queue_alert "$fingerprint" "The catalog refresh ended with $conclusion. Refresh: $url. Repair: https://github.com/$repo/actions/runs/$repair." "$id"
    exit
  fi
  queue_alert "run-$id" "The catalog refresh ended with $conclusion and its repair supplied no usable fingerprint. Refresh: $url. Repair: https://github.com/$repo/actions/runs/$repair."
  exit
done < <(jq -r '.[] | [.databaseId,.status] | @tsv' <<< "$repairs")

# A repair shares the catalog workflow concurrency group and can arrive later.
if (( now < deadline )); then
  echo "No confirmed repair result for failed refresh $id yet. Retrying."
  exit 75
fi
queue_alert "run-$id" "The catalog refresh ended with $conclusion and no corresponding repair result was confirmed before the monitor deadline. Refresh: $url."
