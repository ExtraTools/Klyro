#!/bin/bash
# Run from a trusted machine with authenticated gh and OpenSSL 3.
set -euo pipefail
umask 077
export GH_REPO=ExtraTools/Klyro
api=repos/$GH_REPO/actions/workflows/klyro-vps.yml
dir=$(mktemp -d)
trap 'rm -f -- "$dir/key" "$dir/cert" "$dir/report"; rmdir "$dir"' EXIT
openssl req -x509 -newkey rsa:3072 -nodes -days 1 -subj /CN=Klyro-audit -keyout "$dir/key" -outform DER -out "$dir/cert" 2>/dev/null
cert=$(base64 -w0 "$dir/cert")
last=$(gh api "$api/runs?per_page=1" --jq '.workflow_runs[0].id // 0')
gh api -X POST "$api/dispatches" -f ref=beta -f 'inputs[task]=audit' -f "inputs[recipient]=$cert" >/dev/null
for i in {1..20}; do
    run=$(gh api "$api/runs?per_page=10" --jq ".workflow_runs[] | select(.id > $last and .display_title == \"Klyro VPS · audit\" and .head_branch == \"beta\") | .id" | head -1)
    if [[ -n "$run" ]]; then break; fi
    sleep 3
done
[[ "$run" =~ ^[0-9]+$ ]]
echo "https://github.com/$GH_REPO/actions/runs/$run" >&2
for i in {1..90}; do
    status=$(gh api "repos/$GH_REPO/actions/runs/$run" --jq '.conclusion // .status')
    case "$status" in
      success) break ;;
      queued|in_progress|waiting|pending|requested) sleep 4 ;;
      *) echo "$status" >&2; exit 1 ;;
    esac
done
[[ "$status" == success ]]
gh run view "$run" --log | sed -nE 's#^.*Z disk-report=([A-Za-z0-9+/=]+)\r?$#\1#p' | base64 -d > "$dir/report"
test -s "$dir/report"
openssl cms -decrypt -binary -inform DER -in "$dir/report" -inkey "$dir/key" | python3 -m json.tool
