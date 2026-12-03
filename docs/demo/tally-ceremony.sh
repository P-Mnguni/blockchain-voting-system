#!/bin/bash
# Demo: the tally ceremony, streaming progress in real time.
#
# Usage (host): bash docs/demo/tally-ceremony.sh <election-id> <ceremony-dir>
# Run from the repo root: cd ~/blockchain-voting-system
set -e

ELECTION_ID="$1"
CEREMONY_DIR="$2"
TALLY_URL="${TALLY_URL:-http://localhost:8082}"

if [ -z "$ELECTION_ID" ] || [ -z "$CEREMONY_DIR" ]; then
  echo "Usage: $0 <election-id> <ceremony-dir>"
  echo ""
  echo "  election-id:   e.g. tally-test-1796310000000000000"
  echo "  ceremony-dir:  e.g. /ceremony/e2e-1796310000000000000"
  exit 1
fi

clear
echo "=== The Tally Ceremony ==="
echo "Encrypted ballots become a verifiable result — with visible progress."
echo ""
sleep 2

echo "\$ tally-service tally --election=$ELECTION_ID --stream"
echo ""
sleep 1

# Stream SSE and pretty-print each progress event
curl -N -s -X POST "$TALLY_URL/tally/$ELECTION_ID" \
    -H "Content-Type: application/json" \
    -H "Accept: text/event-stream" \
    -d "{\"ceremonyDir\":\"$CEREMONY_DIR\"}" \
    | while IFS= read -r line; do
        # Skip blank lines and "event:" lines — we only care about "data:"
        [[ "$line" == data:* ]] || continue

        json="${line#data: }"
        phase=$(echo "$json" | jq -r '.phase // empty')
        status=$(echo "$json" | jq -r '.status // empty')
        step=$(echo "$json" | jq -r '.step // empty')
        message=$(echo "$json" | jq -r '.message // empty')
        detail=$(echo "$json" | jq -r '.detail // empty')

        # Only print "done" and "failed" events — skip "started" to reduce noise
        if [[ "$status" == "done" ]]; then
            if [[ "$phase" == "complete" ]]; then
                printf "\n=== TALLY COMPLETE ===\n"
                printf "%s\n" "$detail"
            elif [[ -n "$detail" ]]; then
                printf "[%d/6] %-40s — done  (%s)\n" "$step" "$message" "$detail"
            else
                printf "[%d/6] %-40s — done\n" "$step" "$message"
            fi
        elif [[ "$status" == "failed" ]]; then
            printf "[%d/6] %-40s — FAILED (%s)\n" "$step" "$message" "$detail"
            exit 1
        fi
    done

sleep 3
echo ""
echo "3-of-5 shares authorized decryption; no single party could decrypt alone."
sleep 4
