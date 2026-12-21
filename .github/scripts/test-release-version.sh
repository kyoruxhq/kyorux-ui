#!/usr/bin/env bash
set -euo pipefail

export IMAGE=registry.example.test/console
export DIGEST=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export OTHER_DIGEST=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
export STATE_FILE
STATE_FILE=$(mktemp)
trap 'rm -f "$STATE_FILE"' EXIT

docker() {
  case "$3" in
    inspect)
      [[ "$4" == "$IMAGE:1.2.3" ]] || return 1
      case "$(cat "$STATE_FILE")" in
        missing) echo "ERROR: $4: not found" >&2; return 1 ;;
        denied) echo "ERROR: unauthorized" >&2; return 1 ;;
        same) echo "$DIGEST" ;;
        different) echo "$OTHER_DIGEST" ;;
        created) echo "$DIGEST" ;;
      esac
      ;;
    create)
      [[ "$(cat "$STATE_FILE")" == missing && "$*" == *"$IMAGE@$DIGEST" ]] || return 1
      echo created > "$STATE_FILE"
      ;;
    *) return 1 ;;
  esac
}
export -f docker

publish() { bash .github/scripts/release-version.sh publish "$IMAGE" 1.2.3 "$DIGEST"; }
verify() { bash .github/scripts/release-version.sh verify "$IMAGE" 1.2.3 "$DIGEST"; }
for state in same missing; do
  echo "$state" > "$STATE_FILE"
  publish
  [[ "$(cat "$STATE_FILE")" == same || "$(cat "$STATE_FILE")" == created ]]
done
for state in different denied; do
  echo "$state" > "$STATE_FILE"
  if publish >/dev/null 2>&1; then exit 1; fi
  [[ "$(cat "$STATE_FILE")" == "$state" ]]
done
echo same > "$STATE_FILE"
verify
for state in different missing denied; do
  echo "$state" > "$STATE_FILE"
  if verify >/dev/null 2>&1; then exit 1; fi
  [[ "$(cat "$STATE_FILE")" == "$state" ]]
done
if bash .github/scripts/release-version.sh verify "$IMAGE" main "$DIGEST" >/dev/null 2>&1; then exit 1; fi
