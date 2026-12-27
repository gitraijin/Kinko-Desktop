#!/bin/sh
# Uses a built kinko like somebody who just got it: scripts/smoke.sh PATH/TO/kinko
# Everything happens in a folder of its own, no relay is needed.
set -eu
kinko=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
# Short: the path of a socket may not be long.
KINKO_HOME=$(mktemp -d /tmp/kinko.XXXXXX); export KINKO_HOME
trap '"$kinko" agent stop >/dev/null 2>&1 || true; rm -rf "$KINKO_HOME"' EXIT
export KINKO_PASSPHRASE_FILE="$KINKO_HOME/passphrase"
echo "smoke test passphrase" > "$KINKO_PASSPHRASE_FILE"; chmod 600 "$KINKO_PASSPHRASE_FILE"

"$kinko" --version
"$kinko" account new Smoke > /dev/null
"$kinko" --json status | grep -q '"unlocked": *true'
signed=$(echo '{"kind":1,"content":"hello","tags":[],"created_at":1700000000}' | "$kinko" sign)
echo "$signed" | grep -q '"sig"'
"$kinko" lock > /dev/null
if echo '{"kind":1,"content":"x","tags":[],"created_at":1700000000}' | KINKO_PASSPHRASE_FILE=/nonexistent "$kinko" sign 2>/dev/null; then
    echo "it signed although it was locked" >&2; exit 1
fi
"$kinko" unlock > /dev/null
"$kinko" --json status | grep -q '"unlocked": *true'
! grep -q nsec "$KINKO_HOME/vault.json"
echo "ok: $kinko"
