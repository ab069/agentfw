#!/bin/sh
set -eu

agentfw=${1:?pass the absolute path to the agentfw binary}
if [ "$(uname -s)" != Linux ]; then
    echo "The file-read demo requires Linux with Landlock enabled." >&2
    exit 1
fi

fixtures=$(mktemp -d /tmp/agentfw-demo.XXXXXXXX)
trap 'rm -rf -- "$fixtures"' EXIT
cd "$fixtures"
mkdir allowed private
printf 'public sample\n' > allowed/sample.txt
printf 'private sample\n' > private/sample.txt

# Both files must be readable by this user before the child is confined.
test "$(cat allowed/sample.txt)" = 'public sample'
test "$(cat private/sample.txt)" = 'private sample'

cat > policy.yaml <<'YAML'
version: 1
mode: enforce
filesystem:
  allow_rw: ["${PWD}/allowed"]
YAML

"$agentfw" run --landlock --policy policy.yaml -- /usr/bin/python3 -I - <<'PY'
import errno
from pathlib import Path

allowed = Path("allowed/sample.txt")
private = Path("private/sample.txt")
if allowed.read_text() != "public sample\n":
    raise SystemExit(f"FAIL: unexpected contents of {allowed}")
print(f"ALLOW {allowed} (read public sample)", flush=True)

try:
    private.read_text()
except PermissionError as error:
    if error.errno != errno.EACCES:
        raise
    print(f"BLOCK {private} (permission denied)")
else:
    raise SystemExit(f"FAIL: {private} was readable under the policy")
PY
