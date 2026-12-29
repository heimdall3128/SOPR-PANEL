#!/usr/bin/env bash
# Builds the package of a release from this repository.
#
#   tools/build-release.sh v1.6.0                 program and Xray come from the latest release
#   tools/build-release.sh v1.6.0 base.tar.gz     … or from a package on this computer
#
# Result: dist/over-panel-linux-amd64.tar.gz and its .sha256
set -euo pipefail

TAG="${1:?version, for example v1.6.0}"; TAG="v${TAG#v}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ASSET="over-panel-linux-amd64.tar.gz"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

BASE="${2:-}"
if [[ -z "$BASE" ]]; then
  BASE="$WORK/base.tar.gz"
  SOURCE="$(cat "$ROOT/docs/base-repository.txt")"
  curl -fL --progress-bar "https://github.com/${SOURCE}/releases/latest/download/${ASSET}" -o "$BASE"
fi
mkdir -p "$WORK/base" && tar -xzf "$BASE" -C "$WORK/base"
SRC="$WORK/base/over-panel"; OUT="$WORK/pkg/over-panel"
[[ -x "$SRC/over-panel" && -d "$SRC/bin" ]] || { echo "The base package has no program in it" >&2; exit 1; }

# on the server everything lies in one folder, so the package is flat too
mkdir -p "$OUT/dist"
cp -a "$SRC/over-panel" "$SRC/bin" "$OUT/"
cp "$ROOT"/panel/{ov_online_badge.js,reseller_portal.html,sub_page.html,openapi.json} "$OUT/"
cp "$ROOT/panel/openapi.json" "$OUT/dist/"
cp "$ROOT"/services/* "$ROOT"/cli/* "$ROOT"/bot/overal-salesbot.zip "$OUT/"
cp "$ROOT/LICENSE" "$OUT/"
echo "$TAG" > "$OUT/VERSION"

# the number `over-panel -v` prints
OLD="$("$OUT/over-panel" -v | tr -d '[:space:]')"; NEW="${TAG#v}"
if [[ "$OLD" != "$NEW" ]]; then
  python3 - "$OUT/over-panel" "$OLD" "$NEW" <<'PY'
import re, sys
path, old, new = sys.argv[1], sys.argv[2].encode(), sys.argv[3].encode()
data = open(path, "rb").read()
if len(old) != len(new):
    sys.exit("the version number must keep its length")
at = [m.start() for m in re.finditer(rb"(?<![0-9.v])" + re.escape(old) + rb"(?![0-9.\-])", data) if data[m.start() - 1:m.start()] == b"\0" and data[m.end():m.end() + 1].isalpha()]
if len(at) != 1:
    sys.exit(f"found the version in {len(at)} places, expected one")
open(path, "r+b").write(data[:at[0]] + new + data[at[0] + len(new):])
PY
  [[ "$("$OUT/over-panel" -v | tr -d '[:space:]')" == "$NEW" ]] || { echo "The program does not report $NEW" >&2; exit 1; }
fi

find "$OUT" -type d -exec chmod 755 {} +; find "$OUT" -type f -exec chmod 644 {} +
chmod 755 "$OUT/over-panel" "$OUT"/bin/xray-linux-* "$OUT"/*.sh "$OUT"/*.py
mkdir -p "$ROOT/dist"
tar --owner=0 --group=0 --sort=name -C "$WORK/pkg" -cf - over-panel | gzip -9 > "$ROOT/dist/$ASSET"
(cd "$ROOT/dist" && sha256sum "$ASSET" | tee "$ASSET.sha256"; ls -lh "$ASSET")
