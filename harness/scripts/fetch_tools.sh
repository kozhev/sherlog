#!/usr/bin/env bash
# Fetch the pinned external tools into harness/.tools/ (git-ignored). Needs docker + gh.
# The analysis runs themselves never use the network; only this script does.
set -euo pipefail
cd "$(dirname "$0")/.."

ZEEK_IMAGE="zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366"
SURICATA_IMAGE="jasonish/suricata@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3"
HAYABUSA_TAG="v4.4.0"
HAYABUSA_ZIP="hayabusa-4.4.0-lin-x64-musl.zip"
HAYABUSA_SHA256="8aacd70c1596700884ac020e9cca3225e437f4318c2a67693eb8c9c10bbdb507"

docker pull -q "$ZEEK_IMAGE"
docker pull -q "$SURICATA_IMAGE"

mkdir -p .tools/hayabusa .tools/suricata/lib
if [ ! -x ".tools/hayabusa/hayabusa-4.4.0-lin-x64-musl" ]; then
  gh release download "$HAYABUSA_TAG" -R Yamato-Security/hayabusa -p "$HAYABUSA_ZIP" -D .tools --clobber
  echo "$HAYABUSA_SHA256  .tools/$HAYABUSA_ZIP" | sha256sum -c -
  (cd .tools/hayabusa && python3 -c "
import zipfile, sys
z = zipfile.ZipFile('../$HAYABUSA_ZIP')
bad = [n for n in z.namelist() if n.startswith('/') or '..' in n.split('/')]
sys.exit(f'unsafe paths in zip: {bad}') if bad else z.extractall('.')")
  chmod +x .tools/hayabusa/hayabusa-4.4.0-lin-x64-musl
fi

# ET Open rules for Suricata (date-stamped by the download; the index records their sha256)
docker run --rm -v "$PWD/.tools/suricata/lib:/var/lib/suricata" --entrypoint sh "$SURICATA_IMAGE" \
  -c "suricata-update -q --no-reload; chown -R $(id -u):$(id -g) /var/lib/suricata"
echo "tools ready in $(pwd)/.tools"
