#!/bin/bash
set -e

if [ "$(id -u)" -eq 0 ] && grep -qi ubuntu /etc/os-release; then
  apt-get update
  apt-get install -y --no-install-recommends ca-certificates curl unzip xxd
fi

pushd kpayload > /dev/null
make
popd > /dev/null

mkdir -p tmp
pushd tmp > /dev/null

PRX_FILES="plugin_bootloader.prx plugin_loader.prx plugin_mono.prx plugin_server.prx plugin_shellcore.prx"

SKIP_DOWNLOAD=false
if [ -f plugins.zip ]; then
  SKIP_DOWNLOAD=true
else
  for prx in "${PRX_FILES[@]}"; do
    if [ -f "$prx" ]; then
      SKIP_DOWNLOAD=true
      break
    fi
  done
fi

if [ "$SKIP_DOWNLOAD" = false ]; then
  f="plugins.zip"
  rm -f $f
  URL=$(printf "https://%s/%s/%s/releases/latest/download/%s" "github.com" "rayanchabani1" "ps4-hen-plugins" "$f")
  curl -fLJO "$URL"
  unzip $f
fi

for file in *.prx; do
  echo "${file}"
  xxd -i "$file" | sed 's/^unsigned /static const unsigned /' > "../installer/source/${file}.inc.c"
done

popd > /dev/null

xxd -i "hen.ini" | sed 's/^unsigned /static const unsigned /' > "installer/source/hen.ini.inc.c"

pushd installer > /dev/null
make
popd > /dev/null

rm -f rayanhen.bin
cp installer/installer.bin rayanhen.bin
