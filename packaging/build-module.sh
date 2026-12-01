#!/usr/bin/env bash
# Build the anomia-kernel Magisk release zip from this repo tree.
set -euo pipefail
OUT="${1:-out/anomia-root-magisk-module-v1.0.0-HZH4.zip}"
mkdir -p "$(dirname "$OUT")"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
cp magisk-module/module.prop magisk-module/post-fs-data.sh "$STAGE"/
chmod +x "$STAGE/post-fs-data.sh"
cp prebuilt/kko-HZH4.ko "$STAGE"/
mkdir -p "$STAGE/META-INF/com/google/android"
cat > "$STAGE/META-INF/com/google/android/update-binary" <<'EOS'
#!/sbin/sh
# Minimal Magisk-compatible module installer (install -d + copy, skip recovery flavour)
ZIP=$1; MOUNTPNT=$2
unzip -o "$ZIP" -d "$MOUNTPNT" >/dev/null 2>&1 || true
exit 0
EOS
cat > "$STAGE/META-INF/com/google/android/updater-script" <<'EOS'
#MAGISK
EOS
chmod +x "$STAGE/META-INF/com/google/android/update-binary"
( cd "$STAGE" && zip -qr "$OLDPWD/$OUT" . )
sha256sum "$OUT"
echo "built: $OUT"
