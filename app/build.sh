#!/usr/bin/env bash
# Build the SM-A528B root APK. Writes only inside this directory tree.
set -euo pipefail
cd "$(dirname "$0")"

# --- tool / SDK discovery ---------------------------------------------------
# javac and aapt need different jar files on Termux:
#   ANDROID_JAR  classes only (android.jar) - fine for the compiler
#   ANDROID_RES  platform jar *with* resources - aapt resolves "android:"
#                attributes against it, and a classes-only jar fails there.
SDK=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/data/data/com.termux/files/usr/tmp}}

pick() {
    for f in "$@"; do
        [ -f "$f" ] && { echo "$f"; return 0; }
    done
    return 1
}

ANDROID_JAR=${ANDROID_JAR:-$(pick \
    "$SDK/android28.jar" \
    "$SDK/platforms/android-33/android.jar" \
    /data/data/com.termux/files/usr/share/java/android.jar)}
ANDROID_RES=${ANDROID_RES:-$(pick \
    "$SDK/android28.jar" \
    /system/framework/framework-res.apk \
    "$SDK/platforms/android-33/android.jar")}

: "${ANDROID_JAR:?android.jar not found; set ANDROID_JAR}"
: "${ANDROID_RES:?resource jar not found; set ANDROID_RES}"

# Include Android build-tools if present.
if [ -d "$SDK/build-tools" ]; then
    BT=$(ls -d "$SDK"/build-tools/* 2>/dev/null | sort -V | tail -n 1 || true)
    [ -n "$BT" ] && PATH="$BT:$PATH"
fi

OUT=build
KS=${KEYSTORE:-keystore/a52s.keystore}
KS_PASS=${KS_PASS:-android}
KS_ALIAS=${KS_ALIAS:-a52s}

mkdir -p keystore
rm -rf "$OUT"; mkdir -p "$OUT/classes" "$OUT/dex"

# Refresh the native assets from ../native. Without this the APK silently
# ships whatever binaries were copied last time.
for b in probe patchinit propset defex_unlock.ko; do
    if [ -f "../native/$b" ]; then
        cp "../native/$b" "assets/$b"
        chmod 644 "assets/$b"
    fi
done

echo "== javac (release 8, classfile 52 for dx) =="
javac --release 8 -nowarn -cp "$ANDROID_JAR" -d "$OUT/classes" $(find src -name '*.java')

echo "== dex =="
if command -v dx >/dev/null 2>&1; then
    dx --dex --min-sdk-version=26 --output="$OUT/dex/classes.dex" "$OUT/classes"
else
    d8 --min-api 26 --lib "$ANDROID_JAR" --output "$OUT/dex" \
        $(find "$OUT/classes" -name '*.class')
fi

echo "== aapt: package resources + manifest =="
aapt package -f -M AndroidManifest.xml -S res -A assets \
     -I "$ANDROID_RES" -F "$OUT/base.apk"

echo "== add classes.dex =="
(cd "$OUT/dex" && aapt add -f "../base.apk" classes.dex)

echo "== zipalign + sign =="
zipalign -f 4 "$OUT/base.apk" "$OUT/aligned.apk"

if [ ! -f "$KS" ]; then
    keytool -genkeypair -keystore "$KS" -storepass "$KS_PASS" -keypass "$KS_PASS" \
        -alias "$KS_ALIAS" -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=A52s Root" >/dev/null 2>&1
fi
apksigner sign --ks "$KS" --ks-key-alias "$KS_ALIAS" \
    --ks-pass "pass:$KS_PASS" --key-pass "pass:$KS_PASS" \
    --v1-signing-enabled true --v2-signing-enabled true \
    --out "$OUT/a52s-root.apk" "$OUT/aligned.apk"

apksigner verify --print-certs "$OUT/a52s-root.apk" | head -4
ls -l "$OUT/a52s-root.apk"
echo "OK $OUT/a52s-root.apk"
