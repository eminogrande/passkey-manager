#!/bin/bash
# Run with a JDK, Go 1.25+ and Android 35 build tools. No Gradle or dependency resolution.
set -eu
cd "$(dirname "$0")"
export GOTOOLCHAIN=local CGO_ENABLED=0 GOPROXY=off
sdk="${ANDROID_HOME:-$PWD/../sdk}"
bt="${BUILD_TOOLS:-$sdk/build-tools/35.0.0}"
platform="${ANDROID_JAR:-$sdk/platforms/android-35/android.jar}"
out="${OUT:-$PWD/../build}"
mkdir -p "$out"/{lib/arm64-v8a,lib/x86_64}
if [[ ${SKIP_NATIVE:-0} != 1 ]]; then
 GOOS=android GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$out/lib/arm64-v8a/libpm.so" ./cmd/pm &
 arm=$!
 GOOS=linux GOARCH=amd64 go build -buildmode=pie -buildvcs=false -trimpath -ldflags="-s -w -buildid= -I /system/bin/linker64" -o "$out/lib/x86_64/libpm.so" ./cmd/pm
 wait "$arm"
fi
if [[ ${NATIVE_ONLY:-0} = 1 ]];then exit; fi
d=$(mktemp -d "$out/job.XXXXXX")
mkdir "$d"/{gen,classes,dex}
src=android/src
test=false
cp android/AndroidManifest.xml "$d/"
name=PasskeyManager
if [[ ${PROBE:-0} = 1 ]]; then
 test=true
 src="android/src testsrc"
 sed -i '/<\/application>/i <activity android:name=".Probe" android:exported="true"/>' "$d/AndroidManifest.xml"
 name=Probe
fi
echo "package app.passkey.manager; final class BuildConfig { static final boolean TESTING=$test; }" > "$d/gen/BuildConfig.java"
"$bt/aapt2" compile --dir android/res -o "$d/res.zip"
"$bt/aapt2" link -I "$platform" -A android/assets --manifest "$d/AndroidManifest.xml" --java "$d/gen" -o "$d/apk.zip" "$d/res.zip"
javac --release 11 -encoding UTF-8 -classpath "$platform" -d "$d/classes" $(find $src "$d/gen" -name '*.java')
"$bt/d8" --lib "$platform" --release --min-api 34 --output "$d/dex" $(find "$d/classes" -name '*.class')
(cd "$d/dex" && zip -q "$d/apk.zip" classes.dex)
(cd "$out" && zip -q "$d/apk.zip" lib/{arm64-v8a,x86_64}/libpm.so)
"$bt/zipalign" -P 16 4 "$d/apk.zip" "$d/aligned.apk"
if [[ ! -f "$out/test.p12" ]]; then
 keytool -genkeypair -keyalg RSA -keysize 3072 -validity 1200 -alias pm -keystore "$out/test.p12" -storepass android -dname 'CN=Passkey Manager disposable prototype'
fi
"$bt/apksigner" sign --ks "$out/test.p12" --ks-pass pass:android --out "$out/$name.apk" "$d/aligned.apk"
"$bt/apksigner" verify --verbose "$out/$name.apk"
sha256sum "$out/$name.apk"
