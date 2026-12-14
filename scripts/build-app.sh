#!/bin/zsh
# 构建 CamScout.app（Apple 芯片原生；传 --universal 同时包含 Intel）
# 用法：scripts/build-app.sh [--universal] [--sign "Developer ID Application: XXX"]
set -euo pipefail
cd "${0:A:h}/.."

ARCHS=(--arch arm64)
SIGN_ID="-"   # 默认 ad-hoc 签名，本机可直接运行
while [[ $# -gt 0 ]]; do
  case "$1" in
    --universal) ARCHS=(--arch arm64 --arch x86_64); shift ;;
    --sign) SIGN_ID="$2"; shift 2 ;;
    *) echo "未知参数 $1"; exit 1 ;;
  esac
done

swift build -c release --product CamScout "${ARCHS[@]}"
BIN_DIR=$(swift build -c release --product CamScout "${ARCHS[@]}" --show-bin-path)

APP=build/CamScout.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN_DIR/CamScout" "$APP/Contents/MacOS/CamScout"
cp Resources/Info.plist "$APP/Contents/Info.plist"
[[ -f Resources/AppIcon.icns ]] && {
  cp Resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
  /usr/libexec/PlistBuddy -c "Add :CFBundleIconFile string AppIcon" "$APP/Contents/Info.plist"
}

if [[ "$SIGN_ID" == "-" ]]; then
  codesign --force --sign - "$APP"
else
  codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$APP"
fi
codesign --verify --verbose=1 "$APP"
lipo -info "$APP/Contents/MacOS/CamScout"
echo "已生成 $PWD/$APP"
