#!/bin/bash
# Сборка «Щита ИИ»: Mac (универсальное приложение arm64 + Intel) и Windows (x64 и ARM64).
#   ./build.sh          — всё
#   ./build.sh mac      — только Mac
#   ./build.sh windows  — только Windows
# Итог — в dist/. Подпись: Mac — ad-hoc (без Apple Developer ID), Windows — без подписи.
set -euo pipefail
cd "$(dirname "$0")"
# Go 1.27 требует macOS 13+, а нам нужна и Monterey (macOS 12): собираем на Go 1.26 (см. go.mod toolchain).
export GOTOOLCHAIN=go1.26.11
VER=$(cat VERSION)
LD="-s -w -X aishield/internal/shield.Version=$VER"
MINOS=12.0
what=${1:-all}
mkdir -p dist build

go run ./tools/genicons
go test ./internal/... >/dev/null

if [[ $what == all || $what == mac ]]; then
  # Собираем и подписываем вне ~/Documents: iCloud вешает на папки атрибуты, и codesign отказывается.
  STAGE=$(mktemp -d)
  APP="$STAGE/Щит ИИ.app"
  rm -rf dist/mac && mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"  # dist/mac — от старых сборок
  for arch in arm64 amd64; do
    cc="clang -arch $([[ $arch == amd64 ]] && echo x86_64 || echo arm64) -mmacosx-version-min=$MINOS"
    CGO_ENABLED=1 GOOS=darwin GOARCH=$arch CC="$cc" CGO_CFLAGS="-mmacosx-version-min=$MINOS" CGO_LDFLAGS="-mmacosx-version-min=$MINOS" \
      go build -trimpath -ldflags "$LD" -o build/AIShield-$arch ./cmd/aishield
    CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -trimpath -ldflags "$LD" -o build/aishield-daemon-$arch ./cmd/aishield-daemon
  done
  lipo -create -output "$APP/Contents/MacOS/AIShield" build/AIShield-arm64 build/AIShield-amd64
  lipo -create -output "$APP/Contents/MacOS/aishield-daemon" build/aishield-daemon-arm64 build/aishield-daemon-amd64
  sed -e "s/__VERSION__/$VER/g" -e "s/__MINOS__/$MINOS/g" packaging/mac/Info.plist > "$APP/Contents/Info.plist"
  iconutil -c icns -o "$APP/Contents/Resources/AppIcon.icns" build/AppIcon.iconset
  cp "internal/docs/readme_mac.txt" "$APP/Contents/Resources/Прочитай меня.txt"
  xattr -cr "$APP"
  codesign --force --deep --sign - "$APP"
  codesign --verify --strict "$APP"
  cp "internal/docs/readme_mac.txt" "$STAGE/Прочитай меня.txt"
  rm -f "dist/AI-Shield-Mac.zip"
  ( cd "$STAGE" && zip -qry -X out.zip "Щит ИИ.app" "Прочитай меня.txt" )
  mv "$STAGE/out.zip" "dist/AI-Shield-Mac.zip"
  # Копию .app в dist не оставляем: иначе Launchpad и поиск видят второй «Щит ИИ».
  # Для проверки: распаковать dist/AI-Shield-Mac.zip во временную папку и открыть оттуда.
  rm -rf "$STAGE"
  echo "Mac: dist/AI-Shield-Mac.zip"
fi

if [[ $what == all || $what == windows ]]; then
  rm -rf dist/windows
  WSTAGE=$(mktemp -d)   # распакованные сборки — во временной папке, в dist только zip
  # rsrc (иконка и манифест в .exe) — вне ~/Documents: iCloud выгружает файлы оттуда, и запуск падает
  RSRC="$(go env GOPATH)/bin/rsrc"
  [ -x "$RSRC" ] || go install github.com/akavel/rsrc@v0.10.2
  "$RSRC" -manifest packaging/windows/AIShield.manifest -ico build/app.ico -arch amd64 -o cmd/aishield/rsrc_windows_amd64.syso
  "$RSRC" -manifest packaging/windows/AIShield.manifest -ico build/app.ico -arch arm64 -o cmd/aishield/rsrc_windows_arm64.syso
  "$RSRC" -manifest packaging/windows/AIShield.manifest -ico build/app.ico -arch amd64 -o cmd/aishield-daemon/rsrc_windows_amd64.syso
  "$RSRC" -manifest packaging/windows/AIShield.manifest -ico build/app.ico -arch arm64 -o cmd/aishield-daemon/rsrc_windows_arm64.syso
  for arch in amd64 arm64; do
    out="$WSTAGE/$arch/Щит ИИ"
    mkdir -p "$out"
    GOOS=windows GOARCH=$arch go build -trimpath -ldflags "$LD -H windowsgui" -o "$out/AIShield.exe" ./cmd/aishield
    GOOS=windows GOARCH=$arch go build -trimpath -ldflags "$LD" -o "$out/aishield-daemon.exe" ./cmd/aishield-daemon
    # Блокнот на старых Windows хочет BOM и CRLF
    python3 -c "import sys; t=open(sys.argv[1],encoding='utf-8').read().replace('\r\n','\n').replace('\n','\r\n'); open(sys.argv[2],'w',encoding='utf-8-sig',newline='').write(t)" \
      "internal/docs/readme_windows.txt" "$out/Прочитай меня.txt"
  done
  # zip с флагом UTF-8 (иначе Проводник покажет кракозябры вместо кириллицы)
  WSTAGE="$WSTAGE" python3 - <<'PY'
import zipfile, os
for arch, name in (("amd64", "AI-Shield-Windows.zip"), ("arm64", "AI-Shield-Windows-ARM.zip")):
    root = os.path.join(os.environ["WSTAGE"], arch)
    with zipfile.ZipFile(f"dist/{name}", "w", zipfile.ZIP_DEFLATED) as z:
        for d, _, fs in os.walk(root):
            for f in fs:
                p = os.path.join(d, f)
                z.write(p, os.path.relpath(p, root))
PY
  rm -rf "$WSTAGE"
  echo "Windows: dist/AI-Shield-Windows.zip (x64), dist/AI-Shield-Windows-ARM.zip"
fi
