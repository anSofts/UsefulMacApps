#!/usr/bin/env bash
# Compila Mercurius e crea dist/Mercurius.app
#
#   ./build-app.sh              build per questo Mac
#   ./build-app.sh --install    e la copia in /Applications
#   ./build-app.sh --test       esegue prima i test del motore (richiede Xcode completo)
#
# Nota: script volutamente solo ASCII e con le variabili tra graffe,
# per la bash 3.2 inclusa in macOS.
set -euo pipefail
cd "$(dirname "$0")"

APP="Mercurius"
OUT="dist/${APP}.app"

if ! command -v swift >/dev/null 2>&1; then
    echo "Swift non trovato. Installa gli strumenti con:  xcode-select --install" >&2
    exit 1
fi

if [[ "${1:-}" == "--test" ]]; then
    echo "> Test del motore di analisi..."
    swift test
fi

echo "> Compilazione (release)..."
swift build -c release
BIN="$(swift build -c release --show-bin-path)/${APP}"

echo "> Creazione del bundle ${OUT}..."
rm -rf "${OUT}"
mkdir -p "${OUT}/Contents/MacOS" "${OUT}/Contents/Resources"
cp "${BIN}" "${OUT}/Contents/MacOS/${APP}"
cp Resources/Info.plist "${OUT}/Contents/Info.plist"

if [[ -d Resources/AppIcon.iconset ]] && command -v iconutil >/dev/null 2>&1; then
    # Iconset con una versione disegnata apposta per ogni dimensione (16-32 semplificata, 64-128 media, 256+ completa)
    iconutil -c icns Resources/AppIcon.iconset -o "${OUT}/Contents/Resources/AppIcon.icns"
elif [[ -f Resources/AppIcon.png ]] && command -v iconutil >/dev/null 2>&1; then
    ICONSET="$(mktemp -d)/AppIcon.iconset"
    mkdir -p "${ICONSET}"
    for s in 16 32 128 256 512; do
        sips -z ${s} ${s} Resources/AppIcon.png --out "${ICONSET}/icon_${s}x${s}.png" >/dev/null
        sips -z $((s * 2)) $((s * 2)) Resources/AppIcon.png --out "${ICONSET}/icon_${s}x${s}@2x.png" >/dev/null
    done
    iconutil -c icns "${ICONSET}" -o "${OUT}/Contents/Resources/AppIcon.icns"
fi

# Icona Liquid Glass per macOS 26: compila Resources/AppIcon.icon in Assets.car con actool (parte di Xcode).
# Senza Assets.car + CFBundleIconName, macOS 26 mostra l'icona dentro un riquadro grigio.
ACTOOL=""
if xcrun --find actool >/dev/null 2>&1; then
    ACTOOL="$(xcrun --find actool)"
elif [[ -x /Applications/Xcode.app/Contents/Developer/usr/bin/actool ]]; then
    ACTOOL="/Applications/Xcode.app/Contents/Developer/usr/bin/actool"
    export DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer"   # Xcode installato ma CLT selezionati
fi
if [[ -d Resources/AppIcon.icon && -n "${ACTOOL}" ]]; then
    CARDIR="$(mktemp -d)"
    if "${ACTOOL}" Resources/AppIcon.icon --compile "${CARDIR}" --platform macosx \
        --minimum-deployment-target 13.0 --app-icon AppIcon \
        --output-partial-info-plist "${CARDIR}/partial.plist" >/dev/null 2>"${CARDIR}/actool.log" \
        && [[ -f "${CARDIR}/Assets.car" ]]; then
        cp "${CARDIR}/Assets.car" "${OUT}/Contents/Resources/Assets.car"
        /usr/libexec/PlistBuddy -c "Add :CFBundleIconName string AppIcon" "${OUT}/Contents/Info.plist" 2>/dev/null \
            || /usr/libexec/PlistBuddy -c "Set :CFBundleIconName AppIcon" "${OUT}/Contents/Info.plist"
        echo "> Icona Liquid Glass (macOS 26) compilata in Assets.car"
    else
        echo "> Attenzione: actool non ha compilato l'icona Liquid Glass. Dettagli:" >&2
        cat "${CARDIR}/actool.log" >&2
    fi
else
    echo "> Nota: per l'icona Liquid Glass senza riquadro grigio su macOS 26 serve Xcode (gratuito, App Store)."
    echo "        Basta che sia installato in /Applications: lo script lo trova da solo."
fi

echo "> Firma ad-hoc..."
codesign --force --deep --sign - "${OUT}"

if [[ "${1:-}" == "--install" || "${2:-}" == "--install" ]]; then
    echo "> Installazione in /Applications..."
    rm -rf "/Applications/${APP}.app"
    cp -R "${OUT}" /Applications/
    echo "OK: installata in /Applications/${APP}.app"
else
    echo "OK: pronta in ${OUT}   (apri con: open \"${OUT}\")"
fi
