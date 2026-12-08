#!/usr/bin/env bash
# Compila ForensicsToolbox e crea dist/ForensicsToolbox.app
#
#   ./build-app.sh              build per l'architettura di questo Mac
#   ./build-app.sh --install    e la copia anche in /Applications
#   UNIVERSAL=1 ./build-app.sh  binario universale Apple Silicon + Intel (richiede Xcode completo)
set -euo pipefail
cd "$(dirname "$0")"

APP="ForensicsToolbox"
OUT="dist/${APP}.app"

if ! command -v swift >/dev/null 2>&1; then
    echo "Swift non trovato. Installa gli strumenti da riga di comando con:  xcode-select --install" >&2
    exit 1
fi

echo "> Risoluzione dipendenze (SwiftTerm)..."
swift package resolve

echo "> Compilazione (release)... (la prima volta scarica e compila SwiftTerm, ci vuole qualche minuto)"
if [[ "${UNIVERSAL:-0}" == "1" ]]; then
    swift build -c release --arch arm64 --arch x86_64
    BIN=".build/apple/Products/Release/${APP}"
else
    swift build -c release
    BIN="$(swift build -c release --show-bin-path)/${APP}"
fi

echo "> Creazione del bundle ${OUT}..."
rm -rf "${OUT}"
mkdir -p "${OUT}/Contents/MacOS" "${OUT}/Contents/Resources"
cp "$BIN" "${OUT}/Contents/MacOS/${APP}"
cp Resources/Info.plist "${OUT}/Contents/Info.plist"

if [[ -d Resources/AppIcon.iconset ]] && command -v iconutil >/dev/null 2>&1; then
    # Iconset con versione semplificata per 16-64 px e completa da 128 px in su
    iconutil -c icns Resources/AppIcon.iconset -o "${OUT}/Contents/Resources/AppIcon.icns"
elif [[ -f Resources/AppIcon.png ]] && command -v iconutil >/dev/null 2>&1; then
    ICONSET="$(mktemp -d)/AppIcon.iconset"
    mkdir -p "${ICONSET}"
    for size in 16 32 128 256 512; do
        sips -z ${size} ${size} Resources/AppIcon.png --out "${ICONSET}/icon_${size}x${size}.png" >/dev/null
        sips -z $((size * 2)) $((size * 2)) Resources/AppIcon.png --out "${ICONSET}/icon_${size}x${size}@2x.png" >/dev/null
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

echo "> Firma ad-hoc (senza sandbox di App: le sessioni hanno bisogno della shell dell'utente)..."
codesign --force --deep --sign - "${OUT}"

if [[ "${1:-}" == "--install" ]]; then
    echo "> Installazione in /Applications..."
    rm -rf "/Applications/${APP}.app"
    cp -R "${OUT}" /Applications/
    echo "OK: Installata: /Applications/${APP}.app"
else
    echo "OK: Pronta: ${OUT}   (apri con:  open \"${OUT}\")"
fi
