#!/usr/bin/env bash
# Compila Terminal++ e crea dist/Terminal++.app
#
#   ./build-app.sh                     build per l'architettura di questo Mac
#   ./build-app.sh --install           e la copia anche in /Applications
#   ./build-app.sh --test              prima esegue i test della logica (serve Xcode, che include XCTest)
#   ./build-app.sh --test --install    entrambi
#   UNIVERSAL=1 ./build-app.sh         binario universale Apple Silicon + Intel (richiede Xcode completo)
set -euo pipefail
cd "$(dirname "$0")"

APP="TerminalPlusPlus"
BUNDLE="Terminal++"
OUT="dist/${BUNDLE}.app"

RUN_TESTS=0
INSTALL=0
for arg in "$@"; do
    case "${arg}" in
        --test) RUN_TESTS=1 ;;
        --install) INSTALL=1 ;;
        *) echo "Opzione sconosciuta: ${arg}" >&2; exit 2 ;;
    esac
done

if ! command -v swift >/dev/null 2>&1; then
    echo "Swift non trovato. Installa gli strumenti da riga di comando con:  xcode-select --install" >&2
    exit 1
fi

echo "> Risoluzione dipendenze (SwiftTerm)..."
swift package resolve

if [[ "${RUN_TESTS}" == "1" ]]; then
    # XCTest c'e' solo dentro Xcode, non negli strumenti da riga di comando.
    # Se xcode-select punta agli strumenti ma Xcode e' installato, i test usano Xcode per conto loro
    # (DEVELOPER_DIR, senza sudo) e una cartella di build separata, per non mischiare i due compilatori.
    DEV_DIR="$(xcode-select -p 2>/dev/null || true)"
    if [[ "${DEV_DIR}" == *CommandLineTools* ]]; then
        if [[ -d /Applications/Xcode.app/Contents/Developer ]]; then
            echo "> Test della logica con Xcode (xcode-select punta agli strumenti da riga di comando)"
            DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer swift test --scratch-path .build-tests
        else
            echo "! Test saltati: XCTest e' incluso solo in Xcode, qui ci sono solo gli strumenti da riga di comando." >&2
            echo "  L'app si compila lo stesso. Per i test installa Xcode dall'App Store." >&2
        fi
    else
        echo "> Test della logica (lexer, Telnet, config SSH, profili, registro, drag and drop...)"
        swift test
    fi
fi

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
cp "${BIN}" "${OUT}/Contents/MacOS/${APP}"
cp Resources/Info.plist "${OUT}/Contents/Info.plist"

if [[ -d Resources/AppIcon.iconset ]] && command -v iconutil >/dev/null 2>&1; then
    # Iconset con versione semplificata per 16-64 px e completa da 128 px in su
    iconutil -c icns Resources/AppIcon.iconset -o "${OUT}/Contents/Resources/AppIcon.icns"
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

echo "> Firma ad-hoc (senza sandbox di App: il terminale ha bisogno della shell e della rete dell'utente)..."
codesign --force --deep --sign - "${OUT}"

if [[ "${INSTALL}" == "1" ]]; then
    echo "> Installazione in /Applications..."
    rm -rf "/Applications/${BUNDLE}.app"
    cp -R "${OUT}" /Applications/
    echo "OK: Installata: /Applications/${BUNDLE}.app"
else
    echo "OK: Pronta: ${OUT}   (apri con:  open \"${OUT}\")"
fi
