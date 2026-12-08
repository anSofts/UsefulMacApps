# ForensicsToolbox

Un'unica app nativa per macOS (SwiftUI) che riunisce oltre 130 strumenti di **cybersecurity e
digital forensics** e li fa girare come **moduli in mini-contenitori isolati**. Niente Docker,
niente VM: ogni strumento si installa con un clic e si lancia nella sua **sessione** dentro il
**contenitore** (sandbox) adatto, con il comando sempre in chiaro prima dell'esecuzione.

## Cos'è cambiato rispetto a una semplice "toolbox"

Prima: un elenco di strumenti e un unico terminale condiviso. Ora ogni strumento è un **modulo**:

- **Ricette guidate.** Ogni modulo offre comandi pronti (es. *Nmap → scansione rapida*,
  *YARA → scansiona con una regola*, *Volatility → processi*). Compili i campi, vedi il comando
  finale, premi **Prepara e lancia**. Restano sempre la *Guida rapida* (`--help`) e la *Riga libera*.
- **Mini-contenitori.** Ogni sessione gira in un contenitore scelto:
  - **Libero** — nessuna restrizione (scansioni di rete, OSINT).
  - **Senza rete** — lo strumento non può "telefonare a casa".
  - **Scrittura nel caso** — può leggere tutto ma scrivere solo nella cartella del caso: l'evidenza
    originale non si tocca.
  - **Quarantena** — niente rete *e* scrittura confinata, per campioni sospetti, documenti malevoli,
    immagini disco. È il contenitore predefinito per *Memoria e malware* e *Reverse engineering*.
- **Sessioni a schede.** Più strumenti in esecuzione insieme, ognuno con il suo terminale, stato
  (in corso / finito / errore) e contenitore in evidenza.
- **Il "caso".** Una cartella di lavoro che fa anche da confine di scrittura dei contenitori.
  La scegli dalla barra degli strumenti.

## I contenitori, in breve

Niente Docker: si usa il sandbox del kernel di macOS (**Seatbelt**) tramite `sandbox-exec`, lo stesso
meccanismo usato da Bazel e da molti strumenti di sviluppo. Apple lo segna come *deprecato* da anni ma
è presente e funzionante anche su **macOS 26 Tahoe**. Il profilo parte da *"consenti tutto"* e **toglie
solo** ciò che serve (rete e/o scrittura fuori dal caso): così shell, Homebrew e pipx continuano a
funzionare. Per un isolamento totale restano le VM — qui l'obiettivo è il contenimento leggero del
singolo comando, con un clic.

## Com'è fatta

- **13 categorie**: scoperta di rete, traffico, app web, password/hash, forensics e imaging, memoria e
  malware, reverse engineering, mobile, OSINT, cloud/container, monitoraggio macOS, crittografia, utilità.
- **Rilevamento automatico** di cosa è già installato (formule Homebrew, cask, pacchetti pipx, app).
- **Un clic per installare** (`brew` / `pipx`), **un clic per lanciare** (ricetta nel contenitore).
- **Terminale integrato** per ogni sessione, basato su [SwiftTerm](https://github.com/migueldeicaza/SwiftTerm)
  (MIT), bloccato alla **v1.20.0** (ultima compatibile con Swift 6.0).

## Interfaccia

Su **macOS 26** l'app usa **Liquid Glass**: schede, capsule e pulsanti in vetro; il vetro sta sui
controlli, non sul contenuto da leggere. Su macOS 13–15 ricade sui materiali classici.
L'icona è nel nuovo formato Icon Composer (`.icon` → `Assets.car`), così su macOS 26 **non** finisce
nel riquadro grigio delle icone vecchio stile (serve Xcode installato per `actool`; lo script lo trova
da solo).

## Compilazione (sul Mac)

Requisiti: macOS 13 o successivo, strumenti di Xcode (Swift 6.0). Per l'aspetto **Liquid Glass** e per
l'icona senza riquadro grigio serve **Xcode 26** installato (gratuito dall'App Store).

```bash
cd ForensicsToolbox
./build-app.sh --install
```

La prima compilazione scarica e compila SwiftTerm: qualche minuto. Senza `--install`, l'app resta in
`dist/ForensicsToolbox.app`.

## Primo avvio

1. **Homebrew**: se manca, l'app lo segnala e prepara il comando ufficiale (lo lanci tu).
2. **pipx**: per gli strumenti Python (Volatility, MVT, theHarvester…). Se manca, l'app lo installa
   via Homebrew la prima volta che serve.
3. **App non notarizzata**: firmata ad-hoc. Se Gatekeeper la blocca, aprila con clic destro → *Apri*.
4. **Niente sandbox di App**: le sessioni hanno bisogno della shell dell'utente. È voluto.

## Nota legale

Molti strumenti (segnati con ⚠️) sono a **doppio uso**: servono per il test di sicurezza *autorizzato*.
Usali **solo** su sistemi di tua proprietà o con autorizzazione scritta. L'app chiede conferma prima di
avviarli; la responsabilità dell'uso è tua.

## Struttura del codice

```
Sources/ForensicsToolbox/
  Module.swift         modello: modulo, categoria, installazione, avvio, contenitore predefinito
  ModuleCatalog.swift  il catalogo degli strumenti (nomi di pacchetto verificati)
  Recipe.swift         ricette guidate (comandi con campi) per modulo
  Containment.swift    i contenitori (profili Seatbelt per sandbox-exec)
  Session.swift        la sessione: un terminale per modulo, con il contenitore applicato
  ForensicsToolboxModel.swift  stato dell'app, sessioni, installazioni
  ContentView.swift    tre colonne: categorie, moduli, dettaglio + dock delle sessioni
  ModuleDetail.swift   scheda del modulo con le ricette e l'anteprima del comando
  SessionsDock.swift   le sessioni a schede e il terminale attivo
  LiquidGlass.swift    helper Liquid Glass con ripiego per macOS 13–15
  ForensicsToolboxApp.swift    entry point, menu e scorciatoie
```
