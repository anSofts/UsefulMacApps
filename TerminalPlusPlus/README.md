# Terminal++

Un terminale nativo per macOS che ha già dentro l'**evidenziazione di ciò che scrivi** (comandi, opzioni,
argomenti) e parla **più protocolli**: shell locale, SSH, Mosh, Telnet, seriale, TCP e TLS grezzi.
Schede, pannelli divisi, rubrica host, registro con orari. Nome provvisorio: si cambia quando vuoi.

## Stato della versione (1.0 stabile)

**Provato su un Mac reale:** compilazione, avvio, shell locale, scrittura di `@` e `#` (Option non è più Meta di default),
pannelli divisi con limite a 6 per scheda, barra di input con evidenziazione, chiusura del singolo pannello.

**Scritto ma non ancora provato dal vivo:** Telnet, seriale, TCP/TLS, Mosh, inoltro di porte SSH, registro con orari,
broadcast, completamento con Tab nella barra di input, import degli `Include` di `~/.ssh/config`.

**Da verificare:** se ⌘W chiude solo il pannello (SwiftUI potrebbe mantenere anche il suo "Chiudi finestra").

**Nuovo, da provare:** trascinamento (drag and drop) di file, cartelle, link e testo.

**Rimandato:** scelta del carattere (selettore dei font installati, poi eventuale font incluso con la sua licenza).

## Protocolli (v1)

| Protocollo | Come funziona |
|---|---|
| **Shell locale** | zsh di login. L'evidenziazione viene iniettata senza toccare il tuo `~/.zshrc` (vedi sotto) |
| **SSH** | Usa `/usr/bin/ssh` di sistema: rispetta `~/.ssh/config`, agent, chiavi, ProxyJump. Inoltro di porte (`-L`, `-R`, `-D`) dall'editor |
| **Mosh** | Avvia `mosh` se installato (`brew install mosh`), altrimenti lo dice |
| **Telnet** | Client scritto da zero (RFC 854): negozia ECHO, SGA, BINARY, TERMINAL-TYPE e NAWS (RFC 1073), così la dimensione della finestra arriva al server |
| **Seriale** | `termios` diretto: 5–8 bit, parità, 1–2 stop, controllo di flusso, **qualsiasi velocità** (anche non standard, via `IOSSIOSPEED`), invio di **BREAK** |
| **TCP / TLS grezzi** | Per parlare a mano con SMTP, HTTP, MQTT, apparati… TLS con verifica del certificato attivabile |

Aggiungere un protocollo vuol dire scrivere un nuovo *trasporto* (`Transport.swift`): la sessione non cambia.

## Trascinare file e testo

Trascina sul pannello quello che ti serve, come in Terminal.app; mentre trascini il pannello si contorna di un bordo tratteggiato.

| Cosa trascini | Cosa viene scritto |
|---|---|
| File e cartelle dal Finder (anche più d'uno) | Il percorso completo, tra apici se serve (`'/Users/te/Il mio file.pdf'`), separati da spazi e con uno spazio finale |
| Link da un browser | L'indirizzo, tra apici (`?` e `&` per la shell hanno un significato) |
| Testo selezionato | Il testo così com'è |

- **Con la barra di input attiva** finisce nella barra, al cursore (con uno spazio davanti se serve): vedi il comando completo e decidi tu quando premere Invio.
- **Senza barra** (o con vim, htop… a tutto schermo) va al terminale come un incolla, con il *bracketed paste* se il programma lo chiede: un testo di più righe non parte da solo.
- Il pannello su cui lasci il file diventa quello attivo; in broadcast il testo va anche agli altri pannelli, come i tasti.
- Su SSH, Telnet e seriale arriva il percorso **del tuo Mac**: il file non viene copiato sul server.

## L'evidenziazione, in due modi

Un emulatore di terminale non possiede la riga di comando: la possiede la shell. Per questo ci sono due strade.

1. **Diretto nel terminale (shell locale, zsh).** Terminal++ avvia zsh con una `ZDOTDIR` propria che carica prima
   i *tuoi* file e poi i plugin [zsh-syntax-highlighting](https://github.com/zsh-users/zsh-syntax-highlighting) e
   [zsh-autosuggestions](https://github.com/zsh-users/zsh-autosuggestions) (se installati con Homebrew), con colori
   che seguono il tema. Se hai già caricato tu il plugin, non viene ricaricato e i tuoi stili restano.
   Se mancano, l'app lo segnala e offre di installarli.
2. **Barra di input (qualsiasi protocollo).** Una barra nativa con evidenziazione propria, che funziona anche su
   un router in Telnet o su una console seriale dove non puoi installare nulla. Si nasconde da sola quando parte
   un'app a schermo intero (`vim`, `top`, `less`…).
   - **Invio** esegue · **⌥Invio** va a capo · **↑/↓** cronologia · **Esc** svuota · **⌃C / ⌃D / ⌃Z / ⌃L** come nel terminale.
   - **Tab** chiede il completamento alla shell remota: il testo passa al terminale, che resta in primo piano
     fino a Invio o ⌃C, poi la barra riprende il controllo.

Ruoli colorati: **comando** (verde, grassetto, anche dopo `|`, `&&`, `;`, `sudo`, `env`…), **opzione** (giallo),
**argomento**, **percorso** (ciano sottolineato), **stringa**, **variabile**, **numero/IP**, **redirezione**, **commento**.

## Il resto

- **Schede e pannelli** (⌘T, ⌘D, ⇧⌘D, ⌘W): ogni pannello ha la sua sessione e il suo protocollo.
- **Broadcast** (⌥⌘B): ciò che scrivi va a tutti i pannelli della scheda. Le risposte automatiche del terminale
  non vengono copiate, così le altre righe non si sporcano.
- **Rubrica**: connessioni salvate, host importati da `~/.ssh/config` (compresi gli `Include`) e porte seriali rilevate.
- **Tavolozza dei comandi** (⌘K) con ricerca *fuzzy* su azioni e connessioni.
- **Registro con orari** (⌥⌘L): una riga per volta, senza colori né sequenze di controllo, in
  `~/Library/Application Support/Terminal++/Logs` (permessi `0600`). Utile anche come traccia di custodia.
- **Eco locale** e **tasto Invio** (CR / LF / CR+LF) configurabili per connessione, con valori sensati per protocollo.
- **Temi**: Notte, Catppuccin Mocha, Solarized Dark, Chiaro. ⌘+ / ⌘− per il carattere.
- **Liquid Glass** su macOS 26 (barra delle schede e controlli in vetro), con ripiego automatico su macOS 13–15.
  I comandi principali stanno nella finestra, non nella toolbar, così macOS non può nasconderli nel menu »..

## Sicurezza

- Un programma remoto **non può leggere gli appunti** (OSC 52 in lettura è negato) e i link si aprono solo se `http(s)`.
- Con TLS grezzo senza verifica la connessione è cifrata ma non autenticata: l'app lo scrive nel terminale.
- Niente sandbox di App: un terminale ha bisogno della shell, della rete e delle porte seriali dell'utente.

## Compilazione (sul Mac)

Requisiti: macOS 13+, strumenti di Xcode (Swift 5.9+). Per l'aspetto **Liquid Glass** e per l'icona senza riquadro
grigio su macOS 26 serve **Xcode 26** installato (gratuito); lo script lo trova da solo.

```bash
cd TerminalPlusPlus
./build-app.sh --install
```

Con i test della logica (lexer, Telnet, config SSH, profili, registro; richiedono Xcode completo per XCTest):

```bash
./build-app.sh --test --install
```

La prima compilazione scarica e compila [SwiftTerm](https://github.com/migueldeicaza/SwiftTerm) 1.20.0 (MIT).
L'app è firmata ad-hoc: se Gatekeeper la blocca, clic destro → *Apri*. Su macOS 15+ al primo collegamento verso la
rete locale viene chiesto un permesso.

## Struttura

```
Sources/TPPCore/                logica pura, testata (nessun AppKit)
  ShellLexer.swift              comandi/opzioni/argomenti per l'evidenziazione
  TelnetSession.swift           protocollo Telnet: IAC, opzioni, NAWS, TERMINAL-TYPE
  SSHConfig.swift               lettura di ~/.ssh/config
  ConnectionProfile.swift       profili, inoltri di porte, parametri seriali, a capo
  SessionLog.swift              registro con orari + eco locale
  PaneTree.swift                albero dei pannelli + ricerca fuzzy
  ZshIntegration.swift          ZDOTDIR con i plugin di evidenziazione
  Theme.swift                   temi colori
Sources/TerminalPlusPlus/       app
  Transport.swift  NetworkTransport.swift  SerialTransport.swift     i trasporti
  Session.swift                 una sessione: terminale + trasporto + barra + registro
  AppModel.swift  TerminalTab.swift  ProfileStore.swift  Support.swift
  ContentView.swift  PaneViews.swift  InputBar.swift  CommandPalette.swift  ConnectionEditor.swift
Tests/TPPCoreTests/             test della logica
```

## Prossimi passi possibili

- **SFTP/SCP** a pannello e gestione grafica degli inoltri (con [swift-nio-ssh](https://github.com/apple/swift-nio-ssh)).
- **Salto tra prompt** e selezione dell'output di un comando con i marcatori OSC 133 (SwiftTerm li supporta già).
- Passaggio del motore a **libghostty** quando la libreria completa sarà stabile: il motore è isolato dietro `Session`.
- RDP, VNC e X11 non sono protocolli da terminale: si possono lanciare come app esterne dalla rubrica.
