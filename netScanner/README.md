# netScanner

Scanner di rete LAN nativo per macOS (SwiftUI) con interfaccia **Liquid Glass** di macOS 26, pensato per chi amministra sistemi:
le funzioni di Advanced IP Scanner, senza Windows.

## Cosa fa

| Funzione | Come funziona |
|---|---|
| Rilevamento host | Ping ICMP + connect TCP sulle porte comuni + tabella ARP: trova anche i PC Windows che bloccano il ping |
| Nomi | NetBIOS (Windows/Samba, con gruppo di lavoro/dominio), Bonjour/mDNS (`.local`), DNS inverso |
| MAC e produttore | Tabella ARP + database OUI ufficiale IEEE (scaricato al primo avvio, aggiornabile dal menu *Scansione*) |
| MAC casuali | Riconosce gli indirizzi privati di iPhone/Android/Mac ("MAC privato (casuale)") |
| Servizi | FTP, SSH, Telnet, DNS, HTTP/HTTPS (anche 5000/5001/8080), SMB, AFP, IPP, RDP, VNC, stampa 9100 |
| Azioni (clic destro) | Apri web, SMB/AFP nel Finder, SSH/Telnet nel Terminale, RDP (file `.rdp` → Windows App), VNC (Condivisione schermo), ping continuo, traceroute |
| Doppio clic | Apre il servizio più utile (es. DSM su 5001 per il Synology) |
| Wake-on-LAN | Sui dispositivi trovati o inserendo il MAC a mano (⇧⌘W) |
| Export | CSV con `;` e UTF-8 BOM (si apre in Excel/Numbers in italiano) — ⌘E |

Intervalli accettati: `192.168.10.0/24`, `192.168.10.1-254`, `10.0.0.1-10.0.1.20`, `192.168.10.23`,
anche più voci separate da virgola. Massimo 65.536 indirizzi.

## Compilazione (sul Mac)

Requisiti: macOS 13 Ventura o successivo, strumenti da riga di comando di Xcode (Swift 5.9+).

```bash
xcode-select --install
```

```bash
cd netScanner
./build-app.sh --install
```

Senza `--install` l'app viene creata in `dist/netScanner.app`.
Per un binario universale (Apple Silicon + Intel) serve Xcode completo: `UNIVERSAL=1 ./build-app.sh`.

Per lanciare i test della logica di rete (serve Xcode completo, che include XCTest):

```bash
swift test
```

## Al primo avvio

- **Rete locale**: macOS (14+/15+) chiede *"Consentire a netScanner di trovare dispositivi sulla rete locale?"* → **Consenti**.
  Se l'hai negato: Impostazioni di Sistema → Privacy e sicurezza → Rete locale.
- **App non notarizzata**: l'app è firmata ad-hoc. Se Gatekeeper la blocca, apri con clic destro → *Apri*,
  oppure Impostazioni di Sistema → Privacy e sicurezza → *Apri comunque*.
- **Terminale**: al primo "Ping continuo"/"Traceroute" macOS chiede il permesso di controllare il Terminale.

## Struttura

```
Sources/NetScannerCore/      logica di rete (nessuna UI): IPv4, interfacce, probe, ARP, OUI, scanner
Sources/netScanner/    app SwiftUI: finestra, tabella, azioni, menu
Tests/NetScannerCoreTests/   test di parsing (intervalli, ARP, NetBIOS, DNS, OUI, CSV, WOL)
Resources/              Info.plist e icona
```

## Note tecniche

- Nessun privilegio di root: il ping usa `/sbin/ping`, il resto sono socket TCP/UDP normali.
- 48 host analizzati in parallelo; ogni host prova tutte le porte contemporaneamente con un solo `poll()`,
  quindi un /24 si scansiona in genere in 10–20 secondi.
- Il limite di file aperti del processo viene alzato a 4096, perché quello predefinito di macOS (256) non basta.

## Interfaccia (macOS 26)

Compilando con **Xcode 26** (Swift 6.2) l'app adotta Liquid Glass: i controlli di scansione stanno nella toolbar
in vetro fluttuante, la tabella occupa tutta la finestra e la barra di stato è un pannello in vetro sospeso.
Con strumenti più vecchi, o su macOS 13–15, ricade automaticamente sull'aspetto classico.
L'icona ha la forma squircle di macOS 26 e una versione semplificata per le dimensioni piccole del Dock.
