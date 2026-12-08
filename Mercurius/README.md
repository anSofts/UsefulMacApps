# Mercurius

Il messaggero degli dei, al servizio dei sistemisti: diagnostica nativa per macOS di **DNS, posta e certificati**,
con un piano d'azione su misura. Nessun account, nessuna pubblicità, e i domini dei tuoi clienti non escono dal Mac.

## Analisi del dominio

| Area | Controlli |
|---|---|
| **Dati di registrazione** | WHOIS completo: **scadenza in evidenza**, registrar (ID IANA, sito, contatti abusi), date, stati EPP spiegati, nameserver, DNSSEC/DS, contatti per ruolo così come li pubblica il registro, risposta integrale WHOIS e RDAP. RDAP + catena WHOIS (IANA → registro → registrar) in parallelo |
| **DNS e DNSSEC** | Nameserver "lame", sincronizzazione dei seriali SOA, diversità di rete, DNSSEC (DS + validazione), CAA |
| **MX** | Risoluzione, CNAME vietati, IP privati, reverse DNS con conferma (FCrDNS), Null MX, riconoscimento del provider |
| **SPF** | Albero completo degli include con conteggio dei lookup (max 10), lookup a vuoto, cicli, qualificatore di `all` |
| **DKIM** | ~40 selettori comuni + i tuoi, lunghezza reale della chiave RSA, chiavi revocate, SHA-1 |
| **DMARC** | Aggiornato a **RFC 9989 (maggio 2026)**: `np`, `t`, `psd`; segnala `pct`, `rf`, `ri` rimossi; autorizzazione dei report esterni |
| **MTA-STS e TLS-RPT** | Record e policy, modalità, max_age, copertura degli MX |
| **BIMI** | Record, logo SVG, VMC/CMC, prerequisito DMARC in enforcement |
| **Certificati** | HTTPS del dominio e di www, STARTTLS sulla porta 25 degli MX |
| **Blacklist** | Spamhaus, SpamCop, Barracuda, Mailspike, PSBL, UCEPROTECT, SURBL, con distinzione tra "in lista", "query rifiutata" e DNS che dirottano |

### Piano d'azione
Dal punteggio e da ciò che i test trovano, Mercurius costruisce un piano ordinato per priorità
(urgente → facoltativo). Per ogni intervento indica il perché, i passi concreti con i record pronti da copiare,
l'impegno stimato e **i punti che fa recuperare**. Mostra anche il punteggio raggiungibile e le "vittorie rapide".
Alcuni percorsi sono su misura: la tabella di marcia DMARC da `none` a `reject`, le istruzioni DKIM per Google
Workspace e Microsoft 365. Il piano finisce anche nel report Markdown (⌘E).

## Strumenti

- **Interroga DNS** (⌘D): un `dig` grafico che confronta resolver e server autoritativi, per verificare la propagazione.
- **Analizza intestazioni** (⇧⌘H): incolla gli header o trascina un `.eml`. Mostra il percorso hop per hop con ritardi e
  cifratura, i verdetti SPF/DKIM/DMARC, l'allineamento dei domini, i segnali di phishing (Reply-To verso un altro dominio),
  i requisiti per i mittenti massivi. Legge il **selettore DKIM** dalla firma e avvia l'analisi del dominio con un clic.
- **Report DMARC** (⇧⌘M): trascina i report aggregati (`.xml`, `.gz`, `.zip`). Mostra chi spedisce a nome del dominio,
  la percentuale che supera DMARC, le fonti da autorizzare (con reverse DNS) e se sei pronto per stringere la policy.

## Interfaccia

Su **macOS 26** l'app usa **Liquid Glass**: sidebar e toolbar fluttuanti, schede, badge e pulsanti in vetro.
Seguendo le linee guida Apple, il vetro sta sui controlli e sulla navigazione; testi e risultati restano su fondo neutro.
Su macOS 13–15 ricade automaticamente sui materiali classici.

## Compilazione

Requisiti: macOS 13 o successivo, strumenti di Xcode (Swift 5.9+). Per l'aspetto **Liquid Glass** serve compilare con
**Xcode 26** o con gli strumenti da riga di comando 26 (Swift 6.2). Con strumenti più vecchi l'app compila
comunque, con l'aspetto classico.

```bash
cd Mercurius
./build-app.sh --install
```

Con i test del motore (serve Xcode completo, che include XCTest):

```bash
./build-app.sh --test --install
```

## Note

- **Nessuna dipendenza esterna.** Client DNS scritto da zero (UDP + EDNS0, ripiego su TCP), WHOIS su porta 43,
  RDAP via HTTPS (elenco ufficiale IANA), report DMARC aperti con gli strumenti di sistema `gunzip` e `unzip`.
- **Porta 25:** molti provider la bloccano in uscita. Il controllo STARTTLS lo segnala come informazione.
- **Blacklist:** Spamhaus rifiuta le query dai DNS pubblici; Mercurius usa il DNS di sistema e avvisa se è pubblico.
- **Rete locale:** su macOS 15+ al primo avvio viene chiesto il permesso, necessario per interrogare il DNS del router.
