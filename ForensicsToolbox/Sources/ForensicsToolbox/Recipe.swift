import Foundation

/// Un parametro che la ricetta chiede all'operatore prima di comporre il comando.
struct RecipeField: Identifiable, Equatable, Sendable {
    enum Kind: Equatable, Sendable {
        case text          // stringa generica
        case host          // host o IP
        case path          // percorso di file/cartella (lo si può scegliere dal Finder)
        case choice([String])
    }
    let id: String
    let label: String
    let placeholder: String
    let kind: Kind
    let defaultValue: String
    let required: Bool

    init(_ id: String, _ label: String, placeholder: String = "", kind: Kind = .text,
         defaultValue: String = "", required: Bool = true) {
        self.id = id
        self.label = label
        self.placeholder = placeholder
        self.kind = kind
        self.defaultValue = defaultValue
        self.required = required
    }
}

/// Una ricetta è un comando guidato: una frase con segnaposto `{campo}` che diventano
/// argomenti quotati. L'operatore vede sempre il comando finale prima di eseguirlo.
struct Recipe: Identifiable, Equatable, Sendable {
    let id: String
    let title: String
    let detail: String
    let template: String          // es. "nmap -sV -Pn {target}"
    let fields: [RecipeField]
    let needsSudo: Bool
    let defaultContainment: Containment?   // nil = usa quello del modulo

    init(_ id: String, _ title: String, _ detail: String, _ template: String,
         fields: [RecipeField] = [], sudo: Bool = false, containment: Containment? = nil) {
        self.id = id
        self.title = title
        self.detail = detail
        self.template = template
        self.fields = fields
        self.needsSudo = sudo
        self.defaultContainment = containment
    }

    /// Compone il comando sostituendo i segnaposto con i valori quotati.
    /// Restituisce nil se manca un campo obbligatorio.
    func command(values: [String: String], sudo: Bool) -> String? {
        var line = template
        for field in fields {
            let raw = (values[field.id] ?? field.defaultValue).trimmingCharacters(in: .whitespaces)
            if field.required && raw.isEmpty { return nil }
            let token = "{\(field.id)}"
            if raw.isEmpty {
                line = line.replacingOccurrences(of: " " + token, with: "")
                line = line.replacingOccurrences(of: token, with: "")
            } else {
                line = line.replacingOccurrences(of: token, with: ShellQuote.quote(raw))
            }
        }
        line = line.trimmingCharacters(in: .whitespaces)
        return (sudo && needsSudo) ? "sudo " + line : line
    }

    var hasRequiredFields: Bool { fields.contains { $0.required } }
}

/// Le ricette per modulo. Dove non ce ne sono di scritte a mano, si generano due ricette
/// generiche ("guida" e "riga libera") così ogni modulo CLI resta eseguibile dal pannello.
enum RecipeBook {
    static func recipes(for module: Module) -> [Recipe] {
        var list = curated[module.id] ?? []
        if let exe = module.executable {
            if !list.contains(where: { $0.template.contains("--help") || $0.template.contains(" -h") }) {
                list.append(Recipe("\(module.id).help", "Guida rapida",
                                   "Mostra le opzioni dello strumento.",
                                   "\(exe) --help"))
            }
            // Riga libera: l'operatore scrive gli argomenti, il comando base è già pronto.
            list.append(Recipe("\(module.id).free", "Riga libera",
                               "Parti dal comando base e aggiungi gli argomenti che vuoi.",
                               "\(module.command ?? exe) {argomenti}",
                               fields: [RecipeField("argomenti", "Argomenti", placeholder: "…", required: false)],
                               sudo: (module.command ?? "").hasPrefix("sudo ")))
        }
        return list
    }

    private static let host = RecipeField("target", "Host o IP", placeholder: "192.168.10.23", kind: .host)
    private static func file(_ label: String, _ ph: String) -> RecipeField {
        RecipeField("path", label, placeholder: ph, kind: .path)
    }

    static let curated: [String: [Recipe]] = [
        "nmap": [
            Recipe("nmap.quick", "Scansione rapida", "Le 1000 porte più comuni, con rilevamento di servizi.",
                   "nmap -sV -Pn {target}", fields: [host]),
            Recipe("nmap.full", "Completa + OS", "Tutte le porte TCP, versioni e stima del sistema operativo.",
                   "nmap -p- -sV -O -Pn {target}", fields: [host], sudo: true),
            Recipe("nmap.ping", "Scoperta host (ping sweep)", "Chi è acceso nella sottorete, senza scansione porte.",
                   "nmap -sn {target}", fields: [RecipeField("target", "Sottorete", placeholder: "192.168.10.0/24", kind: .host)]),
        ],
        "rustscan": [
            Recipe("rustscan.all", "Tutte le porte, poi Nmap", "Trova le porte aperte in pochi secondi e le passa a Nmap.",
                   "rustscan -a {target} -- -sV", fields: [host]),
        ],
        "arp-scan": [
            Recipe("arpscan.local", "Enumera la LAN", "Elenca gli host della rete locale tramite ARP.",
                   "arp-scan --localnet", sudo: true),
        ],
        "whois": [
            Recipe("whois.domain", "WHOIS dominio", "Dati pubblici di registrazione di un dominio.",
                   "whois {target}", fields: [RecipeField("target", "Dominio", placeholder: "esempio.it", kind: .host)]),
        ],
        "exiftool": [
            Recipe("exif.read", "Leggi i metadati", "Tutti i metadati del file (EXIF, GPS, autore…).",
                   "exiftool {path}", fields: [file("File", "foto.jpg o documento")]),
            Recipe("exif.strip", "Rimuovi i metadati", "Crea una copia senza metadati (l'originale resta).",
                   "exiftool -all= -o %f_pulito.%e {path}", fields: [file("File", "foto.jpg")], containment: .confined),
        ],
        "sleuthkit": [
            Recipe("tsk.fls", "Elenca i file (anche cancellati)", "Mostra i file di un'immagine o di un dispositivo.",
                   "fls -r {path}", fields: [file("Immagine o device", "disco.dd")], containment: .confined),
        ],
        "testdisk": [
            Recipe("photorec.run", "Recupera file (PhotoRec)", "Carving di file persi da un'immagine o un disco.",
                   "photorec {path}", fields: [file("Immagine o device", "/dev/diskN o disco.dd")], sudo: true, containment: .confined),
        ],
        "ddrescue": [
            Recipe("ddrescue.image", "Clona un disco", "Copia bit a bit con recupero dei settori danneggiati e log.",
                   "ddrescue -d -r3 {source} {dest} {log}",
                   fields: [RecipeField("source", "Sorgente", placeholder: "/dev/diskN", kind: .path),
                            RecipeField("dest", "Immagine di destinazione", placeholder: "disco.img", kind: .path),
                            RecipeField("log", "File di log", placeholder: "disco.log", kind: .path)],
                   sudo: true, containment: .confined),
        ],
        "yara": [
            Recipe("yara.scan", "Scansiona con una regola", "Applica una regola YARA a un file o a una cartella.",
                   "yara -r {rule} {path}",
                   fields: [RecipeField("rule", "File di regole", placeholder: "regole.yar", kind: .path),
                            file("Obiettivo", "cartella o file")],
                   containment: .quarantine),
        ],
        "clamav": [
            Recipe("clam.scan", "Scansione antivirus", "Analizza ricorsivamente una cartella (aggiorna prima con freshclam).",
                   "clamscan -r {path}", fields: [file("Cartella", "~/Downloads")], containment: .quarantine),
        ],
        "volatility3": [
            Recipe("vol.info", "Informazioni sull'immagine", "Riconosce il profilo di un dump di memoria.",
                   "vol -f {path} windows.info", fields: [file("Dump di memoria", "memoria.raw")], containment: .quarantine),
            Recipe("vol.pslist", "Processi", "Elenca i processi dal dump di memoria.",
                   "vol -f {path} windows.pslist", fields: [file("Dump di memoria", "memoria.raw")], containment: .quarantine),
        ],
        "capa": [
            Recipe("capa.run", "Capacità del binario", "Individua cosa sa fare un eseguibile (MITRE ATT&CK).",
                   "capa {path}", fields: [file("Eseguibile", "campione")], containment: .quarantine),
        ],
        "binwalk": [
            Recipe("binwalk.scan", "Analizza il firmware", "Trova file e filesystem incapsulati in un'immagine.",
                   "binwalk {path}", fields: [file("Immagine", "firmware.bin")], containment: .confined),
        ],
        "radare2": [
            Recipe("r2.open", "Apri in r2", "Apre il binario in sola lettura con analisi automatica.",
                   "r2 -A {path}", fields: [file("Binario", "campione")], containment: .quarantine),
        ],
        "hashcat": [
            Recipe("hashcat.wordlist", "Attacco con dizionario", "Prova una wordlist contro un file di hash.",
                   "hashcat -m {mode} {hashes} {wordlist}",
                   fields: [RecipeField("mode", "Modalità (-m)", placeholder: "0 = MD5, 1000 = NTLM…", defaultValue: "0"),
                            RecipeField("hashes", "File di hash", placeholder: "hash.txt", kind: .path),
                            RecipeField("wordlist", "Wordlist", placeholder: "rockyou.txt", kind: .path)]),
        ],
        "john": [
            Recipe("john.auto", "Cracking automatico", "John sceglie formato e modalità (autorizzato).",
                   "john {hashes}", fields: [RecipeField("hashes", "File di hash", placeholder: "hash.txt", kind: .path)]),
        ],
        "theharvester": [
            Recipe("harvester.run", "Raccolta OSINT", "Email, sottodomini e host da fonti pubbliche.",
                   "theHarvester -d {target} -b all",
                   fields: [RecipeField("target", "Dominio", placeholder: "esempio.it", kind: .host)]),
        ],
        "subfinder": [
            Recipe("subfinder.run", "Sottodomini", "Enumera i sottodomini da fonti passive.",
                   "subfinder -d {target}",
                   fields: [RecipeField("target", "Dominio", placeholder: "esempio.it", kind: .host)]),
        ],
        "dnstwist": [
            Recipe("dnstwist.run", "Domini sosia", "Permutazioni di un dominio usate per phishing/typosquatting.",
                   "dnstwist --registered {target}",
                   fields: [RecipeField("target", "Dominio", placeholder: "esempio.it", kind: .host)]),
        ],
        "trivy": [
            Recipe("trivy.fs", "Scansiona una cartella", "Vulnerabilità e segreti in un progetto o filesystem.",
                   "trivy fs {path}", fields: [file("Cartella", "~/progetto")]),
        ],
        "gitleaks": [
            Recipe("gitleaks.dir", "Cerca segreti", "Credenziali e token in una cartella o repo.",
                   "gitleaks detect --source {path} -v", fields: [file("Cartella", "~/progetto")]),
        ],
        "tcpdump": [
            Recipe("tcpdump.iface", "Cattura su interfaccia", "Registra il traffico su un'interfaccia in un file pcap.",
                   "tcpdump -i {iface} -w {out}",
                   fields: [RecipeField("iface", "Interfaccia", placeholder: "en0", defaultValue: "en0"),
                            RecipeField("out", "File pcap", placeholder: "cattura.pcap", kind: .path)],
                   sudo: true, containment: .confined),
        ],
        "osquery": [
            Recipe("osquery.shell", "Shell SQL sul sistema", "Interroga lo stato del Mac come fosse un database.",
                   "osqueryi"),
        ],
        "lynis": [
            Recipe("lynis.audit", "Audit di sicurezza", "Controllo di hardening del sistema locale.",
                   "lynis audit system", sudo: true),
        ],
    ]
}
