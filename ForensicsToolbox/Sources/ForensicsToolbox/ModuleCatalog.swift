import Foundation

/// Catalogo degli strumenti. Ogni nome di pacchetto è stato verificato su Homebrew o PyPI.
/// Gli strumenti a "doppio uso" (test di intrusione) hanno auth: true e mostrano un promemoria.
enum ModuleCatalog {
    static let all: [Module] = discovery + traffic + webapp + credentials + forensics
        + malware + reversing + mobile + osint + cloud + monitoring + crypto + utilities

    /// Accesso diretto per identificativo (sessioni, casi, ricette).
    static let byID: [String: Module] = Dictionary(all.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })

    static func modules(in category: ModuleCategory) -> [Module] {
        all.filter { $0.category == category }.sorted { $0.name.lowercased() < $1.name.lowercased() }
    }

    // MARK: Rete — scoperta e scansione

    static let discovery: [Module] = [
        Module("nmap", "Nmap", "Scanner di rete e porte, con rilevamento di servizi e OS.", .discovery, .brewFormula("nmap"), launch: .cli("nmap"), homepage: "https://nmap.org", auth: true),
        Module("rustscan", "RustScan", "Scanner di porte velocissimo; passa i risultati a Nmap.", .discovery, .brewFormula("rustscan"), launch: .cli("rustscan"), homepage: "https://github.com/RustScan/RustScan", auth: true),
        Module("masscan", "Masscan", "Scansione di porte su intervalli molto ampi, ad altissima velocità.", .discovery, .brewFormula("masscan"), launch: .cli("masscan"), homepage: "https://github.com/robertdavidgraham/masscan", auth: true),
        Module("arp-scan", "arp-scan", "Enumera gli host della LAN tramite richieste ARP.", .discovery, .brewFormula("arp-scan"), launch: .cli("arp-scan"), homepage: "https://github.com/royhills/arp-scan"),
        Module("fping", "fping", "Ping parallelo su molti host o intervalli.", .discovery, .brewFormula("fping"), launch: .cli("fping"), homepage: "https://fping.org"),
        Module("netcat", "netcat", "Il \"coltellino svizzero\" TCP/UDP: connessioni e ascolto su porte.", .discovery, .brewFormula("netcat"), launch: .cli("nc"), homepage: "https://nmap.org/ncat/"),
        Module("socat", "socat", "Relay bidirezionale fra socket, file, processi: tunnel e debugging.", .discovery, .brewFormula("socat"), launch: .cli("socat"), homepage: "http://www.dest-unreach.org/socat/"),
        Module("mtr", "mtr", "Traceroute e ping combinati, in tempo reale.", .discovery, .brewFormula("mtr"), launch: .cli("sudo mtr"), homepage: "https://www.bitwizard.nl/mtr/"),
        Module("naabu", "naabu", "Scanner di porte veloce e scriptabile (ProjectDiscovery).", .discovery, .brewFormula("naabu"), launch: .cli("naabu"), homepage: "https://github.com/projectdiscovery/naabu", auth: true),
        Module("iperf3", "iperf3", "Misura la banda tra due host.", .discovery, .brewFormula("iperf3"), launch: .cli("iperf3"), homepage: "https://iperf.fr")
    ]

    // MARK: Rete — analisi del traffico

    static let traffic: [Module] = [
        Module("wireshark", "Wireshark", "L'analizzatore di protocolli di riferimento, con interfaccia grafica.", .traffic, .brewCask("wireshark-app"), launch: .openApp("Wireshark"), homepage: "https://www.wireshark.org"),
        Module("termshark", "Termshark", "Interfaccia a terminale per Wireshark/tshark.", .traffic, .brewFormula("termshark"), launch: .cli("termshark"), homepage: "https://termshark.io"),
        Module("tcpdump", "tcpdump", "Cattura pacchetti da riga di comando (già in macOS).", .traffic, .builtIn, launch: .cli("sudo tcpdump -i en0"), homepage: "https://www.tcpdump.org"),
        Module("ngrep", "ngrep", "Come grep, ma sul traffico di rete.", .traffic, .brewFormula("ngrep"), launch: .cli("sudo ngrep"), homepage: "https://github.com/jpr5/ngrep"),
        Module("tcpflow", "tcpflow", "Ricostruisce e salva i flussi TCP in file separati.", .traffic, .brewFormula("tcpflow"), launch: .cli("tcpflow"), homepage: "https://github.com/simsong/tcpflow"),
        Module("tcpreplay", "tcpreplay", "Reinietta traffico da file pcap sulla rete.", .traffic, .brewFormula("tcpreplay"), launch: .cli("tcpreplay"), homepage: "https://tcpreplay.appneta.com"),
        Module("zeek", "Zeek", "Monitoraggio di rete e generazione di log ad alto livello.", .traffic, .brewFormula("zeek"), launch: .cli("zeek"), homepage: "https://zeek.org"),
        Module("suricata", "Suricata", "IDS/IPS e motore di analisi del traffico.", .traffic, .brewFormula("suricata"), launch: .cli("suricata"), homepage: "https://suricata.io"),
        Module("mitmproxy", "mitmproxy", "Proxy interattivo HTTPS per ispezionare e modificare il traffico.", .traffic, .brewCask("mitmproxy"), launch: .cli("mitmproxy"), homepage: "https://mitmproxy.org", auth: true),
        Module("bettercap", "bettercap", "Framework per analisi e attacchi man-in-the-middle su reti.", .traffic, .brewFormula("bettercap"), launch: .cli("sudo bettercap"), homepage: "https://www.bettercap.org", auth: true),
        Module("ettercap", "Ettercap", "Suite classica per MITM su LAN.", .traffic, .brewFormula("ettercap"), launch: .cli("sudo ettercap"), homepage: "https://www.ettercap-project.org", auth: true)
    ]

    // MARK: Applicazioni web

    static let webapp: [Module] = [
        Module("burp", "Burp Suite (Community)", "La piattaforma di riferimento per il test di app web.", .webapp, .brewCask("burp-suite"), launch: .openApp("Burp Suite Community Edition"), homepage: "https://portswigger.net/burp", auth: true),
        Module("zap", "OWASP ZAP", "Scanner e proxy per la sicurezza delle app web, open source.", .webapp, .brewCask("zap"), launch: .openApp("ZAP"), homepage: "https://www.zaproxy.org", auth: true),
        Module("nuclei", "Nuclei", "Scanner basato su template per vulnerabilità note.", .webapp, .brewFormula("nuclei"), launch: .cli("nuclei"), homepage: "https://github.com/projectdiscovery/nuclei", auth: true),
        Module("httpx", "httpx", "Sonda HTTP veloce e multi-scopo (ProjectDiscovery).", .webapp, .brewFormula("httpx"), launch: .cli("httpx"), homepage: "https://github.com/projectdiscovery/httpx"),
        Module("katana", "Katana", "Crawler web moderno per la mappatura dei siti.", .webapp, .brewFormula("katana"), launch: .cli("katana"), homepage: "https://github.com/projectdiscovery/katana"),
        Module("ffuf", "ffuf", "Fuzzer web velocissimo per percorsi e parametri.", .webapp, .brewFormula("ffuf"), launch: .cli("ffuf"), homepage: "https://github.com/ffuf/ffuf", auth: true),
        Module("gobuster", "Gobuster", "Brute-force di directory, DNS e vhost.", .webapp, .brewFormula("gobuster"), launch: .cli("gobuster"), homepage: "https://github.com/OJ/gobuster", auth: true),
        Module("feroxbuster", "feroxbuster", "Scoperta ricorsiva di contenuti web.", .webapp, .brewFormula("feroxbuster"), launch: .cli("feroxbuster"), homepage: "https://github.com/epi052/feroxbuster", auth: true),
        Module("sqlmap", "sqlmap", "Rilevamento e sfruttamento automatico di SQL injection.", .webapp, .brewFormula("sqlmap"), launch: .cli("sqlmap"), homepage: "https://sqlmap.org", auth: true),
        Module("nikto", "Nikto", "Scanner di vulnerabilità per web server.", .webapp, .brewFormula("nikto"), launch: .cli("nikto"), homepage: "https://github.com/sullo/nikto", auth: true),
        Module("dalfox", "Dalfox", "Scanner specializzato per XSS.", .webapp, .brewFormula("dalfox"), launch: .cli("dalfox"), homepage: "https://github.com/hahwul/dalfox", auth: true),
        Module("arjun", "Arjun", "Scopre i parametri HTTP nascosti.", .webapp, .brewFormula("arjun"), launch: .cli("arjun"), homepage: "https://github.com/s0md3v/Arjun", auth: true),
        Module("testssl", "testssl.sh", "Verifica a fondo TLS/SSL di un server.", .webapp, .brewFormula("testssl"), launch: .cli("testssl"), homepage: "https://testssl.sh"),
        Module("sslscan", "sslscan", "Enumera cifrari e certificati TLS.", .webapp, .brewFormula("sslscan"), launch: .cli("sslscan"), homepage: "https://github.com/rbsec/sslscan"),
        Module("sslyze", "SSLyze", "Analisi della configurazione TLS, scriptabile.", .webapp, .pipx("sslyze"), launch: .cli("sslyze"), homepage: "https://github.com/nabla-c0d3/sslyze")
    ]

    // MARK: Password e hash

    static let credentials: [Module] = [
        Module("hashcat", "hashcat", "Recupero password tramite GPU: il più veloce.", .credentials, .brewFormula("hashcat"), launch: .cli("hashcat"), homepage: "https://hashcat.net", auth: true),
        Module("john", "John the Ripper", "Cracker di password classico (build jumbo).", .credentials, .brewFormula("john-jumbo"), launch: .cli("john"), homepage: "https://www.openwall.com/john/", auth: true),
        Module("hydra", "Hydra", "Brute-force di login su molti protocolli di rete.", .credentials, .brewFormula("hydra"), launch: .cli("hydra"), homepage: "https://github.com/vanhauser-thc/thc-hydra", auth: true),
        Module("crunch", "crunch", "Generatore di wordlist personalizzate.", .credentials, .brewFormula("crunch"), launch: .cli("crunch"), homepage: "https://github.com/crunchsec/crunch"),
        Module("hashid", "hashID", "Identifica il tipo di un hash.", .credentials, .pipx("hashid"), launch: .cli("hashid"), homepage: "https://github.com/psypanda/hashID"),
        Module("ntlm", "Name-That-Hash", "Identifica hash con spiegazioni e riferimenti.", .credentials, .pipx("name-that-hash"), launch: .cli("nth"), homepage: "https://github.com/HashPals/Name-That-Hash")
    ]

    // MARK: Forensics e imaging

    static let forensics: [Module] = [
        Module("sleuthkit", "The Sleuth Kit", "Analisi di file system e immagini disco (base di Autopsy).", .forensics, .brewFormula("sleuthkit"), launch: .cli("fls"), homepage: "https://www.sleuthkit.org"),
        Module("autopsy", "Autopsy", "Interfaccia grafica per indagini forensi su The Sleuth Kit.", .forensics, .manual(URL(string: "https://www.autopsy.com/download/")!), homepage: "https://www.autopsy.com"),
        Module("testdisk", "TestDisk / PhotoRec", "Recupero di partizioni e file cancellati.", .forensics, .brewFormula("testdisk"), launch: .cli("sudo testdisk"), homepage: "https://www.cgsecurity.org"),
        Module("foremost", "Foremost", "File carving per recuperare file dai dati grezzi.", .forensics, .brewFormula("foremost"), launch: .cli("foremost"), homepage: "https://foremost.sourceforge.net"),
        Module("ddrescue", "GNU ddrescue", "Copia bit-a-bit di dischi danneggiati, con log di recupero.", .forensics, .brewFormula("ddrescue"), launch: .cli("sudo ddrescue"), homepage: "https://www.gnu.org/software/ddrescue/"),
        Module("dc3dd", "dc3dd", "Variante di dd con hashing e verifica per l'imaging forense.", .forensics, .brewFormula("dc3dd"), launch: .cli("sudo dc3dd"), homepage: "https://github.com/Starlight-Testing/dc3dd"),
        Module("libewf", "libewf (ewftools)", "Legge e crea immagini in formato EnCase/E01.", .forensics, .brewFormula("libewf"), launch: .cli("ewfinfo"), homepage: "https://github.com/libyal/libewf"),
        Module("exiftool", "ExifTool", "Lettura e scrittura dei metadati di quasi ogni file.", .forensics, .brewFormula("exiftool"), launch: .cli("exiftool"), homepage: "https://exiftool.org"),
        Module("bulkextractor", "bulk_extractor", "Estrae email, carte, URL e altri indicatori da un'immagine.", .forensics, .brewFormula("bulk_extractor"), launch: .cli("bulk_extractor"), homepage: "https://github.com/simsong/bulk_extractor"),
        Module("ssdeep", "ssdeep", "Hash fuzzy per confronti di similarità tra file.", .forensics, .brewFormula("ssdeep"), launch: .cli("ssdeep"), homepage: "https://ssdeep-project.github.io"),
        Module("md5deep", "md5deep / hashdeep", "Hashing ricorsivo con confronto a liste note.", .forensics, .brewFormula("md5deep"), launch: .cli("hashdeep"), homepage: "https://github.com/jessek/hashdeep"),
        Module("plaso", "Plaso (log2timeline)", "Costruisce super-timeline forensi da molte sorgenti.", .forensics, .pipx("plaso"), launch: .cli("log2timeline.py"), homepage: "https://github.com/log2timeline/plaso"),
        Module("chainsaw", "Chainsaw", "Caccia rapida nei log di eventi con regole Sigma.", .forensics, .brewFormula("chainsaw"), launch: .cli("chainsaw"), homepage: "https://github.com/WithSecureLabs/chainsaw")
    ]

    // MARK: Memoria e malware

    static let malware: [Module] = [
        Module("volatility3", "Volatility 3", "Analisi forense della memoria RAM.", .malware, .pipx("volatility3"), launch: .cli("vol"), homepage: "https://github.com/volatilityfoundation/volatility3"),
        Module("yara", "YARA", "Riconosce e classifica malware tramite regole.", .malware, .brewFormula("yara"), launch: .cli("yara"), homepage: "https://virustotal.github.io/yara/"),
        Module("yarax", "YARA-X", "Riscrittura in Rust di YARA, più veloce e sicura.", .malware, .brewFormula("yara-x"), launch: .cli("yr"), homepage: "https://github.com/VirusTotal/yara-x"),
        Module("clamav", "ClamAV", "Antivirus open source da riga di comando.", .malware, .brewFormula("clamav"), launch: .cli("clamscan"), homepage: "https://www.clamav.net"),
        Module("capa", "capa", "Identifica le capacità di un eseguibile (FLARE).", .malware, .pipx("flare-capa"), launch: .cli("capa"), homepage: "https://github.com/mandiant/capa"),
        Module("floss", "FLOSS", "Estrae stringhe offuscate dai malware (FLARE).", .malware, .pipx("flare-floss"), launch: .cli("floss"), homepage: "https://github.com/mandiant/flare-floss"),
        Module("binwalk", "binwalk", "Analizza e estrae firmware e file incapsulati.", .malware, .brewFormula("binwalk"), launch: .cli("binwalk"), homepage: "https://github.com/ReFirmLabs/binwalk"),
        Module("oletools", "oletools", "Analizza documenti OLE/Office alla ricerca di macro malevole.", .malware, .pipx("oletools"), launch: .cli("olevba"), homepage: "https://github.com/decalage2/oletools"),
        Module("pdfid", "pdfid", "Rileva elementi sospetti nei PDF.", .malware, .pipx("pdfid"), launch: .cli("pdfid"), homepage: "https://blog.didierstevens.com/programs/pdf-tools/"),
        Module("unblob", "unblob", "Estrazione ricorsiva di qualsiasi formato contenitore/firmware.", .malware, .pipx("unblob"), launch: .cli("unblob"), homepage: "https://unblob.org"),
        Module("upx", "UPX", "Comprime e decomprime gli eseguibili (utile per l'unpacking).", .malware, .brewFormula("upx"), launch: .cli("upx"), homepage: "https://upx.github.io")
    ]

    // MARK: Reverse engineering

    static let reversing: [Module] = [
        Module("ghidra", "Ghidra", "Suite di reverse engineering della NSA, gratuita.", .reversing, .brewFormula("ghidra"), launch: .cli("ghidraRun"), homepage: "https://ghidra-sre.org"),
        Module("radare2", "radare2", "Framework di reverse engineering da riga di comando.", .reversing, .brewFormula("radare2"), launch: .cli("r2"), homepage: "https://rada.re"),
        Module("rizin", "Rizin", "Fork moderno di radare2, con ecosistema Cutter.", .reversing, .brewFormula("rizin"), launch: .cli("rizin"), homepage: "https://rizin.re"),
        Module("cutter", "Cutter", "Interfaccia grafica per il reverse engineering (su Rizin).", .reversing, .brewCask("cutter"), launch: .openApp("Cutter"), homepage: "https://cutter.re"),
        Module("imhex", "ImHex", "Editor esadecimale per reverser, con linguaggio di pattern.", .reversing, .brewCask("imhex"), launch: .openApp("ImHex"), homepage: "https://imhex.werwolv.net"),
        Module("hexfiend", "Hex Fiend", "Editor esadecimale veloce e nativo per macOS.", .reversing, .brewCask("hex-fiend"), launch: .openApp("Hex Fiend"), homepage: "https://hexfiend.com"),
        Module("jadx", "jadx", "Decompila APK e file .dex in codice Java leggibile.", .reversing, .brewFormula("jadx"), launch: .cli("jadx"), homepage: "https://github.com/skylot/jadx"),
        Module("apktool", "Apktool", "Decompila e ricompila le risorse delle app Android.", .reversing, .brewFormula("apktool"), launch: .cli("apktool"), homepage: "https://apktool.org"),
        Module("retdec", "RetDec", "Decompilatore di eseguibili basato su LLVM.", .reversing, .brewFormula("retdec"), launch: .cli("retdec-decompiler"), homepage: "https://retdec.com"),
        Module("gdb", "GDB", "Debugger GNU per l'analisi dinamica.", .reversing, .brewFormula("gdb"), launch: .cli("gdb"), homepage: "https://www.gnu.org/software/gdb/"),
        Module("hopper", "Hopper Disassembler", "Disassembler e decompilatore nativo per macOS (prova).", .reversing, .brewCask("hopper-disassembler"), launch: .openApp("Hopper Disassembler v5"), homepage: "https://www.hopperapp.com")
    ]

    // MARK: Dispositivi mobili

    static let mobile: [Module] = [
        Module("adb", "Android Platform Tools", "adb e fastboot per dialogare con i dispositivi Android.", .mobile, .brewCask("android-platform-tools"), launch: .cli("adb devices"), homepage: "https://developer.android.com/tools/releases/platform-tools"),
        Module("libimobiledevice", "libimobiledevice", "Dialoga con i dispositivi iOS senza jailbreak.", .mobile, .brewFormula("libimobiledevice"), launch: .cli("idevice_id -l"), homepage: "https://libimobiledevice.org"),
        Module("ideviceinstaller", "ideviceinstaller", "Gestisce le app sui dispositivi iOS da riga di comando.", .mobile, .brewFormula("ideviceinstaller"), launch: .cli("ideviceinstaller -l"), homepage: "https://github.com/libimobiledevice/ideviceinstaller"),
        Module("frida", "Frida", "Instrumentazione dinamica di app (iOS, Android, desktop).", .mobile, .pipx("frida-tools"), launch: .cli("frida-ps -U"), homepage: "https://frida.re", auth: true),
        Module("objection", "Objection", "Esplorazione runtime delle app mobili basata su Frida.", .mobile, .pipx("objection"), launch: .cli("objection"), homepage: "https://github.com/sensepost/objection", auth: true),
        Module("mvt", "MVT", "Mobile Verification Toolkit: cerca tracce di spyware su iOS/Android.", .mobile, .pipx("mvt"), launch: .cli("mvt-ios"), homepage: "https://mvt.re")
    ]

    // MARK: OSINT

    static let osint: [Module] = [
        Module("theharvester", "theHarvester", "Raccoglie email, sottodomini e host da fonti pubbliche.", .osint, .pipx("theHarvester"), launch: .cli("theHarvester"), homepage: "https://github.com/laramies/theHarvester"),
        Module("amass", "Amass", "Mappatura della superficie di attacco e dei sottodomini.", .osint, .brewFormula("amass"), launch: .cli("amass"), homepage: "https://github.com/owasp-amass/amass"),
        Module("subfinder", "subfinder", "Enumerazione passiva di sottodomini.", .osint, .brewFormula("subfinder"), launch: .cli("subfinder"), homepage: "https://github.com/projectdiscovery/subfinder"),
        Module("maigret", "Maigret", "Cerca un nome utente su centinaia di siti.", .osint, .brewFormula("maigret"), launch: .cli("maigret"), homepage: "https://github.com/soxoj/maigret"),
        Module("sherlock", "Sherlock", "Trova account social a partire da uno username.", .osint, .brewFormula("sherlock"), launch: .cli("sherlock"), homepage: "https://github.com/sherlock-project/sherlock"),
        Module("holehe", "holehe", "Verifica se un'email è registrata su vari servizi.", .osint, .pipx("holehe"), launch: .cli("holehe"), homepage: "https://github.com/megadose/holehe"),
        Module("shodan", "Shodan CLI", "Interroga il motore di ricerca dei dispositivi esposti.", .osint, .pipx("shodan"), launch: .cli("shodan"), homepage: "https://cli.shodan.io"),
        Module("dnstwist", "dnstwist", "Trova domini simili usati per phishing e typosquatting.", .osint, .brewFormula("dnstwist"), launch: .cli("dnstwist"), homepage: "https://github.com/elceef/dnstwist"),
        Module("whois", "whois", "Interrogazione classica di domini e intervalli IP.", .osint, .brewFormula("whois"), launch: .cli("whois"), homepage: "https://github.com/rfc1036/whois")
    ]

    // MARK: Cloud e container

    static let cloud: [Module] = [
        Module("trivy", "Trivy", "Scansione di vulnerabilità in immagini, file system e IaC.", .cloud, .brewFormula("trivy"), launch: .cli("trivy"), homepage: "https://trivy.dev"),
        Module("grype", "Grype", "Scanner di vulnerabilità per immagini e file system.", .cloud, .brewFormula("grype"), launch: .cli("grype"), homepage: "https://github.com/anchore/grype"),
        Module("syft", "Syft", "Genera la distinta dei componenti (SBOM) di immagini e progetti.", .cloud, .brewFormula("syft"), launch: .cli("syft"), homepage: "https://github.com/anchore/syft"),
        Module("prowler", "Prowler", "Valutazione della sicurezza di AWS, Azure, GCP e Kubernetes.", .cloud, .brewFormula("prowler"), launch: .cli("prowler"), homepage: "https://prowler.com"),
        Module("scoutsuite", "ScoutSuite", "Audit multi-cloud della postura di sicurezza.", .cloud, .pipx("scoutsuite"), launch: .cli("scout"), homepage: "https://github.com/nccgroup/ScoutSuite"),
        Module("kubescape", "Kubescape", "Scansione di sicurezza per cluster Kubernetes.", .cloud, .brewFormula("kubescape"), launch: .cli("kubescape"), homepage: "https://kubescape.io"),
        Module("kubebench", "kube-bench", "Verifica Kubernetes rispetto al CIS Benchmark.", .cloud, .brewFormula("kube-bench"), launch: .cli("kube-bench"), homepage: "https://github.com/aquasecurity/kube-bench"),
        Module("checkov", "Checkov", "Analisi statica di sicurezza dell'Infrastructure-as-Code.", .cloud, .brewFormula("checkov"), launch: .cli("checkov"), homepage: "https://www.checkov.io"),
        Module("semgrep", "Semgrep", "Analisi statica del codice basata su regole.", .cloud, .brewFormula("semgrep"), launch: .cli("semgrep"), homepage: "https://semgrep.dev"),
        Module("gitleaks", "Gitleaks", "Trova segreti e credenziali nei repository Git.", .cloud, .brewFormula("gitleaks"), launch: .cli("gitleaks"), homepage: "https://github.com/gitleaks/gitleaks"),
        Module("trufflehog", "TruffleHog", "Scova e verifica segreti trapelati nel codice.", .cloud, .brewFormula("trufflehog"), launch: .cli("trufflehog"), homepage: "https://github.com/trufflesecurity/trufflehog"),
        Module("hadolint", "Hadolint", "Linter per Dockerfile.", .cloud, .brewFormula("hadolint"), launch: .cli("hadolint"), homepage: "https://github.com/hadolint/hadolint")
    ]

    // MARK: Monitoraggio macOS

    static let monitoring: [Module] = [
        Module("lulu", "LuLu", "Firewall di rete open source (Objective-See).", .monitoring, .brewCask("lulu"), launch: .openApp("LuLu"), homepage: "https://objective-see.org/products/lulu.html"),
        Module("blockblock", "BlockBlock", "Sorveglia i punti di persistenza del sistema (Objective-See).", .monitoring, .brewCask("blockblock"), launch: .openApp("BlockBlock Helper"), homepage: "https://objective-see.org/products/blockblock.html"),
        Module("oversight", "OverSight", "Avvisa quando qualcosa usa microfono o webcam (Objective-See).", .monitoring, .brewCask("oversight"), launch: .openApp("OverSight"), homepage: "https://objective-see.org/products/oversight.html"),
        Module("knockknock", "KnockKnock", "Elenca ciò che è installato in modo persistente (Objective-See).", .monitoring, .brewCask("knockknock"), launch: .openApp("KnockKnock"), homepage: "https://objective-see.org/products/knockknock.html"),
        Module("reikey", "ReiKey", "Rileva i keylogger che intercettano la tastiera (Objective-See).", .monitoring, .brewCask("reikey"), launch: .openApp("ReiKey"), homepage: "https://objective-see.org/products/reikey.html"),
        Module("taskexplorer", "TaskExplorer", "Esplora i processi in esecuzione e le loro firme (Objective-See).", .monitoring, .brewCask("taskexplorer"), launch: .openApp("TaskExplorer"), homepage: "https://objective-see.org/products/taskexplorer.html"),
        Module("whatsyoursign", "WhatsYourSign", "Aggiunge al Finder le informazioni sulla firma dei file.", .monitoring, .brewCask("whatsyoursign"), homepage: "https://objective-see.org/products/whatsyoursign.html"),
        Module("santa", "Santa", "Controllo delle applicazioni (allow/deny) per macOS.", .monitoring, .brewCask("santa"), launch: .cli("santactl status"), homepage: "https://github.com/northpolesec/santa"),
        Module("osquery", "osquery", "Interroga lo stato del sistema operativo come un database SQL.", .monitoring, .brewCask("osquery"), launch: .cli("osqueryi"), homepage: "https://osquery.io"),
        Module("lynis", "Lynis", "Audit di sicurezza e hardening del sistema.", .monitoring, .brewFormula("lynis"), launch: .cli("sudo lynis audit system"), homepage: "https://cisofy.com/lynis/"),
        Module("chkrootkit", "chkrootkit", "Cerca segni di rootkit noti.", .monitoring, .brewFormula("chkrootkit"), launch: .cli("sudo chkrootkit"), homepage: "https://www.chkrootkit.org"),
        Module("aide", "AIDE", "Controllo di integrità dei file di sistema.", .monitoring, .brewFormula("aide"), launch: .cli("aide"), homepage: "https://aide.github.io")
    ]

    // MARK: Crittografia e privacy

    static let crypto: [Module] = [
        Module("gnupg", "GnuPG", "Crittografia e firma con lo standard OpenPGP.", .crypto, .brewFormula("gnupg"), launch: .cli("gpg"), homepage: "https://gnupg.org"),
        Module("age", "age", "Crittografia di file moderna, semplice e sicura.", .crypto, .brewFormula("age"), launch: .cli("age"), homepage: "https://age-encryption.org"),
        Module("openssl", "OpenSSL 3", "Toolkit per TLS e operazioni crittografiche.", .crypto, .brewFormula("openssl@3"), launch: .cli("openssl"), homepage: "https://www.openssl.org"),
        Module("veracrypt", "VeraCrypt", "Volumi cifrati on-the-fly, erede di TrueCrypt.", .crypto, .brewCask("veracrypt"), launch: .openApp("VeraCrypt"), homepage: "https://www.veracrypt.fr"),
        Module("tor", "Tor", "Rete di anonimizzazione (demone da riga di comando).", .crypto, .brewFormula("tor"), launch: .cli("tor"), homepage: "https://www.torproject.org"),
        Module("torsocks", "torsocks", "Instrada un comando qualunque attraverso Tor.", .crypto, .brewFormula("torsocks"), launch: .cli("torsocks"), homepage: "https://gitlab.torproject.org/tpo/core/torsocks"),
        Module("proxychains", "proxychains-ng", "Forza le connessioni di un programma attraverso proxy.", .crypto, .brewFormula("proxychains-ng"), launch: .cli("proxychains4"), homepage: "https://github.com/rofl0r/proxychains-ng"),
        Module("wireguard", "WireGuard Tools", "VPN moderna e leggera (strumenti da riga di comando).", .crypto, .brewFormula("wireguard-tools"), launch: .cli("wg"), homepage: "https://www.wireguard.com"),
        Module("mullvad", "Mullvad Browser", "Browser orientato alla privacy, sviluppato con Tor Project.", .crypto, .brewCask("mullvad-browser"), launch: .openApp("Mullvad Browser"), homepage: "https://mullvad.net/browser")
    ]

    // MARK: Utilità e dati

    static let utilities: [Module] = [
        Module("cyberchef", "CyberChef", "Il \"coltellino svizzero\" per codifiche, cifrari e dati (nel browser).", .utilities, .builtIn, launch: .openURL(URL(string: "https://gchq.github.io/CyberChef/")!), homepage: "https://github.com/gchq/CyberChef"),
        Module("jq", "jq", "Processore JSON da riga di comando.", .utilities, .brewFormula("jq"), launch: .cli("jq"), homepage: "https://jqlang.github.io/jq/"),
        Module("yq", "yq", "Come jq, ma per YAML, XML e TOML.", .utilities, .brewFormula("yq"), launch: .cli("yq"), homepage: "https://github.com/mikefarah/yq"),
        Module("ripgrep", "ripgrep", "Ricerca testuale ricorsiva, velocissima.", .utilities, .brewFormula("ripgrep"), launch: .cli("rg"), homepage: "https://github.com/BurntSushi/ripgrep"),
        Module("hexyl", "hexyl", "Visualizzatore esadecimale colorato per il terminale.", .utilities, .brewFormula("hexyl"), launch: .cli("hexyl"), homepage: "https://github.com/sharkdp/hexyl"),
        Module("sqlitebrowser", "DB Browser for SQLite", "Interfaccia grafica per database SQLite.", .utilities, .brewCask("db-browser-for-sqlite"), launch: .openApp("DB Browser for SQLite"), homepage: "https://sqlitebrowser.org"),
        Module("sevenzip", "7-Zip", "Compressione e decompressione di molti formati di archivio.", .utilities, .brewFormula("sevenzip"), launch: .cli("7zz"), homepage: "https://www.7-zip.org"),
        Module("qpdf", "qpdf", "Trasforma e analizza i file PDF.", .utilities, .brewFormula("qpdf"), launch: .cli("qpdf"), homepage: "https://qpdf.sourceforge.io"),
        Module("poppler", "Poppler", "Strumenti per estrarre testo e immagini dai PDF.", .utilities, .brewFormula("poppler"), launch: .cli("pdfinfo"), homepage: "https://poppler.freedesktop.org"),
        Module("lnav", "lnav", "Visualizzatore e navigatore avanzato di file di log.", .utilities, .brewFormula("lnav"), launch: .cli("lnav"), homepage: "https://lnav.org"),
        Module("tmux", "tmux", "Multiplexer di terminale: più sessioni in una finestra.", .utilities, .brewFormula("tmux"), launch: .cli("tmux"), homepage: "https://github.com/tmux/tmux"),
        Module("suspicious", "Suspicious Package", "Ispeziona il contenuto dei pacchetti installer .pkg.", .utilities, .brewCask("suspicious-package"), launch: .openApp("Suspicious Package"), homepage: "https://www.mothersruin.com/software/SuspiciousPackage/")
    ]
}
