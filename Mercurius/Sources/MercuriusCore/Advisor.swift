import Foundation

public enum Effort: Int, Comparable, Sendable {
    case quick = 0, medium = 1, long = 2

    public static func < (lhs: Effort, rhs: Effort) -> Bool { lhs.rawValue < rhs.rawValue }

    public var label: String {
        switch self {
        case .quick: return "Rapido · pochi minuti"
        case .medium: return "Medio · un'ora circa"
        case .long: return "Graduale · qualche settimana"
        }
    }

    public var symbol: String {
        switch self {
        case .quick: return "bolt.fill"
        case .medium: return "clock"
        case .long: return "calendar"
        }
    }
}

public struct Recommendation: Identifiable, Sendable {
    public let id = UUID()
    public let check: CheckID
    /// 1 = urgente, 2 = importante, 3 = consigliato, 4 = facoltativo.
    public let priority: Int
    public let title: String
    public let why: String
    public let steps: [String]
    public let effort: Effort
    /// Punti di punteggio recuperabili sistemando questo controllo.
    public let gain: Int

    public var priorityLabel: String {
        switch priority {
        case 1: return "Urgente"
        case 2: return "Importante"
        case 3: return "Consigliato"
        default: return "Facoltativo"
        }
    }
}

public struct Advice: Sendable {
    public let headline: String
    public let message: String
    public let recommendations: [Recommendation]

    /// Interventi rapidi che fanno guadagnare punti subito.
    public var quickWins: [Recommendation] {
        recommendations.filter { $0.effort == .quick && $0.gain > 0 }
    }

    /// Punteggio raggiungibile applicando tutti i suggerimenti.
    public func potentialScore(from score: Int) -> Int {
        min(100, score + recommendations.reduce(0) { $0 + $1.gain })
    }
}

/// Trasforma punteggio e risultati dei test in un piano d'azione ordinato.
public enum Advisor {
    public static func advise(_ report: DomainReport) -> Advice {
        var items: [Recommendation] = []

        func problems(_ id: CheckID) -> [Finding] {
            report.result(id)?.findings.filter { $0.severity >= .warning } ?? []
        }
        func has(_ id: CheckID, _ text: String) -> Bool {
            report.result(id)?.findings.contains { $0.title.localizedCaseInsensitiveContains(text) } ?? false
        }
        func fixes(_ id: CheckID) -> [String] {
            uniqued(problems(id).compactMap(\.fix)).prefix(4).map { "Correzione: \($0)" }
        }
        func severity(_ id: CheckID) -> Severity { report.result(id)?.severity ?? .info }
        func add(_ id: CheckID, priority: Int, title: String, why: String, steps: [String], effort: Effort) {
            items.append(Recommendation(check: id, priority: priority, title: title, why: why,
                                        steps: steps, effort: effort, gain: report.penalty(id)))
        }

        let provider = report.mx?.provider
        let dmarcPolicy = report.dmarc?.policy

        // --- Registrazione ---
        if !problems(.registration).isEmpty {
            add(.registration, priority: 1, title: "Metti al sicuro la registrazione del dominio",
                why: "Un dominio scaduto o sospeso spegne in un colpo solo sito, posta e servizi collegati.",
                steps: ["Accedi al pannello del registrar e attiva il rinnovo automatico.",
                        "Controlla che la carta di pagamento sia valida e che l'email di contatto del dominio sia letta da qualcuno.",
                        "Attiva il blocco del trasferimento (registrar lock)."] + fixes(.registration),
                effort: .quick)
        }

        // --- DNS ---
        if severity(.dns) >= .warning {
            add(.dns, priority: severity(.dns) == .error ? 1 : 2, title: "Rendi affidabili i nameserver",
                why: "Se il DNS non risponde, per il resto del mondo il dominio non esiste: niente sito, niente posta.",
                steps: ["Verifica che tutti i nameserver delegati rispondano come autoritativi.",
                        "Tieni almeno due nameserver su reti diverse."] + fixes(.dns),
                effort: .medium)
        } else if has(.dns, "DNSSEC non attivo") {
            add(.dns, priority: 4, title: "Valuta DNSSEC",
                why: "Protegge dalla falsificazione delle risposte DNS. Con molti registrar si attiva con un clic.",
                steps: ["Controlla se il tuo provider DNS supporta la firma automatica.",
                        "Attivala, poi pubblica il record DS presso il registrar (spesso è automatico)."],
                effort: .quick)
        }

        // --- MX ---
        if severity(.mx) >= .warning {
            add(.mx, priority: severity(.mx) == .error ? 1 : 2, title: "Sistema la ricezione della posta",
                why: "Problemi sugli MX significano posta persa o respinta.",
                steps: fixes(.mx).isEmpty ? ["Correggi i record MX segnalati nel controllo \"Server di posta\"."] : fixes(.mx),
                effort: .medium)
        }

        // --- SPF ---
        if has(.spf, "Record SPF assente") {
            add(.spf, priority: 1, title: "Pubblica un record SPF",
                why: "Senza SPF i grandi provider (Gmail, Microsoft, Yahoo) penalizzano o rifiutano la tua posta.",
                steps: ["Elenca TUTTI i servizi che spediscono a nome del dominio: server di posta, gestionale, newsletter, PEC, stampanti.",
                        "Pubblica un unico record TXT che li includa e termini con ~all (poi -all)."] + fixes(.spf),
                effort: .quick)
        } else if has(.spf, "Troppi lookup") {
            add(.spf, priority: 1, title: "Riduci i lookup dell'SPF sotto quota 10",
                why: "Oltre 10 lookup l'SPF va in errore per tutti: anche la posta legittima perde l'autenticazione.",
                steps: ["Rimuovi gli include di servizi che non usi più.",
                        "Sostituisci a e mx con gli indirizzi ip4/ip6 corrispondenti.",
                        "Se non basta, usa un servizio di SPF flattening."],
                effort: .medium)
        } else if severity(.spf) >= .warning {
            add(.spf, priority: 2, title: "Correggi il record SPF",
                why: "Un SPF impreciso fa fallire l'autenticazione o lascia spazio allo spoofing.",
                steps: fixes(.spf).isEmpty ? ["Applica le correzioni del controllo SPF."] : fixes(.spf),
                effort: .quick)
        }

        // --- DKIM ---
        if has(.dkim, "Nessun selettore") {
            var steps: [String]
            switch provider {
            case "Google Workspace"?:
                steps = ["Console di amministrazione Google › App › Google Workspace › Gmail › Autentica email.",
                         "Genera la chiave a 2048 bit, pubblica il TXT google._domainkey e premi \"Avvia autenticazione\"."]
            case "Microsoft 365"?, "Microsoft 365 / Outlook"?:
                steps = ["Portale Microsoft Defender › Criteri e regole › Criteri per le minacce › Autenticazione email › DKIM.",
                         "Pubblica i due CNAME selector1 e selector2 indicati, poi abilita la firma per il dominio."]
            default:
                steps = ["Nel pannello del provider di posta cerca \"DKIM\" o \"firma email\" e genera una chiave a 2048 bit.",
                         "Pubblica il record TXT <selettore>._domainkey indicato e attiva la firma."]
            }
            steps.append("Se DKIM è già attivo con un selettore insolito, analizza le intestazioni di un messaggio inviato (strumento \"Analizza intestazioni\"): Mercurius lo trova da solo.")
            add(.dkim, priority: 2, title: "Attiva la firma DKIM" + (provider.map { " su \($0)" } ?? ""),
                why: "DKIM è l'unico meccanismo che sopravvive agli inoltri, ed è la base per portare DMARC in enforcement.",
                steps: steps, effort: .quick)
        } else if severity(.dkim) >= .warning {
            add(.dkim, priority: 2, title: "Rafforza le chiavi DKIM",
                why: "Chiavi corte o in modalità test riducono la fiducia dei destinatari.",
                steps: fixes(.dkim).isEmpty ? ["Ruota le chiavi a 2048 bit."] : fixes(.dkim),
                effort: .medium)
        }

        // --- DMARC ---
        if has(.dmarc, "Record DMARC assente") {
            add(.dmarc, priority: 1, title: "Pubblica DMARC in modalità monitoraggio",
                why: "Gmail e Yahoo lo richiedono a chi spedisce in volume, e senza DMARC chiunque può falsificare il tuo mittente.",
                steps: ["Pubblica il record con p=none e un indirizzo rua per ricevere i report."] + fixes(.dmarc)
                    + ["Dopo una o due settimane apri i report con lo strumento \"Report DMARC\" di Mercurius."],
                effort: .quick)
        } else if dmarcPolicy == "none" {
            add(.dmarc, priority: 2, title: "Porta DMARC da none a reject, un passo alla volta",
                why: "Con p=none i messaggi falsificati vengono comunque consegnati: oggi DMARC osserva, ma non protegge.",
                steps: ["Settimane 1–2: raccogli i report (rua) e aprili con lo strumento \"Report DMARC\".",
                        "Autorizza in SPF e DKIM ogni fonte legittima che risulta non autenticata.",
                        "Quando oltre il 98% della posta supera DMARC: p=quarantine.",
                        "Dopo altre 2–4 settimane senza sorprese: p=reject, e aggiungi np=reject."],
                effort: .long)
        } else if dmarcPolicy == "quarantine" {
            add(.dmarc, priority: 3, title: "Completa il percorso: passa a p=reject",
                why: "Con reject i messaggi falsificati non arrivano nemmeno nello spam del destinatario.",
                steps: ["Controlla gli ultimi report: nessuna fonte legittima deve fallire.",
                        "Imposta p=reject (e np=reject per i sottodomini inesistenti)."],
                effort: .quick)
        } else if severity(.dmarc) >= .warning {
            add(.dmarc, priority: 2, title: "Rifinisci il record DMARC",
                why: "Alcuni tag sono incompleti o obsoleti (RFC 9989).",
                steps: fixes(.dmarc).isEmpty ? ["Applica le correzioni del controllo DMARC."] : fixes(.dmarc),
                effort: .quick)
        }

        // --- Blacklist ---
        if severity(.blacklist) == .error {
            add(.blacklist, priority: 1, title: "Esci dalle blacklist",
                why: "Finché un IP è in lista, molti server rifiutano o mettono nello spam la tua posta.",
                steps: ["Trova la causa prima di chiedere la rimozione: account con password rubata, open relay, form web abusati, PC infetti.",
                        "Cambia le password delle caselle coinvolte e attiva l'autenticazione a due fattori.",
                        "Richiedi la rimozione (delisting) sul sito di ciascuna lista."],
                effort: .medium)
        }

        // --- Certificati ---
        if severity(.certificates) >= .warning {
            add(.certificates, priority: severity(.certificates) == .error ? 1 : 2, title: "Sistema i certificati TLS",
                why: "Certificati scaduti o non validi bloccano il sito e indeboliscono la consegna cifrata della posta.",
                steps: ["Verifica il rinnovo automatico (ACME/Let's Encrypt) su sito, server di posta, NAS e firewall."] + fixes(.certificates),
                effort: .medium)
        }

        // --- Trasporto (MTA-STS / TLS-RPT) ---
        if severity(.transport) >= .warning {
            add(.transport, priority: severity(.transport) == .error ? 1 : 3, title: "Correggi MTA-STS e TLS-RPT",
                why: "Una policy MTA-STS sbagliata in enforce può far perdere posta senza alcun avviso.",
                steps: fixes(.transport).isEmpty ? ["Applica le correzioni del controllo MTA-STS."] : fixes(.transport),
                effort: .medium)
        } else if has(.transport, "MTA-STS non configurato"), dmarcPolicy == "quarantine" || dmarcPolicy == "reject" {
            add(.transport, priority: 3, title: "Cifra la posta in arrivo con MTA-STS",
                why: "Impedisce agli attaccanti di forzare la consegna in chiaro verso i tuoi MX.",
                steps: ["Pubblica TLS-RPT per ricevere i report sui problemi TLS.",
                        "Pubblica MTA-STS in mode: testing, leggi i report per due settimane, poi passa a enforce."],
                effort: .medium)
        }

        // --- BIMI (solo quando le fondamenta sono solide) ---
        if report.dmarc?.isEnforced == true, has(.bimi, "BIMI non configurato") {
            add(.bimi, priority: 4, title: "Mostra il logo aziendale con BIMI",
                why: "Con DMARC già in enforcement sei a un passo: il logo accanto ai messaggi aumenta fiducia e riconoscibilità.",
                steps: ["Prepara il logo in formato SVG Tiny PS.",
                        "Per Gmail e Apple Mail serve un certificato di marchio (VMC o CMC).",
                        "Pubblica default._bimi con v=BIMI1; l=<url logo>; a=<url certificato>."],
                effort: .long)
        } else if severity(.bimi) == .error {
            add(.bimi, priority: 3, title: "Il record BIMI non può funzionare",
                why: "BIMI richiede DMARC in quarantine o reject.", steps: fixes(.bimi), effort: .quick)
        }

        let sorted = items.sorted {
            ($0.priority, -$0.gain, $0.effort) < ($1.priority, -$1.gain, $1.effort)
        }
        let (headline, message) = verdict(report, recommendations: sorted)
        return Advice(headline: headline, message: message, recommendations: sorted)
    }

    static func verdict(_ report: DomainReport, recommendations: [Recommendation]) -> (String, String) {
        let urgent = recommendations.filter { $0.priority == 1 }.count
        let score = report.score
        switch report.grade {
        case "A":
            return ("Ottimo lavoro: \(report.domain) è in ordine",
                    recommendations.isEmpty
                        ? "Configurazione da manuale. Per restarci: leggi ogni tanto i report DMARC e tieni d'occhio le scadenze di dominio e certificati."
                        : "Restano solo rifiniture: con i suggerimenti qui sotto arrivi a \(Advice(headline: "", message: "", recommendations: recommendations).potentialScore(from: score)) punti.")
        case "B":
            return ("Buona base, mancano le rifiniture",
                    "La posta funziona, ma qualche dettaglio può costare consegne nello spam o lasciare spazio allo spoofing.")
        case "C":
            return ("Discreto, con lacune che si fanno sentire",
                    "Alcuni controlli importanti non sono a posto: è facile che parte della posta finisca nello spam.")
        case "D":
            return ("Insufficiente: posta a rischio",
                    "Ci sono problemi che oggi penalizzano la consegna e permettono di falsificare il mittente. Parti dagli interventi urgenti.")
        default:
            return ("Situazione critica: intervieni subito",
                    urgent > 0
                        ? "\(urgent) interventi urgenti: affrontali nell'ordine indicato, i primi sono quelli che fermano i danni."
                        : "Molti controlli falliscono: segui il piano nell'ordine indicato.")
        }
    }
}
