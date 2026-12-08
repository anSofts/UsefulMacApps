import SwiftUI

// Liquid Glass (macOS 26 "Tahoe") con ripiego automatico.
//
// - `#if compiler(>=6.2)`: le API esistono solo con l'SDK di Xcode 26 (Swift 6.2). Con strumenti più vecchi
//   il codice compila comunque, usando il ramo classico.
// - `#available(macOS 26.0, *)`: l'app gira anche su macOS 13–15, dove usa i materiali tradizionali.
// - Linea guida Apple: il vetro va sui controlli e sulla navigazione, non sul contenuto da leggere,
//   e non si sovrappone vetro a vetro.

extension View {
    /// Pannello in vetro (schede, badge grandi, zone di trascinamento).
    @ViewBuilder
    func glassPanel(cornerRadius: CGFloat = 16, tint: Color? = nil) -> some View {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            self.glassEffect(liquidGlass(tint), in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
        } else {
            self.legacyPanel(cornerRadius: cornerRadius, tint: tint)
        }
        #else
        self.legacyPanel(cornerRadius: cornerRadius, tint: tint)
        #endif
    }

    /// Capsula in vetro per etichette e "chip".
    @ViewBuilder
    func glassCapsule(tint: Color? = nil) -> some View {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            self.glassEffect(liquidGlass(tint), in: Capsule())
        } else {
            self.background((tint ?? Color.secondary).opacity(0.15), in: Capsule())
        }
        #else
        self.background((tint ?? Color.secondary).opacity(0.15), in: Capsule())
        #endif
    }

    /// Pulsante in vetro; `prominent` per l'azione principale della schermata.
    @ViewBuilder
    func glassButton(prominent: Bool = false) -> some View {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            if prominent {
                self.buttonStyle(.glassProminent)
            } else {
                self.buttonStyle(.glass)
            }
        } else {
            self.legacyButton(prominent: prominent)
        }
        #else
        self.legacyButton(prominent: prominent)
        #endif
    }

    // MARK: Ripieghi per macOS 13–15

    fileprivate func legacyPanel(cornerRadius: CGFloat, tint: Color?) -> some View {
        self
            .background((tint ?? Color.clear).opacity(0.10), in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.08)))
    }

    @ViewBuilder
    fileprivate func legacyButton(prominent: Bool) -> some View {
        if prominent {
            self.buttonStyle(.borderedProminent)
        } else {
            self.buttonStyle(.bordered)
        }
    }
}

#if compiler(>=6.2)
/// Materiale di vetro, eventualmente colorato (con moderazione: il colore va solo dove comunica uno stato).
@available(macOS 26.0, *)
private func liquidGlass(_ tint: Color?) -> Glass {
    guard let tint else { return Glass.regular }
    return Glass.regular.tint(tint.opacity(0.35))
}
#endif

/// Raggruppa più elementi in vetro: su macOS 26 vengono resi insieme e si fondono quando sono vicini.
struct GlassGroup<Content: View>: View {
    var spacing: CGFloat = 12
    @ViewBuilder var content: () -> Content

    var body: some View {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            GlassEffectContainer(spacing: spacing) { content() }
        } else {
            content()
        }
        #else
        content()
        #endif
    }
}
