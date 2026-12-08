import Foundation

/// L'evidenziazione "inline" per la shell locale: Terminal++ avvia zsh con una ZDOTDIR propria
/// che carica PRIMA i tuoi file di configurazione e poi aggiunge i plugin di evidenziazione.
/// Il tuo ~/.zshrc non viene toccato né copiato. Se zsh-syntax-highlighting è già caricato da te,
/// non viene ricaricato e i tuoi stili restano.
public enum ZshIntegration {
    public static let highlightPluginPaths = [
        "/opt/homebrew/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh",
        "/usr/local/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh"
    ]
    public static let suggestionPluginPaths = [
        "/opt/homebrew/share/zsh-autosuggestions/zsh-autosuggestions.zsh",
        "/usr/local/share/zsh-autosuggestions/zsh-autosuggestions.zsh"
    ]

    /// Gli stili sono scritti con i nomi dei colori ANSI: seguono il tema scelto in Terminal++.
    public static let styles: [(String, String)] = [
        ("arg0", "fg=green,bold"),
        ("command", "fg=green,bold"),
        ("builtin", "fg=green"),
        ("function", "fg=green"),
        ("alias", "fg=green,underline"),
        ("precommand", "fg=green,underline"),
        ("reserved-word", "fg=magenta,bold"),
        ("commandseparator", "fg=white"),
        ("unknown-token", "fg=red,bold"),
        ("single-hyphen-option", "fg=yellow"),
        ("double-hyphen-option", "fg=yellow"),
        ("path", "fg=cyan,underline"),
        ("globbing", "fg=blue"),
        ("assign", "fg=blue"),
        ("redirection", "fg=blue,bold"),
        ("single-quoted-argument", "fg=magenta"),
        ("double-quoted-argument", "fg=magenta"),
        ("dollar-quoted-argument", "fg=magenta"),
        ("back-quoted-argument", "fg=magenta"),
        ("comment", "fg=8")
    ]

    public static func isHighlightInstalled(fileExists: (String) -> Bool) -> Bool {
        highlightPluginPaths.contains(where: fileExists)
    }

    /// I quattro file di avvio di zsh, nome → contenuto.
    public static func files() -> [String: String] {
        let helper = """
        # Terminal++ — integrazione di zsh (file generato: viene riscritto a ogni avvio).
        _tpp_src() {
          local _tpp_saved="$ZDOTDIR"
          ZDOTDIR="${TPP_USER_ZDOTDIR:-$HOME}"
          [[ -r "$ZDOTDIR/$1" ]] && source "$ZDOTDIR/$1"
          ZDOTDIR="$_tpp_saved"
        }
        """
        let styleLines = styles.map { "  ZSH_HIGHLIGHT_STYLES[\($0.0)]='\($0.1)'" }.joined(separator: "\n")
        let highlightList = highlightPluginPaths.map { "\"\($0)\"" }.joined(separator: " ")
        let suggestList = suggestionPluginPaths.map { "\"\($0)\"" }.joined(separator: " ")

        let zshrc = """
        # Terminal++ — integrazione di zsh (file generato)
        _tpp_src .zshrc
        if [[ -o interactive && -z "$TPP_NO_HIGHLIGHT" ]]; then
          if (( ! ${+functions[_zsh_autosuggest_start]} )); then
            ZSH_AUTOSUGGEST_HIGHLIGHT_STYLE='fg=244'
            for _tpp_f in \(suggestList); do
              [[ -r "$_tpp_f" ]] && { source "$_tpp_f"; break }
            done
          fi
          if (( ! ${+functions[_zsh_highlight]} )); then
            typeset -gA ZSH_HIGHLIGHT_STYLES
        \(styleLines)
            for _tpp_f in \(highlightList); do
              [[ -r "$_tpp_f" ]] && { source "$_tpp_f"; break }
            done
          fi
          unset _tpp_f
        fi
        """

        return [
            ".zshenv": helper + "\n_tpp_src .zshenv\n",
            ".zprofile": "_tpp_src .zprofile\n",
            ".zshrc": zshrc + "\n",
            ".zlogin": "_tpp_src .zlogin\n"
        ]
    }
}
