# UsefulMacApps

A small collection of **native macOS apps** that rebuild, from scratch, the Windows tools a sysadmin
reaches for every day.

## Why this exists

Moving to a Mac usually means losing a handful of small Windows utilities that have no real macOS
equivalent: a LAN scanner like Advanced IP Scanner, a terminal that speaks PuTTY's/MobaXterm's
protocols, Notepad++, a toolbox of forensic utilities. The usual workarounds are a Windows VM,
Wine, or a web service that wants your clients' domains.

This repository is the result of rebuilding those tools **natively**: Swift, SwiftUI and AppKit,
no Electron, no VM, no account, no telemetry. They follow the current macOS look (Liquid Glass on
macOS 26, with a graceful fallback on older systems) and keep your data on your Mac.

## The apps

| App | Replaces (on Windows) | What it does |
|---|---|---|
| [**netScanner**](netScanner/) | Advanced IP Scanner | LAN scanner: hosts, MAC/vendor, open ports and services, quick actions (SSH, SMB, HTTP, RDP…). |
| [**Mercurius**](Mercurius/) | MxToolbox-style checkers, `nslookup` GUIs | DNS, mail (SPF, DKIM, DMARC, MX) and TLS certificate diagnostics, WHOIS, with a tailored action plan. |
| [**ForensicsToolbox**](ForensicsToolbox/) | Windows forensic/security toolkits | 130+ cybersecurity and digital forensics tools run as isolated modules (sandboxed "mini containers"), organised in cases and sessions. |
| [**Terminal++**](TerminalPlusPlus/) | PuTTY, MobaXterm, SecureCRT | Terminal with built-in syntax highlighting of what you type, and local shell, SSH, Mosh, Telnet, serial, raw TCP and TLS. Tabs, split panes (up to 6), host book, timestamped logs, broadcast input. |
| [**noteKit++**](noteKit/) | Notepad++ | Text and source code editor. Shipped here as a prebuilt universal app (arm64 + x86_64). |

Each folder has its own README (in Italian) with features, requirements and details.

## Building

Every app except noteKit++ is a Swift Package with a `build-app.sh` script that compiles a release
build and assembles a proper `.app` bundle (icon included).

Requirements: macOS 13 or later, and Xcode or the Command Line Tools (Swift 5.9+; ForensicsToolbox
needs Swift 6). With Xcode 26 you get the Liquid Glass look and the new `.icon` app icons; older
toolchains still build the apps with the classic look.

```bash
cd netScanner
./build-app.sh            # builds dist/netScanner.app
./build-app.sh --install  # also copies the app into /Applications
```

- `./build-app.sh --test` runs the unit tests first (Mercurius and Terminal++; needs full Xcode for XCTest).
- `UNIVERSAL=1 ./build-app.sh` builds an arm64 + x86_64 binary (netScanner, ForensicsToolbox, Terminal++; needs full Xcode).

The apps are not signed with a Developer ID. On first launch, right-click the app and choose
**Open**, or run `xattr -dr com.apple.quarantine /path/to/App.app`.

noteKit++: unzip `noteKit/noteKit++-universal.zip` and move `noteKit++.app` to `/Applications`.

## Status

These are working tools built for real daily use, but they are young. Each app's README lists what
has been tested on a real Mac and what has not yet been exercised in the field (for example,
Terminal++'s serial and Telnet sessions). Issues and pull requests are welcome.

## Notes

- No CI: there is deliberately no GitHub Actions workflow. Build locally with the scripts above.
- Third-party code: Terminal++ and ForensicsToolbox use
  [SwiftTerm](https://github.com/migueldeicaza/SwiftTerm) (MIT) through Swift Package Manager.
  The tools that ForensicsToolbox runs are installed on demand from their own sources and keep
  their own licenses.
