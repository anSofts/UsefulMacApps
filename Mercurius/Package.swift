// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "Mercurius",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "Mercurius", targets: ["Mercurius"])
    ],
    targets: [
        // Motore di analisi: DNS, SPF, DMARC, DKIM, MTA-STS, BIMI, certificati, blacklist.
        .target(name: "MercuriusCore"),
        // App SwiftUI nativa.
        .executableTarget(name: "Mercurius", dependencies: ["MercuriusCore"]),
        .testTarget(name: "MercuriusCoreTests", dependencies: ["MercuriusCore"])
    ]
)
