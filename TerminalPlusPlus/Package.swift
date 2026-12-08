// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "TerminalPlusPlus",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "TerminalPlusPlus", targets: ["TerminalPlusPlus"])
    ],
    dependencies: [
        // Motore del terminale: maturo, open source (MIT). Stessa versione usata da ForensicsToolbox.
        .package(url: "https://github.com/migueldeicaza/SwiftTerm", exact: "1.20.0")
    ],
    targets: [
        // Logica pura (nessun AppKit): lexer dell'evidenziazione, Telnet, config SSH, profili, log...
        .target(name: "TPPCore"),
        .executableTarget(
            name: "TerminalPlusPlus",
            dependencies: [
                "TPPCore",
                .product(name: "SwiftTerm", package: "SwiftTerm")
            ]
        ),
        .testTarget(name: "TPPCoreTests", dependencies: ["TPPCore"])
    ]
)
