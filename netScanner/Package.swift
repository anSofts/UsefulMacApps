// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "netScanner",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "netScanner", targets: ["netScanner"])
    ],
    targets: [
        // Logica di rete pura (Foundation + Darwin), senza UI: testabile da sola.
        .target(name: "NetScannerCore"),
        // App SwiftUI.
        .executableTarget(name: "netScanner", dependencies: ["NetScannerCore"]),
        .testTarget(name: "NetScannerCoreTests", dependencies: ["NetScannerCore"])
    ]
)
