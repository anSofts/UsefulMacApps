// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "ForensicsToolbox",
    platforms: [.macOS(.v13)],
    products: [
        .executable(name: "ForensicsToolbox", targets: ["ForensicsToolbox"])
    ],
    dependencies: [
        // Terminale integrato, maturo e open source (MIT). v1.20.0 = ultima compatibile con Swift 6.0.
        .package(url: "https://github.com/migueldeicaza/SwiftTerm", exact: "1.20.0")
    ],
    targets: [
        .executableTarget(
            name: "ForensicsToolbox",
            dependencies: [.product(name: "SwiftTerm", package: "SwiftTerm")]
        )
    ]
)
