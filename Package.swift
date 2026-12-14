// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "FlussoVault",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "VaultCore"),
        .executableTarget(name: "Vault", dependencies: ["VaultCore"]),
        .testTarget(name: "VaultCoreTests", dependencies: ["VaultCore"])
    ]
)
