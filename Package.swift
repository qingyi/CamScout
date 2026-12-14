// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "CamScout",
    platforms: [.macOS(.v14)],
    products: [
        .executable(name: "CamScout", targets: ["CamScout"]),
        .executable(name: "camscout-cli", targets: ["camscout-cli"]),
    ],
    targets: [
        .target(name: "CamKit"),
        .executableTarget(name: "CamScout", dependencies: ["CamKit"]),
        .executableTarget(name: "camscout-cli", dependencies: ["CamKit"]),
    ],
    swiftLanguageModes: [.v5]
)
