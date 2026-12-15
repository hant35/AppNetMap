// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "AppNetMap",
    platforms: [.macOS(.v14)],
    targets: [
        .systemLibrary(name: "CPcap", path: "Sources/CPcap"),
        .target(name: "AppNetMapCore", dependencies: ["CPcap"], linkerSettings: [.linkedLibrary("sqlite3")]),
        .executableTarget(name: "AppNetMap", dependencies: ["AppNetMapCore"]),
        .testTarget(name: "AppNetMapCoreTests", dependencies: ["AppNetMapCore", "CPcap"]),
    ]
)
