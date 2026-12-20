// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "VPNSwitchboard",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(
            name: "VPNSwitchboard",
            path: "Sources/VPNSwitchboard"
        ),
    ]
)
