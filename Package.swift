// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "ArkWardenCryptoCore",
    platforms: [
        .iOS(.v18)
    ],
    products: [
        .library(
            name: "ArkWardenCryptoCore",
            targets: ["ArkWardenCryptoCore"]
        )
    ],
    targets: [
        .target(
            name: "ArkWardenCryptoCore",
            swiftSettings: [
                .enableUpcomingFeature("MemberImportVisibility")
            ]
        )
    ],
    swiftLanguageModes: [.v5]
)
