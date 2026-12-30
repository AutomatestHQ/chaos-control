// swift-tools-version: 6.0
// SPDX-License-Identifier: Apache-2.0
// Chaos Control iOS 17+ xtool + SwiftPM package.

import PackageDescription

let package = Package(
    name: "ChaosControlApp",
    platforms: [
        .iOS(.v17),
        .macOS(.v14),
    ],
    products: [
        // Automatic library product required by xtool (`product: ChaosControlApp` in xtool.yml).
        .library(
            name: "ChaosControlApp",
            targets: ["ChaosControlApp"]
        ),
        .library(
            name: "ChaosControlCore",
            targets: ["ChaosControlCore"]
        ),
    ],
    targets: [
        .target(
            name: "ChaosControlCore",
            path: "Sources/ChaosControlCore"
        ),
        .target(
            name: "ChaosControlApp",
            dependencies: ["ChaosControlCore"],
            path: "Sources/ChaosControlApp"
        ),
        .testTarget(
            name: "ChaosControlCoreTests",
            dependencies: ["ChaosControlCore"],
            path: "Tests/ChaosControlCoreTests"
        ),
    ]
)
