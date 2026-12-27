// swift-tools-version: 6.1
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let crypto: Target.Dependency = .product(name: "Crypto", package: "swift-crypto")
let vapor: TargetDependencyCondition? = .when(traits: ["Vapor"])
let hummingbird: TargetDependencyCondition? = .when(traits: ["Hummingbird"])

let package = Package(
    name: "swift-webhooks",
    platforms: [
        // The floor of Hummingbird 2. Linux is unaffected by this declaration.
        .macOS(.v14),
        .iOS(.v17),
        .tvOS(.v17),
        .visionOS(.v1),
    ],
    products: [
        .library(name: "Webhooks", targets: ["Webhooks"]),
        .library(name: "WebhooksStripe", targets: ["WebhooksStripe"]),
        .library(name: "WebhooksGitHub", targets: ["WebhooksGitHub"]),
        .library(name: "WebhooksShopify", targets: ["WebhooksShopify"]),
        .library(name: "WebhooksSlack", targets: ["WebhooksSlack"]),
        .library(name: "WebhooksTesting", targets: ["WebhooksTesting"]),
        .library(name: "WebhooksVapor", targets: ["WebhooksVapor"]),
        .library(name: "WebhooksHummingbird", targets: ["WebhooksHummingbird"]),
    ],
    // Off by default, so that nobody downloads a framework they do not use.
    traits: [
        .trait(name: "Vapor", description: "Enables the WebhooksVapor product"),
        .trait(name: "Hummingbird", description: "Enables the WebhooksHummingbird product"),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"6.0.0"),
        .package(url: "https://github.com/apple/swift-http-types.git", from: "1.3.0"),
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.81.0"),
        .package(url: "https://github.com/hummingbird-project/hummingbird.git", from: "2.2.0"),
        .package(url: "https://github.com/vapor/vapor.git", from: "4.115.0"),
    ],
    targets: [
        .target(name: "Webhooks", dependencies: [crypto]),
        .target(name: "WebhooksStripe", dependencies: ["Webhooks"]),
        .target(name: "WebhooksGitHub", dependencies: ["Webhooks"]),
        .target(name: "WebhooksShopify", dependencies: ["Webhooks"]),
        .target(name: "WebhooksSlack", dependencies: ["Webhooks"]),
        .target(name: "WebhooksTesting", dependencies: ["Webhooks", crypto]),
        .target(
            name: "WebhooksVapor",
            dependencies: [
                "Webhooks",
                .product(name: "NIOFoundationCompat", package: "swift-nio", condition: vapor),
                .product(name: "Vapor", package: "vapor", condition: vapor),
            ]
        ),
        .target(
            name: "WebhooksHummingbird",
            dependencies: [
                "Webhooks",
                .product(name: "HTTPTypes", package: "swift-http-types", condition: hummingbird),
                .product(name: "Hummingbird", package: "hummingbird", condition: hummingbird),
                .product(name: "NIOFoundationCompat", package: "swift-nio", condition: hummingbird),
            ]
        ),
        // Needs the `Hummingbird` trait to do anything.
        .executableTarget(
            name: "WebhooksDemo",
            dependencies: [
                "WebhooksStripe", "WebhooksGitHub", "WebhooksShopify", "WebhooksSlack", "WebhooksHummingbird",
                .product(name: "Hummingbird", package: "hummingbird", condition: hummingbird),
            ],
            path: "Demo/WebhooksDemo"
        ),
        .testTarget(name: "WebhooksTests", dependencies: ["Webhooks"]),
        .testTarget(
            name: "WebhooksProvidersTests",
            dependencies: ["WebhooksStripe", "WebhooksGitHub", "WebhooksShopify", "WebhooksSlack", crypto]
        ),
        .testTarget(
            name: "WebhooksTestingTests",
            dependencies: ["WebhooksStripe", "WebhooksGitHub", "WebhooksShopify", "WebhooksSlack", "WebhooksTesting"]
        ),
        .testTarget(
            name: "WebhooksVaporTests",
            dependencies: ["WebhooksVapor", .product(name: "VaporTesting", package: "vapor", condition: vapor)]
        ),
        .testTarget(
            name: "WebhooksHummingbirdTests",
            dependencies: [
                "WebhooksHummingbird",
                .product(name: "HummingbirdTesting", package: "hummingbird", condition: hummingbird),
            ]
        ),
    ],
    swiftLanguageModes: [.v6]
)
