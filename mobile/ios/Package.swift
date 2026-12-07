// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "IAOGPTEdge",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "IAOGPTEdge", targets: ["IAOGPTEdge"])],
    targets: [
        .binaryTarget(
            name: "iaogpt_mobile_edge_coreFFI",
            path: "Frameworks/iaogpt_mobile_edge_coreFFI.xcframework"
        ),
        .target(
            name: "IAOGPTEdge",
            dependencies: ["iaogpt_mobile_edge_coreFFI"],
            linkerSettings: [
                .linkedFramework("Security")
            ]
        ),
        .testTarget(name: "IAOGPTEdgeTests", dependencies: ["IAOGPTEdge"])
    ]
)
