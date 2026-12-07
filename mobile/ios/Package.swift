// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "IAOGPTEdge",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "IAOGPTEdge", targets: ["IAOGPTEdge"])],
    targets: [
        .target(name: "IAOGPTEdge"),
        .testTarget(name: "IAOGPTEdgeTests", dependencies: ["IAOGPTEdge"])
    ]
)
