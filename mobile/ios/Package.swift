// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "SealProof",
    platforms: [
        .iOS(.v17)
    ],
    products: [
        .library(name: "SealProofCore", targets: ["SealProof"])
    ],
    targets: [
        .target(
            name: "SealProof",
            path: "SealProof",
            exclude: ["Info.plist"]
        )
    ]
)
