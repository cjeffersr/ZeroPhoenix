// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ZeroPhoenix",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "ZeroPhoenixGUI", targets: ["ZeroPhoenixGUI"])
    ],
    targets: [
        .executableTarget(
            name: "ZeroPhoenixGUI",
            path: ".",
            exclude: [
                "zerophoenix.cpp",
                "zerophoenix",
                "ZeroPhoenix.app",
                "arch-linux",
                "code export",
                "export",
                "build_gui_macos.sh",
                "generate_catalog.py",
                "devicectl_helper.sh",
                "ios_misagent_helper.sh",
                "permission_helper.sh",
                "CMakeLists.txt",
                "README.md",
                ".venv"
            ],
            sources: ["ZeroPhoenixGUI.swift"],
            resources: [
                .copy("resources/zpx_actions_catalog.json"),
                .copy("resources/zpx_combos.json")
            ]
        )
    ]
)
