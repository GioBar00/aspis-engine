// swift-tools-version: 6.2
// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import PackageDescription

let package = Package(
    name: "AspisEngine",
    platforms: [
        .iOS(.v18),
        .macOS(.v15),
        .visionOS(.v2)
    ],
    products: [
        .library(name: "AspisEngine", targets: ["AspisEngine"]),
        .library(name: "AspisRuleSlots", targets: ["AspisRuleSlots"]),
        .library(name: "AspisPageScriptlets", targets: ["AspisPageScriptlets"]),
        .library(name: "AspisWebKitTesting", targets: ["AspisWebKitTesting"])
    ],
    targets: [
        // The five groups of rules, each for a content blocker of its own. Apart from the engine, because the blockers know them and have to stay small.
        .target(name: "AspisRuleSlots"),
        // Filter lists go in as text, rules for Safari and for the web extension come out. It loads, stores and shows nothing.
        .target(name: "AspisEngine", dependencies: ["AspisRuleSlots"]),
        // The JavaScript that runs the scriptlets in a page. Only for the tool that puts it into a web extension: no app needs to link it.
        .target(name: "AspisPageScriptlets", resources: [.copy("page-scriptlets.js")]),
        // Helpers for tests that load pages or compile rules in the real WebKit.
        .target(name: "AspisWebKitTesting"),
        .testTarget(name: "AspisEngineTests", dependencies: ["AspisEngine", "AspisWebKitTesting"], exclude: ["CompiledRules.txt"]),
        .testTarget(name: "ScriptletTests", dependencies: ["AspisEngine", "AspisPageScriptlets", "AspisWebKitTesting"])
    ]
)

// Rules of coming Swift versions, and a mark (`unsafe`) on each line where memory safety is up to us.
for target in package.targets {
    target.swiftSettings = [
        .strictMemorySafety(),
        .enableUpcomingFeature("ExistentialAny"),
        .enableUpcomingFeature("InferIsolatedConformances"),
        .enableUpcomingFeature("InternalImportsByDefault"),
        .enableUpcomingFeature("MemberImportVisibility"),
        .enableUpcomingFeature("NonisolatedNonsendingByDefault")
    ]
}
