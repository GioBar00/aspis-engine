// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

#if os(macOS)
public import Foundation
import WebKit

/// Has the real WebKit compile rules, as Safari does with those of a content blocker.
@MainActor
public enum RuleListCompiler {
    public struct NoRuleList: Error {}

    /// Throws WebKit's error if it does not take them.
    public static func compile(_ json: Data) async throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        guard let store = WKContentRuleListStore(url: folder) else { throw NoRuleList() }
        let list = try await store.compileContentRuleList(forIdentifier: "rules", encodedContentRuleList: String(decoding: json, as: UTF8.self))
        if list == nil { throw NoRuleList() }
    }
}
#endif
