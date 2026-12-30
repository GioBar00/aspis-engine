// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import AspisEngine
import Foundation

/// Lines of lists from `CompiledRules.txt`, and what becomes of them alone.
struct CompiledExample: Sendable {
    static let file = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "CompiledRules.txt")

    static func all() throws -> [CompiledExample] {
        try String(contentsOf: file, encoding: .utf8).components(separatedBy: "\n\n").dropFirst().map(CompiledExample.init)
    }

    let input: [String]
    /// As the file has it.
    let output: [String]

    private init(_ text: String) {
        let lines = text.split(separator: "\n").map(String.init)
        input = lines.filter { $0.hasPrefix("#") || $0.hasPrefix(">") }
        output = lines.filter { !$0.hasPrefix("#") && !$0.hasPrefix(">") }
    }

    /// What follows a comment that is meant for the tests.
    private func setting(_ name: String) -> String? {
        let start = "> ! \(name)"
        return input.first { $0.hasPrefix(start) }.map { String($0.dropFirst(start.count)) }
    }

    var lists: [ParsedFilterList] {
        let parser = FilterParser(environment: .safari(isMobile: setting("phone") != nil))
        let slots: [String: ContentBlockerSlot] = [
            "privacy-list": .privacy, "ublock-badware": .security, "ublock-unbreak": .custom, ParsedFilterList.ownRulesID: .custom
        ]
        // The first is one of those that may use trusted scriptlets.
        var texts: [(id: String, lines: [String])] = [("ublock-filters", [])]
        for line in input where line.hasPrefix("> ") {
            if line.hasPrefix("> ! list: ") {
                texts.append((String(line.dropFirst("> ! list: ".count)), []))
            } else {
                texts[texts.count - 1].lines.append(String(line.dropFirst(2)))
            }
        }
        return texts.map { parser.parse($0.lines.joined(separator: "\n"), listID: $0.id, slot: slots[$0.id] ?? .ads) }
    }

    func compiled() throws -> [String] {
        let lists = lists
        let paused = setting("paused: ")?.components(separatedBy: ", ") ?? []
        let safari = SafariRuleCompiler(knowsFrames: true).compile(parsedLists: lists, paused: .everywhere(paused))
        var lines: [String] = []
        for slot in ContentBlockerSlot.allCases {
            guard let payload = safari.payloads[slot], !payload.isSentinelOnly else { continue }
            lines += try Self.texts(of: JSONSerialization.jsonObject(with: payload.jsonData), after: slot.rawValue)
        }
        lines += safari.dnsDomains.sorted().map { "dns blocks \($0)" } + safari.dnsAllowedDomains.sorted().map { "dns allows \($0)" }

        let bundle = WebExtensionCompiler().compile(
            parsedLists: lists, allowlistedDomains: paused, enableBaselineTrackingCleanup: setting("with built-in link rules") != nil
        )
        let parts = try JSONSerialization.jsonObject(with: JSONEncoder().encode(bundle)) as? [String: Any] ?? [:]
        for (name, part) in parts.sorted(by: { $0.key < $1.key }) {
            if let websites = part as? [String: Any] {
                for (website, rules) in websites.sorted(by: { $0.key < $1.key }) { lines += try Self.texts(of: rules, after: "\(name) \(website)") }
            } else {
                lines += try Self.texts(of: part, after: name)
            }
        }
        if bundle.unsupportedScriptletCount > 0 { lines.append("left out scriptlets \(bundle.unsupportedScriptletCount)") }
        return lines + safari.report.skippedRuleCounts.map { "left out \($0.key.rawValue) \($0.value)" }.sorted()
    }

    /// One line for each rule. The endings of a name (`name.*`) are too many to read.
    private static func texts(of rules: Any, after start: String) throws -> [String] {
        func shortened(_ value: Any) -> Any {
            switch value {
            case let object as [String: Any]: object.mapValues(shortened)
            case let names as [String] where names.count > 12: Array(names.prefix(3)) + ["and \(names.count - 3) more"]
            case let array as [Any]: array.map(shortened)
            default: value
            }
        }
        return try (rules as? [Any] ?? []).map { rule in
            let json = try JSONSerialization.data(withJSONObject: shortened(rule), options: [.sortedKeys, .withoutEscapingSlashes])
            return "\(start) \(String(decoding: json, as: UTF8.self))"
        }
    }
}

extension [ContentBlockerSlot: [String]] {
    /// Websites on which no blocker does anything.
    static func everywhere(_ websites: [String]) -> Self {
        Dictionary(uniqueKeysWithValues: ContentBlockerSlot.allCases.map { ($0, websites) })
    }
}
