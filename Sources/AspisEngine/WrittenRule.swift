// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// A rule as Safari reads it, written by the core that made it. From then on it is only compared, counted and joined with others.
struct WrittenRule: Hashable, Sendable {
    let json: String
    /// Rules go into sets several times, and the text is long.
    private let hash: Int

    init(_ rule: SafariContentBlockerRule) {
        var writer = JSONWriter()
        self.init(rule, with: &writer)
    }

    /// With a writer that serves for many rules, whose memory is then used again.
    init(_ rule: SafariContentBlockerRule, with writer: inout JSONWriter) {
        writer.clear()
        rule.write(to: &writer)
        json = writer.text
        hash = json.hashValue
    }

    /// How many bytes it takes in the file of a blocker, with the comma after it.
    var byteCount: Int { json.utf8.count + 1 }

    static func == (one: Self, other: Self) -> Bool { one.hash == other.hash && one.json == other.json }
    func hash(into hasher: inout Hasher) { hasher.combine(hash) }
}

/// Values in the order they were added, without repeats.
struct Unique<Element: Hashable & Sendable>: Sendable {
    private(set) var elements: [Element] = []
    private var seen: Set<Element> = []

    /// Whether it was new.
    @discardableResult
    mutating func append(_ element: Element) -> Bool {
        guard seen.insert(element).inserted else { return false }
        elements.append(element)
        return true
    }

    func contains(_ element: Element) -> Bool { seen.contains(element) }
}
