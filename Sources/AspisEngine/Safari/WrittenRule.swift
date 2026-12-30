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

    /// Whether a full blocker may be cut after this rule. The same on every device and at every start, unlike `hash`.
    var marksCut: Bool { json.utf8.reduce(0x811c_9dc5 as UInt32) { ($0 ^ UInt32($1)) &* 0x0100_0193 } % 1_024 == 0 }

    static func == (one: Self, other: Self) -> Bool { one.hash == other.hash && one.json == other.json }
    func hash(into hasher: inout Hasher) { hasher.combine(hash) }
}
