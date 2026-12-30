// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

@_exported import AspisRuleSlots

/// The rules of one list, each as its kind.
public struct ParsedFilterList: Sendable {
    /// The `listID` of the rules someone wrote in Aspis.
    public static let ownRulesID = "user-custom-rules"

    public let listID: String
    public let slot: ContentBlockerSlot
    public internal(set) var networkRules: [NetworkRule] = []
    /// Those that Safari itself can apply.
    public internal(set) var cosmeticRules: [CosmeticRule] = []
    public internal(set) var proceduralRules: [ProceduralRule] = []
    public internal(set) var scriptletRules: [ScriptletRule] = []
    /// Names from a hosts file or a list of names. Each is a block for Safari and a name for the DNS Shield.
    public internal(set) var hosts: [String] = []
    /// How many rules were left out, and why.
    public internal(set) var skipped: [SkipReason: Int] = [:]

    /// Whether someone wrote these rules in Aspis. No exception of a list lifts what they hide on a website.
    var isOwn: Bool { listID == Self.ownRulesID }

    /// Whether `@@||example.com^$document` turns off everything on these pages. In uBlock Origin's own lists it only lets the pages open.
    var exemptsWholePages: Bool { !listID.hasPrefix("ublock-") }

    mutating func skip(_ reason: SkipReason) { skipped[reason, default: 0] += 1 }
}
