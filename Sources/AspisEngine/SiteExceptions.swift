// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// A name that Aspis: Extra finds rules by, with everything that takes it in: `m.example.com` is also within `example.com`, `com`,
/// `m.example.*` and `example.*`.
struct SiteKey {
    let name: String
    /// Itself, and each name and entity it is within.
    let scopes: [String]
    /// Those among them that are entities.
    let entities: [String]

    init(_ name: String) {
        self.name = name
        if name.hasPrefix("/") || name.hasSuffix(">>") {
            // Which names a pattern takes in, and what is inside a page, cannot be told from here.
            entities = []
            scopes = [name]
        } else if name.hasSuffix(".*") {
            entities = WebExtensionRuleBundle.domainSuffixes(of: name).dropLast()
            scopes = entities
        } else {
            entities = EntityDomain.keys(ofHost: name)
            scopes = entities + WebExtensionRuleBundle.domainSuffixes(of: name)
        }
    }
}

/// Websites that exceptions name. A question about one name takes some lookups, however many exceptions there are.
struct SiteExceptions: Sendable {
    /// Whether they hold on every website.
    var isEverywhere = false
    private var names: Set<String> = []
    /// For each name or entity the exceptions within it.
    private var within: [String: [String]] = [:]
    /// For each entity the exceptions for entities that share it.
    private var entities: [String: [String]] = [:]

    init() {}

    init(_ names: some Sequence<String>) { for name in names { insert(name) } }

    mutating func insert(_ name: String) {
        guard names.insert(name).inserted else { return }
        let key = SiteKey(name)
        for scope in key.scopes { within[scope, default: []].append(name) }
        if name.hasSuffix(".*") { for entity in key.entities { entities[entity, default: []].append(name) } }
    }

    /// Whether an exception takes in all of this website.
    func cover(_ key: SiteKey) -> Bool { isEverywhere || (!names.isEmpty && key.scopes.contains(where: names.contains)) }

    /// The exceptions that take in some, but not all of this website: `m.example.com` or `m.example.*` of `example.com`.
    func narrowing(_ key: SiteKey) -> [String] {
        if names.isEmpty { return [] }
        return ((within[key.name] ?? []) + key.entities.flatMap { entities[$0] ?? [] }).filter { !key.scopes.contains($0) }
    }
}
