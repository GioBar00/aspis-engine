// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// Values in the order they were added, without repeats.
///
/// `OrderedSet` of Swift Collections is no faster here (tried with version 1.7.8), and would be the engine's only dependency.
struct Unique<Element: Hashable & Sendable>: Sendable {
    private(set) var elements: [Element] = []
    /// Empty while there are few elements. Most websites have one or two rules, and comparing these takes less than a table.
    private var seen: Set<Element> = []
    private static var few: Int { 8 }

    mutating func append(_ element: Element) {
        guard !contains(element) else { return }
        elements.append(element)
        if elements.count == Self.few { seen = Set(elements) } else if elements.count > Self.few { seen.insert(element) }
    }

    func contains(_ element: Element) -> Bool { elements.count < Self.few ? elements.contains(element) : seen.contains(element) }
}
