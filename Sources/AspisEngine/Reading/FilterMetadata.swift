// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

public import Foundation

/// Metadata extracted from standard uBlock Origin / Adblock Plus filter list headers.
public struct FilterListMetadata: Equatable, Sendable {
    public var title: String?
    public var version: String?
    public var expiresSeconds: TimeInterval?
    public var diffPath: String?
    public var diffExpiresSeconds: TimeInterval?

    public init() {}

    /// What the lines at the top of a list say about it. Stops at the first rule, because a list can have 80,000.
    public init(of list: String) {
        var text = list
        text.makeContiguousUTF8()
        text.withBytes { bytes in
            var position = 0
            for _ in 1...120 {
                guard let range = bytes.nextLine(from: &position) else { return }
                let line = bytes.extracting(range)
                if line.isEmpty || Self.isHeader(line) { continue }
                guard line.first == .exclamationMark, !line.starts(with: "!#") else { return }
                read(String(line.extracting(1..<line.count)))
            }
        }
    }

    /// The line some lists begin with, such as `[Adblock Plus 2.0]` or `[uBlock Origin]`. It is no rule.
    public static func isHeader(_ line: String) -> Bool { line.withBytes(isHeader) }

    static func isHeader(_ line: Bytes) -> Bool { line.starts(with: "[Adblock") || line.starts(with: "[uBlock") }

    /// The first line with a name counts.
    private mutating func read(_ comment: String) {
        guard let colon = comment.firstIndex(of: ":") else { return }
        let value = comment[comment.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        guard !value.isEmpty else { return }

        switch comment[..<colon].trimmingCharacters(in: .whitespaces).lowercased() {
        case "title": title = title ?? value
        case "version": version = version ?? value
        case "expires": expiresSeconds = expiresSeconds ?? Self.parseExpires(value)
        case "diff-path": diffPath = diffPath ?? value
        case "diff-expires": diffExpiresSeconds = diffExpiresSeconds ?? Self.parseExpires(value)
        default: break
        }
    }

    /// Parses `! Expires: 5 days`, `! Expires: 12 hours`, `! Expires: 4d`, etc.
    public static func parseExpires(_ rawValue: String) -> TimeInterval? {
        let lower = rawValue.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        let tokens = lower.split(whereSeparator: { $0.isWhitespace || $0 == "(" || $0 == ")" })
        guard let first = tokens.first else { return nil }

        // Handle compact forms like "5d", "12h", or "30m"
        for (suffix, seconds) in [("d", 86_400.0), ("h", 3_600), ("m", 60)] where first.hasSuffix(suffix) {
            if let value = Double(first.dropLast()) { return clampExpiry(value * seconds) }
        }

        guard let number = Double(first), number.isFinite, number > 0 else { return nil }
        let unit = tokens.dropFirst().first ?? "days"

        if unit.hasPrefix("hour") || unit.hasPrefix("hr") {
            return clampExpiry(number * 3_600)
        } else if unit.hasPrefix("min") {
            return clampExpiry(number * 60)
        } else if unit.hasPrefix("week") {
            return clampExpiry(number * 7 * 86_400)
        }
        return clampExpiry(number * 86_400)
    }

    private static func clampExpiry(_ seconds: TimeInterval) -> TimeInterval? {
        guard seconds.isFinite, seconds > 0 else { return nil }
        // Clamp between 1 hour and 14 days to avoid abusive or stale upstream headers.
        return min(max(seconds, 3_600), 14 * 86_400)
    }
}
