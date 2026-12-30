// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

public import AspisRuleSlots
import Foundation

/// Reads lists for uBlock Origin and Adblock Plus, and lists of names as in a hosts file.
public struct FilterParser: Sendable {
    /// How many lines one core takes at once. Procedural rules take long, and a list has them all in one place.
    private static let linesAtOnce = 512

    public let environment: PreprocessorEnvironment

    public init(environment: PreprocessorEnvironment = .currentPlatformSafari) {
        self.environment = environment
    }

    public func parse(_ text: String, listID: String, slot: ContentBlockerSlot) -> ParsedFilterList {
        let lines = RuleLines(of: text, environment: environment)
        let empty = ParsedFilterList(listID: listID, slot: slot)
        // No line depends on another one.
        let parts = stride(from: 0, to: lines.ranges.count, by: Self.linesAtOnce).map { lines.ranges[$0...].prefix(Self.linesAtOnce) }
            .concurrentMap { ranges in
                var parser = RuleParser(list: empty, takesNames: !lines.hasHeader)
                lines.text.withBytes { bytes in
                    for range in ranges { parser.read(bytes.extracting(range)) }
                }
                return parser.list
            }
        return parts.dropFirst().reduce(into: parts.first ?? empty) { $0.append($1) }
    }
}

/// Reads one rule after the other into a list.
struct RuleParser {
    var list: ParsedFilterList
    /// Whether a line with nothing but a name is a website. In a filter list it is part of an address.
    let takesNames: Bool

    /// Names for the device itself, which hosts files begin with.
    private static let ignoredHosts: Set<String> = [
        "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
        "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0"
    ]

    /// - Parameter line: One line without white space around it, and no comment that begins with a `!`.
    mutating func read(_ line: Bytes) {
        // Most rules are about addresses, and what they begin with tells it.
        if line.starts(with: "||") || line.starts(with: "@@") { return readNetworkRule(line) }
        if readHosts(line) { return }
        switch Separator.first(in: line) {
        case .hiding(let separator): return readHidingRule(line, at: separator)
        case .html: return list.skip(.htmlFilter)
        // A comment as in hosts files
        case nil where line.first == .hash: return
        case nil: break
        }
        if takesNames, let name = DomainNormalizer.normalizePlainDomainLine(String(line)), !Self.ignoredHosts.contains(name) {
            list.hosts.append(name)
            return
        }
        readNetworkRule(line)
    }

    /// `0.0.0.0 a.example b.example # comment`. Returns whether it is such a line.
    private mutating func readHosts(_ line: Bytes) -> Bool {
        guard ["0.0.0.0", "127.0.0.1", "::"].contains(where: { line.starts(with: $0) }) else { return false }
        let entry = line.extracting(0..<(line.firstIndex(of: .hash) ?? line.count))
        let words = entry.split(where: \.isSpace)
        guard words.count > 1, ["0.0.0.0", "127.0.0.1", "::", "::1"].contains(String(entry.extracting(words[0]))) else { return false }
        for word in words.dropFirst() {
            guard let name = DomainNormalizer.normalizeDomain(String(entry.extracting(word)).lowercased()), !Self.ignoredHosts.contains(name) else { continue }
            list.hosts.append(name)
        }
        return true
    }
}

/// What stands between the websites of a rule and what it does there.
enum Separator {
    struct Hiding {
        /// AdGuard's `#$#` always has a style in braces, or is a rule of Adblock Plus that names a script.
        enum Kind { case hide, procedural, style, script }
        let kind: Kind
        let isException: Bool
        let range: Range<Int>
    }

    case hiding(Hiding)
    /// AdGuard's `$$` and `$@$`, for elements to take out of the page.
    case html

    /// The first one behind a list of websites. Nil for a rule about addresses, whose own characters end the search.
    static func first(in line: Bytes) -> Separator? {
        var index = 0
        var isAtStartOfSite = true
        while index < line.count {
            let byte = line[index]
            switch byte {
            case .slash:
                // A website can be a regular expression, which contains anything.
                guard isAtStartOfSite, let end = line.endOfExpression(from: index) else { return nil }
                index = end
            case .hash:
                return hiding(in: line, at: index).map(Separator.hiding)
            case .dollar where line.first != .slash && (line.has("$$", at: index) || line.has("$@$", at: index)):
                return .html
            case .questionMark, .ampersand, .equals:
                return nil
            case _ where byte.isSpace:
                return nil
            default:
                break
            }
            isAtStartOfSite = byte == .comma || byte == .tilde
            index += 1
        }
        return nil
    }

    /// `##`, `#@#`, and the forms with a `?`, `$` or `%` in them.
    private static func hiding(in line: Bytes, at start: Int) -> Hiding? {
        let isException = line.has("#@", at: start)
        let signs = start + (isException ? 2 : 1)
        func found(_ text: String, _ kind: Hiding.Kind) -> Hiding? {
            line.has(text, at: signs) ? Hiding(kind: kind, isException: isException, range: start..<signs + text.utf8.count) : nil
        }
        return (isException ? found("#?", .procedural) : nil) ?? found("#", .hide) ?? found("?#", .procedural)
            ?? found("$?#", .style) ?? found("$#", .style) ?? found("%#", .script)
    }
}

extension Span where Element == UInt8 {
    /// Where the slash is that ends the regular expression beginning here.
    func endOfExpression(from start: Int) -> Int? {
        var index = start + 1
        while index < count {
            if self[index] == .slash { return index }
            index += self[index] == .backslash ? 2 : 1
        }
        return nil
    }
}

private extension ParsedFilterList {
    mutating func append(_ other: ParsedFilterList) {
        networkRules += other.networkRules
        cosmeticRules += other.cosmeticRules
        proceduralRules += other.proceduralRules
        scriptletRules += other.scriptletRules
        hosts += other.hosts
        skipped.merge(other.skipped, uniquingKeysWith: +)
    }
}
