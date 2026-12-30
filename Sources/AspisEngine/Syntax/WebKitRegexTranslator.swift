// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import Foundation

/// Turns the address patterns of the lists into the few regular expressions that WebKit's content blockers take:
/// - Printable ASCII only (`0x20...0x7E`)
/// - No lookarounds (`(?=`, `(?!`, `(?<=`, `(?<!`), no non-capturing groups `(?:`
/// - No backreferences (`\1`), no non-greedy quantifiers (`*?`, `+?`, `??`)
/// - No bounded quantifiers (`{m,n}`), no alternation (`|`): `URLRegexExpansion` writes them out
/// - `^` anchor only at start, `$` anchor only at end
/// - No unusual quantifiers or ranges (no `a++`, `a**`, `*foo`, `[z-a]`, `[a-\d]`)
/// - No `\d`, `\w`, `\s` shorthand classes (lowered here to explicit printable ASCII classes)
public enum WebKitRegexTranslator {
    public enum TranslationResult: Equatable, Sendable {
        /// Expressions that together match what the pattern matches; only regular expressions with alternatives give several.
        case regexes([String])
        case unsupported(SkipReason)

        static func regex(_ expression: String) -> TranslationResult { .regexes([expression]) }
    }

    /// What comes before the name of a website, and the names below it. An address always has a `/` behind the name (URL Standard), so a `?`
    /// or `#` cannot come earlier. To name them, too, would make what WebKit compiles a fifth larger.
    static let startOfHost = "^[^:]+://+([^/]+\\.)?"

    /// What follows the name: the port or the path.
    static let endOfHost = "[:/]"

    /// Separator class replacing ABP/uBO `^` (matches `:`, `/`, `?`, `#`, `&`, `=`, etc.).
    private static let separatorClass = "[^a-zA-Z0-9_.%-]"

    /// Bytes in an expression. The lists have none that is nearly as long.
    private static let maxLength = 2_048

    public static func translate(pattern: String, isRegex: Bool) -> TranslationResult {
        if pattern.isEmpty || pattern == "*" {
            return .regex(".*")
        }

        if isRegex {
            guard isPrintableASCII(pattern) else {
                return .unsupported(.nonASCIIDomainOrPattern)
            }
            let inner = String(pattern.dropFirst().dropLast())
            return sanitizeRawRegex(inner)
        }

        return translateFilterPattern(pattern)
    }

    /// Matches every address on a website, or on all with this ending. The name comes from `DomainNormalizer`.
    static func regexForDomain(_ domain: String) -> String { startOfAddress(on: domain) + endOfHost }

    /// Matches an address on `host` or below it, up to the end of the host's name.
    static func startOfAddress(on host: String) -> String { startOfHost + escapeRegexLiterals(host) }

    /// The name in `||example.com^` or `||example.com`, or nil if the pattern says more. Only such a rule can also be one for DNS.
    public static func extractPureDomain(from pattern: String) -> String? {
        pattern.withBytes { pattern -> String? in
            guard pattern.starts(with: "||") else { return nil }
            let hasEnd = pattern.last == .caret || pattern.last == .slash
            let name = pattern.extracting(2..<max(2, pattern.count - (hasEnd ? 1 : 0)))
            return name.firstIndex(where: endsHost) == nil ? domain(name) : nil
        }
    }

    /// The host that a `||host…` pattern is about, whatever path follows it.
    /// - Parameter hasEnd: Whether something has to follow: `||ads.example` is also about `ads.example.com`.
    static func anchoredHost(of pattern: String, hasEnd: Bool = false) -> String? {
        pattern.withBytes { pattern -> String? in
            guard pattern.starts(with: "||") else { return nil }
            let end = pattern.firstIndex(from: 2) { endsHost($0) && $0 != .hash } ?? pattern.count
            if hasEnd, end == pattern.count || pattern[end] == .bar { return nil }
            return end < pattern.count && pattern[end] == .star ? nil : domain(pattern.extracting(2..<end))
        }
    }

    private static func endsHost(_ byte: UInt8) -> Bool {
        switch byte {
        case .caret, .slash, .colon, .questionMark, .bar, .star, .hash: true
        default: false
        }
    }

    private static func domain(_ name: Bytes) -> String? {
        DomainNormalizer.isNormalized(name) ? String(name) : DomainNormalizer.normalizeDomain(String(name))
    }

    // MARK: - Pattern Translation

    private static func translateFilterPattern(_ pattern: String) -> TranslationResult {
        pattern.withBytes { pattern in
            var start = 0, end = pattern.count
            let anchor: Anchor = pattern.starts(with: "||") ? .domain : pattern.first == .bar ? .start : .none
            start = anchor.length
            let hasEndAnchor = end > start && pattern[end - 1] == .bar
            if hasEndAnchor { end -= 1 }
            // A `*` at an end without an anchor says nothing.
            if anchor == .none { while start < end, pattern[start] == .star { start += 1 } }
            if !hasEndAnchor { while start < end, pattern[end - 1] == .star { end -= 1 } }
            guard start < end else { return .regex(".*") }

            let body = pattern.extracting(start..<end)
            if body.allSatisfy(isPrintableASCII) { return expression(for: body, anchor: anchor, hasEndAnchor: hasEndAnchor) }
            // `||münchen.example^` or `||münchen.example/ads.js` as RFC 3492 Punycode
            guard anchor == .domain, let punycoded = punycodeLeadingHost(in: String(body)) else { return .unsupported(.nonASCIIDomainOrPattern) }
            return punycoded.withBytes { expression(for: $0, anchor: anchor, hasEndAnchor: hasEndAnchor) }
        }
    }

    private enum Anchor {
        case none, start, domain

        /// How many bytes it takes in the pattern.
        var length: Int {
            switch self {
            case .none: 0
            case .start: 1
            case .domain: 2
            }
        }
    }

    /// - Parameter body: The pattern without its anchors, in printable ASCII.
    private static func expression(for body: Bytes, anchor: Anchor, hasEndAnchor: Bool) -> TranslationResult {
        var result: [UInt8] = []
        result.reserveCapacity(body.count + startOfHost.utf8.count + separatorClass.utf8.count + 8)
        switch anchor {
        case .none: break
        case .start: result.append(.caret)
        case .domain: result.append(contentsOf: startOfHost.utf8)
        }
        // The last `^` also stands for the end of the address, so `||example.com/ads.js^` is `https://example.com/ads.js` and
        // `https://example.com/ads.js?v=1`. After a host there is always more.
        let isHost = anchor == .domain && body.firstIndex(where: endsHost) == body.count - 1 && body.count > 1
        for index in body.indices {
            let byte = body[index]
            switch byte {
            case .star:
                if index == 0 || body[index - 1] != .star { result.append(contentsOf: ".*".utf8) }
            case .caret where index < body.count - 1:
                result.append(contentsOf: separatorClass.utf8)
            case .caret where hasEndAnchor:
                result.append(contentsOf: (separatorClass + "?").utf8)
            case .caret:
                result.append(contentsOf: (isHost ? endOfHost : "(" + separatorClass + ".*)?$").utf8)
            default:
                appendLiteral(byte, to: &result)
            }
        }
        if hasEndAnchor { result.append(.dollar) }
        return result.count <= maxLength ? .regex(String(decoding: result, as: UTF8.self)) : .unsupported(.unsupportedRegex)
    }

    /// Converts the hostname segment of a `||<host><rest>` pattern to RFC 3492 Punycode if non-ASCII.
    /// Returns `nil` if the non-ASCII characters appear in the path/query instead of the host.
    private static func punycodeLeadingHost(in patternBody: String) -> String? {
        let splitIndex = patternBody.firstIndex(where: {
            $0 == "/" || $0 == "^" || $0 == "?" || $0 == "#" || $0 == ":" || $0 == "*"
        }) ?? patternBody.endIndex

        let hostPart = String(patternBody[..<splitIndex])
        let restPart = String(patternBody[splitIndex...])

        guard !hostPart.isEmpty, isPrintableASCII(restPart) else { return nil }
        return DomainNormalizer.normalizeDomain(hostPart).map { $0 + restPart }
    }

    // MARK: - Regular Expressions

    private static func sanitizeRawRegex(_ raw: String) -> TranslationResult {
        guard !raw.isEmpty else { return .unsupported(.emptyPattern) }
        guard isPrintableASCII(raw) else { return .unsupported(.nonASCIIDomainOrPattern) }
        guard let expressions = URLRegexExpansion.expand(raw),
              expressions.allSatisfy({ validateFinalRegex($0) == .regex($0) })
        else { return .unsupported(.unsupportedRegex) }
        return .regexes(expressions)
    }

    /// What `\d`, `\w` and `\s` stand for between brackets. An address carries no other white space than a space.
    private static let shorthands: [UInt8: String] = [UInt8(ascii: "d"): "0-9", UInt8(ascii: "w"): "a-zA-Z0-9_", UInt8(ascii: "s"): " "]
    /// Characters that mean something after a `\` which Safari has no counterpart for.
    private static let unsupportedEscapes = Set("DWSbBpPuxck0123456789nrtfv".utf8)

    /// Reads `[…]` and writes it as Safari knows it, with the place after it. `nil` for an empty one (`[]`, `[^]`), one without an end,
    /// a range the wrong way round (`[z-a]`) or one with a shorthand (`[a-\d]`).
    static func parseAndValidateCharClass(_ bytes: [UInt8], startingAt start: Int) -> ([UInt8], Int)? {
        guard start < bytes.count, bytes[start] == .openBracket else { return nil }
        var written: [UInt8] = [.openBracket]
        var index = start + 1
        if index < bytes.count, bytes[index] == .caret {
            written.append(.caret)
            index += 1
        }
        let first = index

        enum Previous {
            case nothing, character(UInt8), rangeOrShorthand
        }
        var previous = Previous.nothing

        while index < bytes.count {
            if bytes[index] == .closeBracket { return index > first ? (written + [.closeBracket], index + 1) : nil }

            // A `-` stands for itself at the beginning and at the end.
            var rangeStart: UInt8?
            if bytes[index] == .hyphen, index + 1 < bytes.count, bytes[index + 1] != .closeBracket {
                switch previous {
                case .nothing: break
                case .rangeOrShorthand: return nil
                case .character(let character):
                    rangeStart = character
                    written.append(.hyphen)
                    index += 1
                }
            }

            if bytes[index] == .backslash {
                index += 1
                guard index < bytes.count, !unsupportedEscapes.contains(bytes[index]) else { return nil }
                if let shorthand = shorthands[bytes[index]] {
                    guard rangeStart == nil else { return nil }
                    written.append(contentsOf: shorthand.utf8)
                    previous = .rangeOrShorthand
                    index += 1
                    continue
                }
                written.append(.backslash)
            }
            let character = bytes[index]
            written.append(character)
            index += 1
            if let rangeStart {
                guard rangeStart <= character else { return nil }
                previous = .rangeOrShorthand
            } else {
                previous = .character(character)
            }
        }
        return nil
    }

    private static func validateFinalRegex(_ regex: String) -> TranslationResult {
        guard !regex.isEmpty, regex.utf8.count <= maxLength else { return .unsupported(.unsupportedRegex) }
        guard isPrintableASCII(regex) else { return .unsupported(.nonASCIIDomainOrPattern) }
        return ["()", "[]", "[^]"].contains(where: regex.containsText) ? .unsupported(.unsupportedRegex) : .regex(regex)
    }

    private static func escapeRegexLiterals(_ text: String) -> String {
        var result: [UInt8] = []
        result.reserveCapacity(text.utf8.count + 8)
        for byte in text.utf8 { appendLiteral(byte, to: &result) }
        return String(decoding: result, as: UTF8.self)
    }

    private static func appendLiteral(_ byte: UInt8, to result: inout [UInt8]) {
        switch byte {
        case .dot, .plus, .star, .questionMark, .caret, .dollar, .bar, .backslash, .openParenthesis, .closeParenthesis, .openBracket, .closeBracket,
             .openBrace, .closeBrace:
            result.append(.backslash)
        default: break
        }
        result.append(byte)
    }

    public static func isPrintableASCII(_ text: String) -> Bool { text.withBytes { $0.allSatisfy(isPrintableASCII) } }

    private static func isPrintableASCII(_ byte: UInt8) -> Bool { (0x20...0x7E).contains(byte) }
}
