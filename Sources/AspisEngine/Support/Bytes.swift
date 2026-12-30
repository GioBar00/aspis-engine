// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import Foundation

/// A piece of a list as its bytes. Everything a list's syntax is made of is ASCII, and in UTF-8 no other character has such a byte in it, so
/// nothing has to be taken apart into characters.
typealias Bytes = Span<UInt8>

extension String {
    /// Lends the bytes of the text. The only place that knows how each system gives them out.
    func withBytes<Result>(_ body: (Bytes) throws -> Result) rethrows -> Result {
        if #available(iOS 26, macOS 26, visionOS 26, *) { return try body(utf8.span) }
        var text = self
        return try text.withUTF8 { try unsafe body(Span(_unsafeElements: $0)) }
    }

    /// Whether this text is in it, compared byte by byte. `contains("()")` compares characters, which takes far longer.
    func containsText(_ text: String) -> Bool {
        guard let first = text.utf8.first else { return true }
        return withBytes { bytes in
            var place = bytes.firstIndex(of: first)
            while let start = place {
                if bytes.has(text, at: start) { return true }
                place = bytes.firstIndex(of: first, from: start + 1)
            }
            return false
        }
    }

    init(_ bytes: Bytes) {
        self = bytes.withUnsafeBufferPointer { unsafe String(decoding: $0, as: UTF8.self) }
    }
}

extension UInt8 {
    static let space = UInt8(ascii: " "), tab = UInt8(ascii: "\t"), lineFeed = UInt8(ascii: "\n"), carriageReturn = UInt8(ascii: "\r")
    static let hash = UInt8(ascii: "#"), at = UInt8(ascii: "@"), dollar = UInt8(ascii: "$")
    static let questionMark = UInt8(ascii: "?"), exclamationMark = UInt8(ascii: "!"), ampersand = UInt8(ascii: "&"), equals = UInt8(ascii: "=")
    static let slash = UInt8(ascii: "/"), backslash = UInt8(ascii: "\\"), bar = UInt8(ascii: "|"), caret = UInt8(ascii: "^")
    static let comma = UInt8(ascii: ","), dot = UInt8(ascii: "."), colon = UInt8(ascii: ":"), hyphen = UInt8(ascii: "-")
    static let star = UInt8(ascii: "*"), tilde = UInt8(ascii: "~"), underscore = UInt8(ascii: "_"), plus = UInt8(ascii: "+")
    static let quote = UInt8(ascii: "\""), apostrophe = UInt8(ascii: "'"), backtick = UInt8(ascii: "`")
    static let openParenthesis = UInt8(ascii: "("), closeParenthesis = UInt8(ascii: ")")
    static let openBracket = UInt8(ascii: "["), closeBracket = UInt8(ascii: "]"), openBrace = UInt8(ascii: "{"), closeBrace = UInt8(ascii: "}")

    /// Whether it is white space, also between lines.
    var isSpace: Bool { self == .space || (0x09...0x0D).contains(self) }
    var isASCII: Bool { self < 0x80 }
    var isDigit: Bool { (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(self) }
    var isLowercaseLetter: Bool { (UInt8(ascii: "a")...UInt8(ascii: "z")).contains(self) }
    var isLetter: Bool { (self | 0x20).isLowercaseLetter }
    /// Whether the name of a website can have it, once it is in lowercase ASCII.
    var isInNames: Bool { isLowercaseLetter || isDigit || self == .hyphen }
}

extension Span where Element == UInt8 {
    var first: UInt8? { isEmpty ? nil : self[0] }
    var last: UInt8? { isEmpty ? nil : self[count - 1] }

    func starts(with text: String) -> Bool { has(text, at: 0) }
    func ends(with text: String) -> Bool { has(text, at: count - text.utf8.count) }

    /// Whether this text stands at this place.
    func has(_ text: String, at start: Int) -> Bool {
        guard start >= 0, start + text.utf8.count <= count else { return false }
        var index = start
        for byte in text.utf8 {
            if self[index] != byte { return false }
            index += 1
        }
        return true
    }

    func firstIndex(from start: Int = 0, where matches: (UInt8) -> Bool) -> Int? {
        var index = start
        while index < count {
            if matches(self[index]) { return index }
            index += 1
        }
        return nil
    }

    func firstIndex(of byte: UInt8, from start: Int = 0) -> Int? { firstIndex(from: start) { $0 == byte } }

    func contains(_ byte: UInt8) -> Bool { firstIndex(of: byte) != nil }

    func allSatisfy(_ matches: (UInt8) -> Bool) -> Bool { firstIndex { !matches($0) } == nil }

    /// What is left without the white space around it.
    var trimmed: Range<Int> { trimmed(0..<count) }

    func trimmed(_ range: Range<Int>) -> Range<Int> {
        var start = range.lowerBound, end = range.upperBound
        while start < end, self[start].isSpace { start += 1 }
        while start < end, self[end - 1].isSpace { end -= 1 }
        // Only a text that begins or ends with something else than ASCII can have other white space there.
        guard start < end, !self[start].isASCII || !self[end - 1].isASCII else { return start..<end }
        let text = String(extracting(start..<end))
        let rest = text.drop(while: \.isWhitespace)
        let after = rest.reversed().prefix(while: \.isWhitespace).reduce(0) { $0 + $1.utf8.count }
        return start + text.utf8.count - rest.utf8.count..<end - after
    }

    /// The ranges between these bytes, without the empty ones.
    func split(where separates: (UInt8) -> Bool) -> [Range<Int>] {
        var parts: [Range<Int>] = []
        var start = 0
        for index in 0...count where index == count || separates(self[index]) {
            if start < index { parts.append(start..<index) }
            start = index + 1
        }
        return parts
    }
}
