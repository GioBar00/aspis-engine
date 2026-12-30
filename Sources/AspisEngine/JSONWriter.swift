// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// Writes JSON without spaces. `JSONEncoder` takes far longer for the many rules of a blocker.
struct JSONWriter {
    private(set) var bytes: [UInt8] = []
    /// Whether the next value or key is the first one after a bracket or a key, so that no comma comes before it.
    private var isFirst = true

    var text: String { String(decoding: bytes, as: UTF8.self) }

    /// Begins anew, in the memory it has.
    mutating func clear() {
        bytes.removeAll(keepingCapacity: true)
        isFirst = true
    }

    mutating func object(_ fields: (inout Self) -> Void) { nest(.openBrace, .closeBrace, fields) }

    mutating func array(_ elements: (inout Self) -> Void) { nest(.openBracket, .closeBracket, elements) }

    mutating func key(_ name: String) {
        string(name)
        bytes.append(.colon)
        isFirst = true
    }

    mutating func bool(_ value: Bool) { raw(value ? "true" : "false") }

    mutating func integer(_ value: Int) { raw(String(value)) }

    mutating func string(_ text: String) {
        separate()
        bytes.append(.quote)
        // Most texts have nothing to escape.
        if text.withBytes({ $0.allSatisfy(Self.isPlain) }) {
            bytes.append(contentsOf: text.utf8)
        } else {
            for byte in text.utf8 { if Self.isPlain(byte) { bytes.append(byte) } else { escape(byte) } }
        }
        bytes.append(.quote)
    }

    /// Something that is JSON already.
    mutating func raw(_ json: String) {
        separate()
        bytes.append(contentsOf: json.utf8)
    }

    private static func isPlain(_ byte: UInt8) -> Bool { byte >= 0x20 && byte != .quote && byte != .backslash }

    private mutating func escape(_ byte: UInt8) {
        bytes.append(.backslash)
        switch byte {
        case 0x08: bytes.append(UInt8(ascii: "b"))
        case 0x09: bytes.append(UInt8(ascii: "t"))
        case 0x0A: bytes.append(UInt8(ascii: "n"))
        case 0x0C: bytes.append(UInt8(ascii: "f"))
        case 0x0D: bytes.append(UInt8(ascii: "r"))
        case ..<0x20: bytes.append(contentsOf: ((byte < 0x10 ? "u000" : "u00") + String(byte, radix: 16)).utf8)
        default: bytes.append(byte)
        }
    }

    private mutating func nest(_ open: UInt8, _ close: UInt8, _ content: (inout Self) -> Void) {
        separate()
        bytes.append(open)
        isFirst = true
        content(&self)
        bytes.append(close)
        isFirst = false
    }

    private mutating func separate() {
        if !isFirst { bytes.append(.comma) }
        isFirst = false
    }
}
