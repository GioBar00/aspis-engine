// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// Takes bytes one after the other: an array keeps them, a `ByteCounter` only counts.
protocol ByteSink {
    mutating func append(_ byte: UInt8)
    mutating func append(contentsOf bytes: UnsafeBufferPointer<UInt8>)
}

extension [UInt8]: ByteSink {}

struct ByteCounter: ByteSink {
    private(set) var count = 0

    mutating func append(_ byte: UInt8) { count += 1 }
    mutating func append(contentsOf bytes: UnsafeBufferPointer<UInt8>) { count += bytes.count }
}

/// Writes JSON without spaces. `JSONEncoder` takes far longer for the many rules of a blocker.
struct JSONWriter<Sink: ByteSink> {
    private(set) var sink: Sink
    /// Whether the next value or key is the first one after a bracket or a key, so that no comma comes before it.
    private var isFirst = true

    init(into sink: Sink) { self.sink = sink }

    mutating func object(_ fields: (inout Self) -> Void) { nest("{", "}", fields) }

    mutating func array(_ elements: (inout Self) -> Void) { nest("[", "]", elements) }

    mutating func key(_ name: String) {
        string(name)
        sink.append(UInt8(ascii: ":"))
        isFirst = true
    }

    mutating func bool(_ value: Bool) {
        separate()
        raw(value ? "true" : "false")
    }

    mutating func string(_ text: String) {
        separate()
        sink.append(UInt8(ascii: "\""))
        var text = text
        text.withUTF8 { bytes in
            // Most texts have nothing to escape, so what lies between is copied as a whole.
            var start = 0
            for (index, byte) in bytes.enumerated() where byte < 0x20 || byte == UInt8(ascii: "\"") || byte == UInt8(ascii: "\\") {
                sink.append(contentsOf: UnsafeBufferPointer(rebasing: bytes[start..<index]))
                escape(byte)
                start = index + 1
            }
            sink.append(contentsOf: UnsafeBufferPointer(rebasing: bytes[start...]))
        }
        sink.append(UInt8(ascii: "\""))
    }

    private mutating func escape(_ byte: UInt8) {
        switch byte {
        case 0x08: raw("\\b")
        case 0x09: raw("\\t")
        case 0x0A: raw("\\n")
        case 0x0C: raw("\\f")
        case 0x0D: raw("\\r")
        case ..<0x20:
            raw(byte < 0x10 ? "\\u000" : "\\u001")
            let digit = byte & 0xF
            sink.append(digit < 10 ? UInt8(ascii: "0") + digit : UInt8(ascii: "a") + digit - 10)
        default:
            sink.append(UInt8(ascii: "\\"))
            sink.append(byte)
        }
    }

    private mutating func nest(_ open: StaticString, _ close: StaticString, _ content: (inout Self) -> Void) {
        separate()
        raw(open)
        isFirst = true
        content(&self)
        raw(close)
        isFirst = false
    }

    private mutating func separate() {
        if !isFirst { sink.append(UInt8(ascii: ",")) }
        isFirst = false
    }

    private mutating func raw(_ text: StaticString) {
        text.withUTF8Buffer { sink.append(contentsOf: $0) }
    }
}
