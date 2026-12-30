// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import Foundation

extension RandomAccessCollection where Self: Sendable, Element: Sendable, Index == Int {
    /// `map` on all processor cores, with the results in the same order. For work without side effects.
    /// - Parameter chunk: How many elements one core takes at once: enough that sharing out costs less than the work.
    public func concurrentMap<Result: Sendable>(chunk: Int = 1, _ transform: @Sendable (Element) -> Result) -> [Result] {
        let chunks = (count + chunk - 1) / chunk
        guard chunks > 1 else { return map(transform) }
        return unsafe [Result](unsafeUninitializedCapacity: count) { buffer, initialized in
            // Every place is written once, by one core.
            nonisolated(unsafe) let results = buffer.baseAddress!
            DispatchQueue.concurrentPerform(iterations: chunks) { number in
                for offset in number * chunk..<Swift.min((number + 1) * chunk, count) {
                    unsafe (results + offset).initialize(to: transform(self[startIndex + offset]))
                }
            }
            initialized = count
        }
    }
}

extension Array {
    /// The elements in parts of this size, for work that is shared out.
    func parts(of size: Int) -> [ArraySlice<Element>] {
        stride(from: 0, to: count, by: size).map { self[$0..<Swift.min($0 + size, count)] }
    }
}

/// Two steps that do not need each other, at the same time.
func concurrently<First: Sendable, Second: Sendable>(_ first: @Sendable () -> First, _ second: @Sendable () -> Second) -> (First, Second) {
    let results = [true, false].concurrentMap { isFirst -> (First?, Second?) in isFirst ? (first(), nil) : (nil, second()) }
    return (results[0].0!, results[1].1!)
}
