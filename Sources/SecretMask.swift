import Foundation

struct SecretMask {
    private struct Node {
        var next: [UInt8: Int] = [:]
        var isSecret = false
    }

    private static let replacement = Data("<concealed by 1Password>".utf8)
    private let nodes: [Node]

    init(_ secrets: [Data]) {
        var nodes = [Node()]
        for secret in secrets where !secret.isEmpty {
            var index = 0
            for byte in secret {
                if let next = nodes[index].next[byte] {
                    index = next
                } else {
                    let next = nodes.count
                    nodes[index].next[byte] = next
                    nodes.append(Node())
                    index = next
                }
            }
            nodes[index].isSecret = true
        }
        self.nodes = nodes
    }

    struct Stream {
        let mask: SecretMask
        private var pending = Data()
        private var maskedPrefixLength = 0

        init(mask: SecretMask) {
            self.mask = mask
        }

        mutating func filter(_ chunk: Data, atEnd: Bool = false) -> Data {
            pending.append(chunk)
            var output = Data()
            var cursor = pending.startIndex
            var coveredUntil = cursor + maskedPrefixLength
            while cursor < pending.endIndex {
                var probe = cursor
                var node = 0
                var matchEnd: Int?
                while probe < pending.endIndex, let next = mask.nodes[node].next[pending[probe]] {
                    node = next
                    probe += 1
                    if mask.nodes[node].isSecret { matchEnd = probe }
                }
                // A partial match can extend into the next read, including a longer secret with the same prefix.
                if !atEnd, probe == pending.endIndex, !mask.nodes[node].next.isEmpty { break }
                if let matchEnd {
                    if cursor >= coveredUntil { output.append(SecretMask.replacement) }
                    coveredUntil = max(coveredUntil, matchEnd)
                }
                if cursor >= coveredUntil { output.append(pending[cursor]) }
                cursor += 1
            }
            // Overlapping matches can extend an already masked span across reads.
            maskedPrefixLength = max(0, coveredUntil - cursor)
            pending.removeSubrange(..<cursor)
            return output
        }
    }
}
