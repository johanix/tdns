//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import Foundation

/// The names the user has asked about, to complete new ones from.
struct NameBook: Codable, Equatable {
    struct Entry: Codable, Equatable {
        var name: String
        var isZone: Bool
        var uses: Int
        var last: Date
    }

    struct Suggestion: Equatable, Identifiable {
        var full: String // what the field holds when it is taken
        var tail: String // the known name in it
        var completes: Bool // part of the tail has been typed
        var id: String { full }
    }

    var entries: [Entry] = []

    private static let limit = 500

    /// Takes in a name that was asked about. zone is the zone it is in, if the
    /// answer told; a name that does not exist teaches its zone only.
    mutating func learn(_ asked: String, zone: String?, exists: Bool, at now: Date = .now) {
        let name = Self.plain(asked)
        guard !name.isEmpty, !DomainName.isAddress(name), !name.hasSuffix(".arpa") else { return }
        var apex = zone.map(Self.plain) ?? ""
        if !apex.contains(".") { apex = exists ? Self.likelyZone(of: name) : "" }
        if !apex.isEmpty { add(apex, isZone: true, at: now) }
        if exists && name != apex { add(name, isZone: false, at: now) }
        if entries.count > Self.limit {
            entries.sort { $0.last > $1.last }
            entries.removeLast(entries.count - Self.limit)
        }
    }

    mutating func forget(zone: String) {
        entries.removeAll { $0.name == zone || $0.name.hasSuffix("." + zone) }
    }

    var zones: [String] { entries.filter(\.isZone).map(\.name).sorted() }

    /// The known names that continue what is typed, after any of its dots: the
    /// longest typed part first, then the ones used most and latest.
    func suggestions(for typed: String, at now: Date = .now) -> [Suggestion] {
        let text = typed.lowercased()
        guard !text.isEmpty, !DomainName.isAddress(text), !text.allSatisfy({ $0.isNumber || $0 == "." || $0 == ":" })
        else { return [] }
        var starts = [text.startIndex]
        for i in text.indices where text[i] == "." { starts.append(text.index(after: i)) }
        var found: [Suggestion] = []
        for start in starts {
            let part = text[start...]
            let matches = entries
                .filter { $0.name.hasPrefix(part) && $0.name != part && (!part.isEmpty || $0.isZone) }
                .sorted { score($0, now) > score($1, now) }
            for match in matches {
                let full = text[..<start] + match.name
                if !found.contains(where: { $0.full == full }) {
                    found.append(Suggestion(full: String(full), tail: match.name, completes: !part.isEmpty))
                }
            }
        }
        return found
    }

    private func score(_ e: Entry, _ now: Date) -> Double {
        let weeks = max(0, now.timeIntervalSince(e.last)) / (7 * 86400)
        return Double(e.uses) * (e.isZone ? 2 : 1) / (1 + weeks)
    }

    private mutating func add(_ name: String, isZone: Bool, at now: Date) {
        if let i = entries.firstIndex(where: { $0.name == name }) {
            entries[i].uses += 1
            entries[i].last = now
            entries[i].isZone = entries[i].isZone || isZone
        } else {
            entries.append(Entry(name: name, isZone: isZone, uses: 1, last: now))
        }
    }

    private static func plain(_ s: String) -> String {
        let s = s.lowercased()
        return s.hasSuffix(".") ? String(s.dropLast()) : s
    }

    /// Without an SOA or a signature in the answer: the name above the host,
    /// where _443._tcp and the like are not the host.
    static func likelyZone(of name: String) -> String {
        var labels = name.split(separator: ".").drop { $0.hasPrefix("_") }
        if labels.count > 2 && labels.count == name.split(separator: ".").count { labels = labels.dropFirst() }
        return labels.count > 1 ? labels.joined(separator: ".") : ""
    }
}

/// The type a name asks for by its form, if it does.
func typeSuggested(by name: String) -> String? {
    if DomainName.isAddress(name) { return "PTR" }
    let labels = name.lowercased().split(separator: ".")
    guard let first = labels.first, labels.count > 1 else { return nil }
    if first == "_dns" { return "SVCB" }
    if first == "_dmarc" || labels[1] == "_domainkey" { return "TXT" }
    if first.dropFirst().allSatisfy(\.isNumber), first.hasPrefix("_"), first.count > 1,
       ["_tcp", "_udp", "_quic"].contains(labels[1]) { return "TLSA" }
    return nil
}
