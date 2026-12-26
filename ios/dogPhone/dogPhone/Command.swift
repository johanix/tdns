//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import Foundation

/// What dog is given: the JSON that cmdv2/dogphone reads.
struct Request: Encodable, Equatable {
    var args: [String] = []
    var reverse: [String] = []
    var port = ""
    var tsigKey = ""
    var ipv4Only = false
    var ipv6Only = false
}

enum DomainName {
    static func isAddress(_ s: String) -> Bool {
        var v4 = in_addr(), v6 = in6_addr()
        return inet_pton(AF_INET, s, &v4) == 1 || inet_pton(AF_INET6, s, &v6) == 1
    }

    /// The name as it is sent: IDNA for one that is not ASCII. nil if it is
    /// not a domain name.
    static func ascii(_ typed: String) -> String? {
        var s = typed
        if !s.allSatisfy(\.isASCII) {
            var parts = URLComponents()
            parts.host = s
            guard let host = parts.encodedHost, !host.contains("%") else { return nil }
            s = host
        }
        if s == "." { return s }
        if s.hasSuffix(".") { s.removeLast() }
        let labels = s.split(separator: ".", omittingEmptySubsequences: false)
        guard !s.isEmpty, s.utf8.count <= 253, labels.allSatisfy({ (1...63).contains($0.utf8.count) }),
              !s.contains("://"), !s.contains(where: \.isWhitespace), !"+@-".contains(s.first!) else { return nil }
        // dog would take a lone label such as mx for a type.
        return labels.count == 1 ? s + "." : s
    }
}

extension Question {
    /// The request and the command line that says the same; nil when the name
    /// is not one. Without a name, only Auto has something to ask.
    func command(tsigSecret: String? = nil) -> (request: Request, line: String)? {
        var rq = Request()
        var words = ["dog"]

        if let server {
            var arg = "@" + server.address
            if !server.path.isEmpty && (transport == .doh || transport == .h3) {
                let host = server.address.contains(":") ? "[\(server.address)]" : server.address
                let port = server.port.isEmpty ? "" : ":" + server.port
                arg = "@https://" + host + port + (server.path.hasPrefix("/") ? "" : "/") + server.path
            } else if !server.port.isEmpty {
                rq.port = server.port
            }
            rq.args.append(arg)
        }
        if name.isEmpty {
            guard transport == .auto else { return nil }
        } else if DomainName.isAddress(name) {
            rq.reverse = [name]
            if type != "PTR" { rq.args.append(type) }
        } else {
            guard let ascii = DomainName.ascii(name) else { return nil }
            rq.args.append(ascii)
            if type != "A" { rq.args.append(type) }
        }

        if let option = transport.option { rq.args.append(option) }
        if transport == .auto && ddrStrict { rq.args.append("+ddrstrict") }
        rq.args += Flag.allCases.filter(flags.contains).map(\.rawValue)
        switch privacy {
        case .off: break
        case .strict: rq.args.append("+pr")
        case .opportunistic: rq.args.append("+pr=opportunistic")
        }
        if chase { rq.args += ["+sigchase", "+algchase"] }
        if opcode != .query { rq.args.append("+opcode=" + opcode.rawValue) }
        for (option, value) in [("+bufsize=", bufsize), ("+time=", timeout), ("+tries=", tries), ("+er=", errorAgent)]
        where !value.isEmpty {
            rq.args.append(option + value)
        }
        if let server {
            rq.args += server.pins.map { "+pin=" + $0 }
            if server.tlsa { rq.args.append("+tlsa") }
        }
        rq.ipv4Only = family == .v4
        rq.ipv6Only = family == .v6

        for address in rq.reverse { words += ["-x", address] }
        words += rq.args
        if !rq.port.isEmpty { words += ["-p", rq.port] }
        if rq.ipv4Only { words.append("-4") }
        if rq.ipv6Only { words.append("-6") }
        if let server, !server.tsigName.isEmpty {
            let key = server.tsigAlgorithm + ":" + server.tsigName + ":"
            if let tsigSecret { rq.tsigKey = key + tsigSecret }
            words += ["-y", key + "…"] // the secret is not for the screen
        }
        return (rq, words.joined(separator: " "))
    }

    /// Reads a dog or dig command line. What it cannot take is returned beside
    /// the question.
    static func parse(_ line: String, types: Set<String>, servers: [Server]) -> (question: Question, ignored: [String])? {
        var words = line.split(whereSeparator: \.isWhitespace).map(String.init)
        guard words.count > 1, ["dog", "dig"].contains(words.removeFirst().lowercased()) else { return nil }
        var q = Question()
        var ignored: [String] = [], server = Server(), typed = false

        while !words.isEmpty {
            let word = words.removeFirst(), lower = word.lowercased()
            func value() -> String { words.isEmpty ? "" : words.removeFirst() }
            if word.hasPrefix("@") || word.contains("://") {
                let (parsed, transport) = parseServer(word.hasPrefix("@") ? String(word.dropFirst()) : word)
                server.address = parsed.address
                server.path = parsed.path
                if !parsed.port.isEmpty { server.port = parsed.port }
                if let transport, q.transport != .h3 { q.transport = transport }
            } else if lower == "-x" {
                q.name = value()
                if !typed { q.type = "PTR" }
            } else if lower == "-p" {
                server.port = value()
            } else if lower == "-4" {
                q.family = .v4
            } else if lower == "-6" {
                q.family = .v6
            } else if lower == "-y" {
                _ = value()
                ignored.append("-y (save the key with a server)")
            } else if lower == "-t" {
                q.type = value().uppercased()
                typed = true
            } else if lower == "in" {
                continue
            } else if ["axfr", "ixfr"].contains(lower) || lower.hasPrefix("ixfr=") {
                ignored.append(word + " (zone transfers are not in the app yet)")
            } else if types.contains(word.uppercased()) {
                q.type = word.uppercased()
                typed = true
            } else if word.hasPrefix("+") {
                if !q.take(option: word, server: &server) { ignored.append(word) }
            } else if word.hasPrefix("-") {
                ignored.append(word)
            } else {
                q.name = word
            }
        }
        if !server.address.isEmpty {
            server.name = server.address
            q.server = servers.first {
                $0.address == server.address && $0.port == server.port && $0.path == server.path
                    && (server.pins.isEmpty || $0.pins == server.pins) && (!server.tlsa || $0.tlsa)
            } ?? server
        } else if server != Server(id: server.id) {
            ignored.append("-p, +pin or +tlsa without a server")
        }
        return (q, ignored)
    }

    private mutating func take(option word: String, server: inout Server) -> Bool {
        let parts = word.split(separator: "=", maxSplits: 1).map(String.init)
        let value = parts.count > 1 ? parts[1] : ""
        switch parts[0].lowercased() {
        case "+do", "+dnssec": flags.insert(.dnssec)
        case "+norec", "+norecurse", "+nordflag": flags.insert(.noRecursion)
        case "+rec", "+recurse", "+rdflag": flags.remove(.noRecursion)
        case "+oots": flags.insert(.oots)
        case "+cd": flags.insert(.checkingDisabled)
        case "+ad", "+adflag": flags.insert(.authenticData)
        case "+noad", "+noadflag": flags.remove(.authenticData)
        case "+co", "+compact": flags.insert(.compact)
        case "+de", "+deleg": flags.insert(.deleg)
        case "+pr", "+privacy":
            guard let level = value.isEmpty ? .strict : Privacy(rawValue: value.lowercased()) else { return false }
            privacy = level
        case "+sigchase", "+sigcha", "+sc", "+algchase", "+algcha", "+ac": chase = true
        case "+tcp": transport = .tcp
        case "+dot", "+tls": transport = .dot
        case "+doh", "+https": if transport != .h3 { transport = .doh }
        case "+h3": transport = .h3
        case "+doq", "+quic": transport = .doq
        case "+discover" where value.isEmpty: transport = .auto
        case "+ddrstrict": ddrStrict = true
        case "+bufsize": bufsize = value
        case "+time", "+timeout": timeout = value
        case "+tries": tries = value
        case "+retry": tries = Int(value).map { String($0 + 1) } ?? ""
        case "+er": errorAgent = value
        case "+opcode":
            guard let code = Opcode(rawValue: value.uppercased()) else { return false }
            opcode = code
        case "+pin": server.pins.append(value)
        case "+tlsa": server.tlsa = true
        case "+short", "+multi", "+width": break // the layout of a terminal
        default: return false
        }
        return true
    }

    private static func parseServer(_ s: String) -> (Server, Transport?) {
        var server = Server(), transport: Transport?, rest = s
        if let r = s.range(of: "://") {
            transport = ["udp": .udp, "dns": .udp, "do53": .udp, "tcp": .tcp, "dot": .dot, "tls": .dot,
                         "doh": .doh, "https": .doh, "doq": .doq, "quic": .doq][s[..<r.lowerBound].lowercased()]
            rest = String(s[r.upperBound...])
            if let slash = rest.firstIndex(of: "/") {
                server.path = rest[slash...] == "/" ? "" : String(rest[slash...])
                rest = String(rest[..<slash])
            }
        }
        if rest.hasPrefix("["), let end = rest.firstIndex(of: "]") {
            server.port = String(rest[rest.index(after: end)...].drop { $0 == ":" })
            rest = String(rest[rest.index(after: rest.startIndex)..<end])
        } else if !DomainName.isAddress(rest), let colon = rest.lastIndex(of: ":") {
            server.port = String(rest[rest.index(after: colon)...])
            rest = String(rest[..<colon])
        }
        server.address = rest
        return (server, transport)
    }
}
