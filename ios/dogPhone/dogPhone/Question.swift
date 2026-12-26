//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import Foundation

enum Transport: String, CaseIterable, Codable, Identifiable {
    case auto, udp, tcp, dot, doh, h3, doq

    var id: String { rawValue }

    var label: String {
        switch self {
        case .auto: "Auto"
        case .udp: "UDP"
        case .tcp: "TCP"
        case .dot: "DoT"
        case .doh: "DoH"
        case .h3: "H3"
        case .doq: "DoQ"
        }
    }

    /// The dog option that selects it; UDP is what dog does without one.
    var option: String? {
        switch self {
        case .auto: "+discover"
        case .udp: nil
        default: "+" + rawValue
        }
    }

    var isPlain: Bool { self == .udp || self == .tcp }
}

enum Privacy: String, CaseIterable, Codable {
    case off, strict, opportunistic
}

/// The options that are only on or off.
enum Flag: String, CaseIterable, Codable {
    case dnssec = "+do"
    case noRecursion = "+norec"
    case oots = "+oots"
    case checkingDisabled = "+cd"
    case authenticData = "+ad"
    case compact = "+co"
    case deleg = "+de"
}

enum Family: String, CaseIterable, Codable {
    case any, v4, v6
}

enum Opcode: String, CaseIterable, Codable {
    case query = "QUERY", notify = "NOTIFY", update = "UPDATE"
}

/// A server to ask. Its TSIG secret is in the Keychain, under its id.
struct Server: Codable, Hashable, Identifiable {
    var id = UUID()
    var name = ""
    var address = ""
    var port = ""
    var path = "" // for DoH; "" for /dns-query
    var pins: [String] = []
    var tlsa = false
    var tsigName = ""
    var tsigAlgorithm = "hmac-sha256"

    var checksCertificate: Bool { !pins.isEmpty || tlsa }
    var title: String { name.isEmpty ? address : name }
}

/// Everything the controls say: one dog command.
struct Question: Codable, Equatable {
    var name = ""
    var type = "A"
    var server: Server? // nil for the system's resolver
    var transport = Transport.udp
    var flags: Set<Flag> = []
    var privacy = Privacy.off
    var chase = false

    var family = Family.any
    var opcode = Opcode.query
    var bufsize = ""
    var timeout = ""
    var tries = ""
    var errorAgent = ""
    var ddrStrict = false
}

/// Why a question cannot be asked, or should be asked in another way.
struct Problem: Equatable {
    var text: String
    var fix: Transport?
    var blocks: Bool
}

extension Question {
    var problem: Problem? {
        if transport == .auto && chase {
            return Problem(text: "Chase can’t be combined with Auto.", fix: .dot, blocks: true)
        }
        if let server, server.checksCertificate {
            if transport == .auto {
                return Problem(text: "Auto can’t check this server’s pin or TLSA record.", fix: .dot, blocks: true)
            }
            if transport.isPlain {
                return Problem(text: "This server’s pin or TLSA record can only be checked over an encrypted transport.",
                               fix: .dot, blocks: true)
            }
        }
        if privacy == .strict && transport.isPlain {
            return Problem(text: "Strict privacy, but this phone’s own question goes out in cleartext.",
                           fix: .dot, blocks: false)
        }
        return nil
    }
}
