//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import DogCore
import Foundation

/// What a run gives back: the JSON that cmdv2/dogphone writes.
struct Response: Decodable, Equatable {
    var text = ""
    var warnings: [String] = []
    var error: String?
    var cancelled: Bool?
    var answer: Answer?
    var chain: Chain?
    var discovery: Discovery?
    var pin: String?

    /// The warnings in the app's terms, where dog's name its options.
    var notes: [String] {
        warnings.map {
            $0.hasPrefix("WARNING: server certificate NOT verified; use")
                ? "Encrypted, but the server’s certificate was not verified. Save the server with a pin or TLSA to check it." : $0
        }
    }

    struct Answer: Decodable, Equatable {
        var name, type, rcode: String
        var flags, edns: [String]
        var zone: String?
        var millis: Int
        var server, remote, transport: String
        var sections: [Section]
    }

    struct Section: Decodable, Equatable {
        var title: String
        var records: [Record]
    }

    struct Record: Decodable, Equatable {
        var name, type: String
        var ttl: Int
        var data: String
        var target: String?
        var signature: Signature?
        var note: String?
    }

    struct Signature: Decodable, Equatable {
        var covers, signer, algorithm: String
        var keyTag: Int
        var expires: Double
    }

    struct Chain: Decodable, Equatable {
        var name, type: String
        var zone: String?
        var status, anchor, server: String
        var millis: Int
        var steps: [Step]
    }

    struct Step: Decodable, Equatable {
        var title, status: String
        var lines, notes: [String]
        var answer: Bool
    }

    struct Discovery: Decodable, Equatable {
        var target, kind, summary: String
        var endpoints: [Endpoint]
    }

    struct Endpoint: Decodable, Equatable {
        var transport, address: String
        var port: Int
        var name, path: String?
        var http: [String]?
        var verdict, pin, note: String?
        var percent: Int
    }
}

/// The Go library.
enum Dog {
    /// Runs dog. Cancelling the task stops it.
    static func run(_ request: Request) async -> Response {
        let id = DogNew()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { done in
                // DogRun blocks for as long as the servers take.
                DispatchQueue.global(qos: .userInitiated).async {
                    done.resume(returning: runNow(request, id: id))
                }
            }
        } onCancel: {
            DogCancel(id)
        }
    }

    static let types: [String] = list(DogTypes()).filter { $0 != "AXFR" && $0 != "IXFR" }

    static func systemResolvers() -> [String] { list(DogSystemResolvers()) }

    private static func runNow(_ request: Request, id: UInt64) -> Response {
        do {
            let json = strdup(String(decoding: try JSONEncoder().encode(request), as: UTF8.self))
            defer { free(json) }
            return try JSONDecoder().decode(Response.self, from: take(DogRun(id, json)))
        } catch {
            return Response(error: "The answer could not be read: \(error)")
        }
    }

    private static func take(_ s: UnsafeMutablePointer<CChar>?) -> Data {
        guard let s else { return Data() }
        defer { DogFree(s) }
        return Data(bytes: s, count: strlen(s))
    }

    private static func list(_ s: UnsafeMutablePointer<CChar>?) -> [String] {
        (try? JSONDecoder().decode([String].self, from: take(s))) ?? []
    }
}
