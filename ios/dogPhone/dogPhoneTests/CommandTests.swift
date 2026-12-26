//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import XCTest
@testable import dogPhone

final class CommandTests: XCTestCase {
    private let types: Set<String> = ["A", "AAAA", "MX", "SVCB", "TXT", "PTR", "DS"]

    private func line(_ change: (inout Question) -> Void) -> String? {
        var q = Question(name: "www.example.net")
        change(&q)
        return q.command()?.line
    }

    func testLines() {
        XCTAssertEqual(line { _ in }, "dog www.example.net")
        XCTAssertEqual(line { $0.type = "MX"; $0.transport = .dot; $0.flags = [.oots, .dnssec] }, "dog www.example.net MX +dot +do +oots")
        XCTAssertEqual(line { $0.privacy = .opportunistic; $0.transport = .h3 }, "dog www.example.net +h3 +pr=opportunistic")
        XCTAssertEqual(line { $0.chase = true }, "dog www.example.net +sigchase +algchase")
        XCTAssertEqual(line { $0.name = "192.0.2.1"; $0.type = "PTR" }, "dog -x 192.0.2.1")
        XCTAssertEqual(line { $0.name = "2001:db8::1"; $0.type = "TXT" }, "dog -x 2001:db8::1 TXT")
        XCTAssertEqual(line { $0.name = ""; $0.transport = .auto; $0.server = Server(address: "192.0.2.53") }, "dog @192.0.2.53 +discover")
        XCTAssertEqual(line { $0.server = Server(address: "2001:db8::53", port: "8443", path: "/me"); $0.transport = .doh },
                       "dog @https://[2001:db8::53]:8443/me www.example.net +doh")
        XCTAssertEqual(line { $0.server = Server(address: "ns.example", port: "5353", path: "/me") }, "dog @ns.example www.example.net -p 5353")
        XCTAssertNil(line { $0.name = "" })
    }

    func testNames() {
        XCTAssertEqual(DomainName.ascii("räksmörgås.se"), "xn--rksmrgs-5wao1o.se")
        XCTAssertEqual(DomainName.ascii("example.net."), "example.net")
        XCTAssertEqual(DomainName.ascii("mx"), "mx.") // not the type
        XCTAssertEqual(DomainName.ascii("."), ".")
        XCTAssertEqual(DomainName.ascii("_443._tcp.example.net"), "_443._tcp.example.net")
        for bad in ["", "a..b", "a b.net", "+do", "@example.net", "-x", "https://example.net", String(repeating: "a", count: 64) + ".net"] {
            XCTAssertNil(DomainName.ascii(bad), bad)
        }
        XCTAssertFalse(DomainName.isAddress("192.0.2"))
    }

    func testTheSecretIsSentButNotShown() throws {
        let q = Question(name: "example.net", server: Server(address: "192.0.2.53", tsigName: "key."))
        let (request, line) = try XCTUnwrap(q.command(tsigSecret: "c2VjcmV0"))
        XCTAssertEqual(request.tsigKey, "hmac-sha256:key.:c2VjcmV0")
        XCTAssertFalse(line.contains("c2VjcmV0"))
    }

    func testParse() throws {
        let saved = Server(name: "Lab", address: "192.0.2.53")
        func parse(_ s: String) throws -> (question: Question, ignored: [String]) {
            try XCTUnwrap(Question.parse(s, types: types, servers: [saved]))
        }
        var (q, ignored) = try parse("dog @192.0.2.53 _dns.example.com SVCB +doq +do +pr=opportunistic +nonsense")
        XCTAssertEqual(q, Question(name: "_dns.example.com", type: "SVCB", server: saved, transport: .doq, flags: [.dnssec], privacy: .opportunistic))
        XCTAssertEqual(ignored, ["+nonsense"])

        (q, ignored) = try parse("dig -x 2001:db8::1 -4 +time=3 +retry=2")
        XCTAssertEqual(q, Question(name: "2001:db8::1", type: "PTR", family: .v4, timeout: "3", tries: "3"))
        XCTAssertEqual(ignored, [])

        (q, _) = try parse("dog @https://[2001:db8::53]:8443/me example.com +h3")
        XCTAssertEqual(q.server?.address, "2001:db8::53")
        XCTAssertEqual(q.server?.port, "8443")
        XCTAssertEqual(q.server?.path, "/me")
        XCTAssertEqual(q.transport, .h3)

        XCTAssertEqual(try parse("dog example.com AXFR").ignored.count, 1)
        XCTAssertEqual(try parse("dog -y hmac-sha256:k:c2VjcmV0 example.com").question.name, "example.com")
        XCTAssertNil(Question.parse("example.com", types: types, servers: []))
    }

    /// What the app shows can be pasted back.
    func testRoundTrip() throws {
        let server = Server(name: "ns.example", address: "ns.example", port: "8853", pins: ["AAAA"])
        let q = Question(name: "example.net", type: "DS", server: server, transport: .doq, flags: Set(Flag.allCases), privacy: .strict,
                         chase: true, family: .v6, opcode: .notify, bufsize: "1232", timeout: "2", tries: "1", errorAgent: "er.example")
        let line = try XCTUnwrap(q.command()).line
        let back = try XCTUnwrap(Question.parse(line, types: types, servers: [server]))
        XCTAssertEqual(back.question, q)
        XCTAssertEqual(back.ignored, [])
    }

    func testProblems() {
        var q = Question(name: "example.net", privacy: .strict)
        XCTAssertEqual(q.problem?.blocks, false)
        q.transport = .dot
        XCTAssertNil(q.problem)
        q.server = Server(address: "192.0.2.53", pins: ["AAAA"])
        XCTAssertNil(q.problem)
        q.transport = .udp
        XCTAssertEqual(q.problem?.blocks, true)
        q.server = nil
        q.transport = .auto
        XCTAssertNil(q.problem)
        q.chase = true
        XCTAssertEqual(q.problem?.blocks, true)
    }
}
