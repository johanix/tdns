//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import XCTest
@testable import dogPhone

final class NameBookTests: XCTestCase {
    private func full(_ book: NameBook, _ typed: String) -> [String] { book.suggestions(for: typed).map(\.full) }

    func testTheZoneCompletesANewName() {
        var book = NameBook()
        book.learn("foobar.example.net", zone: "example.net.", exists: true)
        XCTAssertEqual(full(book, "barfoo.ex"), ["barfoo.example.net"])
        XCTAssertEqual(full(book, "barfoo."), ["barfoo.example.net"])
        XCTAssertEqual(full(book, "foo"), ["foobar.example.net"])
        XCTAssertEqual(full(book, "barfoo.example.net"), [])
        XCTAssertEqual(full(book, ""), [])
        XCTAssertEqual(book.suggestions(for: "barfoo.").first?.completes, false)
    }

    func testTheOneUsedMostComesFirst() {
        var book = NameBook()
        book.learn("www.example.org", zone: "example.org.", exists: true)
        for _ in 1...3 { book.learn("www.example.net", zone: "example.net.", exists: true) }
        XCTAssertEqual(full(book, "a.ex"), ["a.example.net", "a.example.org"])
        // Long ago counts for less.
        book.learn("www.example.org", zone: "example.org.", exists: true, at: .now + 90 * 86400)
        XCTAssertEqual(book.suggestions(for: "a.ex", at: .now + 90 * 86400).first?.full, "a.example.org")
    }

    func testWhatIsNotLearned() {
        var book = NameBook()
        book.learn("tpyo.example.net", zone: "example.net.", exists: false)
        XCTAssertEqual(book.entries.map(\.name), ["example.net"])
        book = NameBook()
        book.learn("exmaple.net", zone: "net.", exists: false)
        book.learn("192.0.2.1", zone: nil, exists: true)
        book.learn("1.2.0.192.in-addr.arpa", zone: nil, exists: true)
        XCTAssertEqual(book.entries, [])
    }

    func testTheZoneIsGuessedWithoutAnSOA() {
        for (name, zone) in ["www.example.net": "example.net", "example.net": "example.net", "a.b.example.net": "b.example.net",
                             "_443._tcp.www.example.net": "www.example.net", "net": ""] {
            XCTAssertEqual(NameBook.likelyZone(of: name), zone, name)
        }
    }

    func testForget() {
        var book = NameBook()
        book.learn("www.example.net", zone: "example.net.", exists: true)
        book.learn("notexample.net", zone: "notexample.net.", exists: true)
        book.forget(zone: "example.net")
        XCTAssertEqual(book.entries.map(\.name), ["notexample.net"])
    }

    func testTypes() {
        for (name, type) in ["_dns.example.net": "SVCB", "_443._tcp.example.net": "TLSA", "_dmarc.example.net": "TXT",
                             "s1._domainkey.example.net": "TXT", "192.0.2.1": "PTR", "www.example.net": nil, "_dns": nil] {
            XCTAssertEqual(typeSuggested(by: name), type, name)
        }
    }

    func testSignaturesFollowWhatTheyCover() {
        func record(_ type: String, covers: String? = nil) -> Response.Record {
            Response.Record(name: "a.", type: type, ttl: 1, data: "",
                            signature: covers.map { .init(covers: $0, signer: "a.", algorithm: "", keyTag: 1, expires: 0) })
        }
        let folded = SectionView.fold([record("SOA"), record("RRSIG", covers: "NSEC"), record("NSEC"), record("RRSIG", covers: "SOA"),
                                       record("RRSIG", covers: "A")])
        XCTAssertEqual(folded.map { $0.record.signature?.covers ?? $0.record.type }, ["SOA", "SOA", "NSEC", "NSEC", "A"])
    }

    /// The library is linked and answers, without the network.
    func testTheGoLibrary() async {
        XCTAssertTrue(Dog.types.contains("DSYNC"))
        let r = await Dog.run(Request(args: ["@192.0.2.1", "example.net", "+nosuchoption"]))
        XCTAssertNotNil(r.error)
        XCTAssertTrue(r.text.contains("Unknown option"))
    }
}
