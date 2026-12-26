//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import XCTest
@testable import dogPhone

final class KeychainTests: XCTestCase {
    func testSecretIsKeptReplacedAndRemoved() {
        let id = Server().id
        XCTAssertNil(Keychain.secret(for: id))
        XCTAssertTrue(Keychain.setSecret("Zmlyc3Q=", for: id))
        XCTAssertEqual(Keychain.secret(for: id), "Zmlyc3Q=")
        XCTAssertTrue(Keychain.setSecret("c2Vjb25k", for: id))
        XCTAssertEqual(Keychain.secret(for: id), "c2Vjb25k")
        XCTAssertTrue(Keychain.setSecret("", for: id))
        XCTAssertNil(Keychain.secret(for: id))
    }
}
