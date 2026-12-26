//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import Foundation
import Security

/// What the user has set up. It goes into the phone's backups.
struct Settings: Codable, Equatable {
    var servers = [
        Server(name: "Quad9", address: "9.9.9.9"),
        Server(name: "Cloudflare", address: "1.1.1.1"),
        Server(name: "Google", address: "8.8.8.8"),
    ]
    var chips: [Chip] = [.dnssec, .privacy, .chase, .noRecursion, .oots]
    var privateMode = false
}

/// What the app has learned. It stays on the phone, out of the backups.
struct Memory: Codable, Equatable {
    struct Asked: Codable, Equatable, Identifiable {
        var id = UUID()
        var question: Question
        var date: Date
    }

    var history: [Asked] = []
    var names = NameBook()

    mutating func remember(_ question: Question, at now: Date = .now) {
        history.removeAll { $0.question == question }
        history.insert(Asked(question: question, date: now), at: 0)
        history = Array(history.prefix(100))
    }
}

enum Storage {
    private static func url(_ file: String) -> URL { URL.applicationSupportDirectory.appending(path: file) }

    static func load<T: Decodable>(_ type: T.Type, from file: String) -> T? {
        guard let data = try? Data(contentsOf: url(file)) else { return nil }
        return try? JSONDecoder().decode(type, from: data)
    }

    static func save(_ value: some Encodable, to file: String, backedUp: Bool) {
        do {
            try FileManager.default.createDirectory(at: .applicationSupportDirectory, withIntermediateDirectories: true)
            var url = url(file)
            try JSONEncoder().encode(value).write(to: url, options: [.atomic, .completeFileProtection])
            var values = URLResourceValues()
            values.isExcludedFromBackup = !backedUp
            try url.setResourceValues(values)
        } catch {
            NSLog("dogPhone: cannot save %@: %@", file, String(describing: error))
        }
    }
}

/// The TSIG secrets, by server.
enum Keychain {
    private static func query(_ id: UUID) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: "tsig", kSecAttrAccount: id.uuidString]
    }

    static func secret(for id: UUID) -> String? {
        var q = query(id)
        q[kSecReturnData] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess, let data = item as? Data else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    /// Stores the secret, or removes it when it is empty. False if it failed.
    static func setSecret(_ secret: String, for id: UUID) -> Bool {
        let removed = SecItemDelete(query(id) as CFDictionary)
        guard removed == errSecSuccess || removed == errSecItemNotFound else { return false }
        if secret.isEmpty { return true }
        var q = query(id)
        q[kSecValueData] = Data(secret.utf8)
        q[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(q as CFDictionary, nil) == errSecSuccess
    }
}
