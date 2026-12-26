//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import Observation
import SwiftUI

/// The options on the chip row.
enum Chip: String, CaseIterable, Codable, Identifiable {
    case dnssec, privacy, chase, noRecursion, oots, checkingDisabled, authenticData, compact, deleg

    var id: String { rawValue }

    var flag: Flag? {
        switch self {
        case .dnssec: .dnssec
        case .noRecursion: .noRecursion
        case .oots: .oots
        case .checkingDisabled: .checkingDisabled
        case .authenticData: .authenticData
        case .compact: .compact
        case .deleg: .deleg
        case .privacy, .chase: nil
        }
    }

    var title: String {
        switch self {
        case .dnssec: "DNSSEC"
        case .privacy: "Privacy"
        case .chase: "Chase"
        case .noRecursion: "No recursion"
        case .oots: "OOTS"
        case .checkingDisabled: "CD"
        case .authenticData: "AD"
        case .compact: "Compact"
        case .deleg: "DELEG"
        }
    }

    var option: String {
        switch self {
        case .privacy: "+pr"
        case .chase: "+sigchase"
        default: flag!.rawValue
        }
    }

    var explanation: String {
        switch self {
        case .dnssec: "Return the signatures too"
        case .privacy: "Ask the resolver to use encrypted transports: strict or opportunistic"
        case .chase: "Validate the chain of trust from the root down"
        case .noRecursion: "Ask only for what the server itself knows"
        case .oots: "Ask for the server’s transport signal"
        case .checkingDisabled: "Return answers that fail validation too"
        case .authenticData: "Set the AD bit in the query"
        case .compact: "Accept compact denial of existence"
        case .deleg: "Say that DELEG is understood"
        }
    }
}

@MainActor @Observable
final class AppModel {
    enum Sheet: String, Identifiable {
        case servers, types, options, history
        var id: String { rawValue }
    }

    struct Shown {
        var question: Question
        var response: Response
    }

    var question = Question() { didSet { if question != oldValue { notice = nil } } }
    var shown: Shown?
    var raw = false
    var sheet: Sheet?
    var notice: String?
    private(set) var running = false

    var settings: Settings { didSet { if settings != oldValue { Storage.save(settings, to: "settings.json", backedUp: true) } } }
    private(set) var memory: Memory { didSet { if memory != oldValue { Storage.save(memory, to: "memory.json", backedUp: false) } } }

    private var task: Task<Void, Never>?
    private var reading: Task<Void, Never>?
    private var typeWasSuggested = false

    init() {
        settings = Storage.load(Settings.self, from: "settings.json") ?? Settings()
        memory = Storage.load(Memory.self, from: "memory.json") ?? Memory()
    }

    // MARK: the controls

    var suggestions: [NameBook.Suggestion] { Array(memory.names.suggestions(for: question.name).prefix(6)) }

    /// The rest of the best suggestion, in grey after what is typed.
    var ghost: String {
        guard let first = suggestions.first, first.completes else { return "" }
        return String(first.full.dropFirst(question.name.count))
    }

    var commandLine: String {
        var q = question
        if Self.isCommand(q.name) { return q.name }
        if q.name.isEmpty && q.transport != .auto {
            q.name = "name"
            return q.command()?.line.replacing(" name.", with: " name") ?? "dog"
        }
        return q.command()?.line ?? "dog"
    }

    /// What the name field was changed to: a space takes the suggestion, and a
    /// pasted command sets the controls.
    func typed(_ text: String) {
        let pasted = text.count > question.name.count + 1
        reading?.cancel()
        if Self.isCommand(text) {
            question.name = text
            // Fast typing comes in pieces as a paste does, but does not stop.
            // A command that is typed is read when it is asked.
            if pasted {
                reading = Task {
                    try? await Task.sleep(for: .milliseconds(400))
                    if !Task.isCancelled { _ = readCommand() }
                }
            }
            return
        }
        if text.hasSuffix(" ") && !Self.isCommand(text + " ") {
            question.name = String(text.dropLast())
            if let first = suggestions.first, first.completes { question.name = first.full }
        } else {
            question.name = text
        }
        suggestType()
    }

    private static func isCommand(_ text: String) -> Bool {
        ["dog ", "dig "].contains(where: text.lowercased().hasPrefix)
    }

    /// Sets the controls from a command in the name field. False if it had
    /// parts that were left out.
    private func readCommand() -> Bool {
        guard let (parsed, ignored) = Question.parse(question.name, types: Set(Dog.types), servers: settings.servers)
        else { return true }
        question = parsed
        typeWasSuggested = false
        if !ignored.isEmpty { notice = "Left out: " + ignored.joined(separator: ", ") }
        return ignored.isEmpty
    }

    func take(_ name: String) {
        question.name = name
        suggestType()
    }

    private func suggestType() {
        if let type = typeSuggested(by: question.name) {
            if question.type == "A" || typeWasSuggested {
                question.type = type
                typeWasSuggested = true
            }
        } else if typeWasSuggested {
            question.type = "A"
            typeWasSuggested = false
        }
    }

    func choose(type: String) {
        question.type = type
        typeWasSuggested = false
    }

    func isOn(_ chip: Chip) -> Bool {
        switch chip {
        case .privacy: question.privacy != .off
        case .chase: question.chase
        default: question.flags.contains(chip.flag!)
        }
    }

    func title(_ chip: Chip) -> String {
        chip == .privacy && question.privacy != .off ? "Privacy: " + question.privacy.rawValue : chip.title
    }

    func toggle(_ chip: Chip) {
        switch chip {
        case .privacy:
            let all = Privacy.allCases
            question.privacy = all[(all.firstIndex(of: question.privacy)! + 1) % all.count]
        case .chase:
            question.chase.toggle()
        default:
            question.flags.formSymmetricDifference([chip.flag!])
        }
    }

    // MARK: asking

    func ask() {
        reading?.cancel()
        if !readCommand() { return }
        question.name = question.name.trimmingCharacters(in: .whitespaces)
        if let problem = question.problem, problem.blocks { return }
        let asked = question
        let secret = asked.server.flatMap { $0.tsigName.isEmpty ? nil : Keychain.secret(for: $0.id) }
        if let server = asked.server, !server.tsigName.isEmpty, secret == nil {
            notice = "The TSIG secret of \(server.title) is not on this phone. Edit the server to enter it."
            return
        }
        guard let (request, _) = asked.command(tsigSecret: secret) else {
            notice = asked.name.isEmpty ? "Type a name or an address first." : "That is not a domain name or an address."
            return
        }
        notice = nil
        task?.cancel()
        running = true
        task = Task {
            let response = await Dog.run(request)
            // Another question has taken over, or Stop was pressed.
            if Task.isCancelled { return }
            shown = Shown(question: asked, response: response)
            running = false
            remember(asked, response)
        }
    }

    func stop() {
        task?.cancel()
        running = false
    }

    func ask(about name: String, type: String = "A") {
        question.name = name.hasSuffix(".") && name.count > 1 ? String(name.dropLast()) : name
        question.type = type
        typeWasSuggested = false
        ask()
    }

    func load(_ asked: Memory.Asked) {
        question = asked.question
        typeWasSuggested = false
    }

    func use(_ endpoint: Response.Endpoint) {
        guard let transport = Transport(rawValue: endpoint.transport) else { return }
        let standard = ["udp": 53, "tcp": 53, "dot": 853, "doq": 853, "doh": 443][endpoint.transport]
        var server = Server(name: endpoint.name ?? endpoint.address, address: endpoint.address)
        if endpoint.port != standard { server.port = String(endpoint.port) }
        if let path = endpoint.path, path != "/dns-query" { server.path = path }
        // What discovery verified stays verified.
        if let pin = endpoint.pin { server.pins = [pin] }
        if question.server?.address != server.address || !server.pins.isEmpty || !server.port.isEmpty || !server.path.isEmpty {
            question.server = server
        }
        question.transport = transport
        if !question.name.isEmpty { ask() }
    }

    private func remember(_ asked: Question, _ response: Response) {
        guard !settings.privateMode, response.answer != nil || response.chain != nil || response.discovery != nil else { return }
        memory.remember(asked)
        if let a = response.answer, ["NOERROR", "NXDOMAIN"].contains(a.rcode) {
            memory.names.learn(asked.name, zone: a.zone, exists: a.rcode == "NOERROR")
        } else if let c = response.chain {
            let missing = c.steps.contains { $0.answer && $0.lines == ["There is no such name."] }
            memory.names.learn(asked.name, zone: c.zone, exists: !missing)
        }
    }

    func forget(zone: String) { memory.names.forget(zone: zone) }
    func forget(_ asked: Memory.Asked) { memory.history.removeAll { $0.id == asked.id } }
    func forgetEverything() { memory = Memory() }

    // MARK: servers

    func save(_ server: Server) {
        if let i = settings.servers.firstIndex(where: { $0.id == server.id }) {
            settings.servers[i] = server
        } else {
            settings.servers.append(server)
        }
        question.server = server
    }

    func remove(_ server: Server) {
        settings.servers.removeAll { $0.id == server.id }
        if !Keychain.setSecret("", for: server.id) { notice = "The TSIG secret of \(server.title) could not be removed." }
        if question.server?.id == server.id { question.server = nil }
    }
}
