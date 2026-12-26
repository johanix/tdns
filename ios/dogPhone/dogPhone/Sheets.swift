//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import SwiftUI

struct TypesSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var search = ""

    private static let groups: [(String, [String])] = [
        ("Common", ["A", "AAAA", "MX", "NS", "SOA", "TXT", "CNAME", "PTR"]),
        ("Services", ["HTTPS", "SVCB", "SRV", "CAA", "TLSA"]),
        ("DNSSEC", ["DS", "DNSKEY", "CDS", "CDNSKEY", "NSEC", "NSEC3PARAM", "RRSIG"]),
        ("TDNS", ["DSYNC", "DELEG", "HSYNC3", "HSYNCPARAM", "CHUNK", "JWK"]),
    ]

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    if search.isEmpty {
                        ForEach(Self.groups, id: \.0) { group in
                            row(group.0, group.1.filter(Dog.types.contains))
                        }
                        let shown = Set(Self.groups.flatMap(\.1))
                        row("Others", Dog.types.filter { !shown.contains($0) })
                    } else {
                        row("", Dog.types.filter { $0.localizedCaseInsensitiveContains(search) })
                    }
                }
                .padding(16)
            }
            .navigationTitle("Record type")
            .navigationBarTitleDisplayMode(.inline)
            .searchable(text: $search, placement: .navigationBarDrawer(displayMode: .always))
            .textInputAutocapitalization(.characters)
            .autocorrectionDisabled()
            .toolbar { Button("Done") { dismiss() } }
        }
    }

    private func row(_ title: String, _ types: [String]) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            if !title.isEmpty { Text(title).font(.caption.weight(.semibold)).foregroundStyle(.secondary) }
            Wrap {
                ForEach(types, id: \.self) { t in
                    ChipButton(title: t, on: t == model.question.type) {
                        model.choose(type: t)
                        dismiss()
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct OptionsSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        @Bindable var model = model
        NavigationStack {
            Form {
                Section {
                    ForEach(Chip.allCases) { chip in
                        HStack(spacing: 12) {
                            let pinned = model.settings.chips.contains(chip)
                            Button { pin(chip) } label: {
                                Image(systemName: pinned ? "star.fill" : "star").frame(width: 28, height: 44)
                            }
                            .accessibilityLabel(pinned ? "Remove \(chip.title) from the main screen" : "Show \(chip.title) on the main screen")
                            VStack(alignment: .leading, spacing: 2) {
                                Text(chip.title) + Text("  " + chip.option).font(.footnote.monospaced()).foregroundStyle(.secondary)
                                Text(chip.explanation).font(.caption).foregroundStyle(.secondary)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            if chip == .privacy {
                                Picker("Privacy", selection: $model.question.privacy) {
                                    ForEach(Privacy.allCases, id: \.self) { Text($0.rawValue.capitalized).tag($0) }
                                }
                                .labelsHidden()
                            } else {
                                Toggle(chip.title, isOn: Binding { model.isOn(chip) } set: { if $0 != model.isOn(chip) { model.toggle(chip) } })
                                    .labelsHidden()
                            }
                        }
                        .buttonStyle(.borderless)
                    }
                } footer: {
                    Text("The starred options are on the main screen.")
                }
                Section("Advanced") {
                    Picker("Address family", selection: $model.question.family) {
                        Text("Any").tag(Family.any)
                        Text("IPv4 only").tag(Family.v4)
                        Text("IPv6 only").tag(Family.v6)
                    }
                    field("UDP size, bytes", $model.question.bufsize)
                    field("Timeout, seconds", $model.question.timeout)
                    field("Tries", $model.question.tries)
                    LabeledContent("Error reporting agent") {
                        TextField("none", text: $model.question.errorAgent)
                            .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
                            .multilineTextAlignment(.trailing)
                    }
                    Picker("Opcode", selection: $model.question.opcode) {
                        ForEach(Opcode.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                    Toggle("Auto uses verified endpoints only", isOn: $model.question.ddrStrict)
                }
            }
            .navigationTitle("All options")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Done") { dismiss() } }
        }
    }

    private func field(_ title: String, _ value: Binding<String>) -> some View {
        LabeledContent(title) {
            TextField("default", text: Binding { value.wrappedValue } set: { value.wrappedValue = $0.filter(\.isNumber) })
                .keyboardType(.numberPad).multilineTextAlignment(.trailing)
        }
    }

    private func pin(_ chip: Chip) {
        if let i = model.settings.chips.firstIndex(of: chip) {
            model.settings.chips.remove(at: i)
        } else {
            model.settings.chips.append(chip)
        }
    }
}

struct HistorySheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var confirming = false

    var body: some View {
        @Bindable var model = model
        NavigationStack {
            List {
                Section {
                    ForEach(model.memory.history) { asked in
                        Button {
                            model.load(asked)
                            dismiss()
                        } label: {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(asked.question.name.isEmpty ? "Transports" : "\(asked.question.name)  \(asked.question.type)")
                                    .font(.subheadline.monospaced().weight(.medium)).foregroundStyle(.primary)
                                Text(asked.question.command()?.line ?? "").font(.caption.monospaced()).foregroundStyle(.secondary)
                                Text(asked.date, format: .relative(presentation: .named)).font(.caption).foregroundStyle(.secondary)
                            }
                            .lineLimit(2)
                        }
                        .foregroundStyle(.primary)
                        .swipeActions { Button("Forget", role: .destructive) { model.forget(asked) } }
                    }
                }
                Section("Learned domains") {
                    ForEach(model.memory.names.zones, id: \.self) { zone in
                        Text(zone).font(.subheadline.monospaced())
                            .swipeActions { Button("Forget", role: .destructive) { model.forget(zone: zone) } }
                    }
                }
                Section {
                    Toggle("Private mode", isOn: $model.settings.privateMode)
                    Button("Forget everything", role: .destructive) { confirming = true }
                } footer: {
                    Text("History and learned names stay on this phone, and are not in its backups. In private mode nothing is added to them.")
                }
            }
            .overlay {
                if model.memory.history.isEmpty && model.memory.names.zones.isEmpty {
                    Text("Nothing asked yet").foregroundStyle(.secondary).padding(.bottom, 200)
                }
            }
            .confirmationDialog("Forget the history and all learned names?", isPresented: $confirming, titleVisibility: .visible) {
                Button("Forget everything", role: .destructive) { model.forgetEverything() }
            }
            .navigationTitle("History")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Done") { dismiss() } }
        }
    }
}

struct ServersSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var editing: Server?
    @State private var resolvers: [String] = []

    var body: some View {
        NavigationStack {
            List {
                Section {
                    row("System resolver", resolvers.isEmpty ? "from this network" : resolvers.joined(separator: ", "), nil)
                }
                Section {
                    ForEach(model.settings.servers) { server in
                        row(server.title, detail(server), server)
                            .swipeActions {
                                Button("Delete", role: .destructive) { model.remove(server) }
                                Button("Edit") { editing = server }
                            }
                    }
                    if let server = model.question.server, !model.settings.servers.contains(where: { $0.id == server.id }) {
                        row(server.title, detail(server) + " · not saved", server)
                    }
                    Button("Add a server") { editing = Server() }
                }
            }
            .navigationTitle("Ask which server?")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Done") { dismiss() } }
            .navigationDestination(item: $editing) { ServerEditor(server: $0) }
            .onAppear { resolvers = Dog.systemResolvers() }
        }
    }

    private func detail(_ s: Server) -> String {
        var parts = [s.address + (s.port.isEmpty ? "" : " port " + s.port)]
        if !s.pins.isEmpty { parts.append("pinned") }
        if s.tlsa { parts.append("TLSA") }
        if !s.tsigName.isEmpty { parts.append("TSIG") }
        return parts.joined(separator: " · ")
    }

    private func row(_ title: String, _ detail: String, _ server: Server?) -> some View {
        HStack {
            Button {
                model.question.server = server
                dismiss()
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(title)
                        Text(detail).font(.caption.monospaced()).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if model.question.server?.id == server?.id { Image(systemName: "checkmark").foregroundStyle(.tint) }
                }
                .contentShape(.rect)
            }
            .buttonStyle(.plain)
            if let server {
                Button { editing = server } label: { Image(systemName: "info.circle").frame(width: 36, height: 44) }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("Edit \(server.title)")
            }
        }
    }
}

struct ServerEditor: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State var server: Server
    @State private var secret = ""
    @State private var fetched: String?
    @State private var problem: String?
    @State private var pinTransport = Transport.dot
    @State private var fetching: Task<Void, Never>?

    var body: some View {
        Form {
            Section {
                TextField("Name", text: $server.name)
                plain("Address or host name", $server.address)
                TextField("Port, if not the standard one", text: $server.port).keyboardType(.numberPad)
                plain("DoH path, if not /dns-query", $server.path)
            } footer: {
                Text("A port given here is used for every transport.")
            }
            Section {
                ForEach(server.pins, id: \.self) { Text($0).font(.caption.monospaced()) }
                    .onDelete { server.pins.remove(atOffsets: $0) }
                Picker("Get it over", selection: $pinTransport) {
                    ForEach([Transport.dot, .doh, .h3, .doq]) { Text($0.label).tag($0) }
                }
                if let fetched {
                    Text(fetched).font(.caption.monospaced()).textSelection(.enabled)
                    if !server.pins.contains(fetched) {
                        Button("Keep this pin") {
                            server.pins.append(fetched)
                            self.fetched = nil
                        }
                    }
                }
                Button(fetching == nil ? "Get the pin from the server" : "Asking the server") { getPin() }
                    .disabled(server.address.isEmpty || fetching != nil)
                Toggle("Check against its TLSA record", isOn: $server.tlsa)
            } header: {
                Text("Certificate")
            } footer: {
                Text("Without a pin or TLSA the connection is encrypted, but the server’s certificate is not verified. The first time, compare the pin with one you got in another way.")
            }
            Section("TSIG key") {
                plain("Key name", $server.tsigName)
                Picker("Algorithm", selection: $server.tsigAlgorithm) {
                    ForEach(["hmac-sha256", "hmac-sha384", "hmac-sha512", "hmac-sha224", "hmac-sha1"], id: \.self) { Text($0) }
                }
                SecureField("Secret, base64", text: $secret)
            }
            if let problem { Text(problem).foregroundStyle(.red) }
        }
        .navigationTitle(server.title.isEmpty ? "New server" : server.title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { Button("Save") { save() }.disabled(server.address.isEmpty) }
        .onAppear { secret = Keychain.secret(for: server.id) ?? "" }
        .onDisappear { fetching?.cancel() }
    }

    private func plain(_ title: String, _ text: Binding<String>) -> some View {
        TextField(title, text: text)
            .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL)
    }

    private func getPin() {
        problem = nil
        var request = Request(args: ["@" + server.address, pinTransport.option!, "+showpin"])
        request.port = server.port
        fetching = Task {
            let response = await Dog.run(request)
            if Task.isCancelled { return }
            fetched = response.pin
            problem = response.pin == nil ? response.error ?? "The server gave no certificate." : nil
            fetching = nil
        }
    }

    private func save() {
        server.address = server.address.trimmingCharacters(in: .whitespaces)
        if !DomainName.isAddress(server.address) && DomainName.ascii(server.address) == nil {
            problem = "\(server.address) is not an address or a host name."
        } else if !server.port.isEmpty && UInt16(server.port) == nil {
            problem = "\(server.port) is not a port."
        } else if !server.tsigName.isEmpty && Data(base64Encoded: secret)?.isEmpty != false {
            problem = "The TSIG secret is not base64."
        } else if !Keychain.setSecret(server.tsigName.isEmpty ? "" : secret, for: server.id) {
            problem = "The TSIG secret could not be stored."
        } else {
            model.save(server)
            dismiss()
        }
    }
}
