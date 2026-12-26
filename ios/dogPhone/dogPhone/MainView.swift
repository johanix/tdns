//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import SwiftUI

/// The answer on top, the controls under the thumb.
struct MainView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        ScrollView {
            ResultView()
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(16)
        }
        .scrollDismissesKeyboard(.interactively)
        .defaultScrollAnchor(.top)
        .safeAreaInset(edge: .top, spacing: 0) { TopBar() }
        .safeAreaInset(edge: .bottom, spacing: 0) { Dock() }
        .environment(\.openURL, OpenURLAction { url in
            guard url.scheme == lookupScheme, let name = url.path().removingPercentEncoding else { return .systemAction }
            model.ask(about: name)
            return .handled
        })
        .sheet(item: $model.sheet) { sheet in
            switch sheet {
            case .servers: ServersSheet()
            case .types: TypesSheet()
            case .options: OptionsSheet()
            case .history: HistorySheet()
            }
        }
    }
}

struct TopBar: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack(spacing: 8) {
            Button { model.sheet = .servers } label: {
                VStack(alignment: .leading, spacing: 1) {
                    Text(model.question.server?.title ?? "System resolver").font(.subheadline.weight(.semibold))
                    Text(model.question.server.map(detail) ?? "from this network")
                        .font(.caption.monospaced()).foregroundStyle(.secondary)
                }
                .lineLimit(1)
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                .padding(.horizontal, 12).padding(.vertical, 3)
                .background(.quaternary.opacity(0.6), in: .rect(cornerRadius: 10))
            }
            .buttonStyle(.plain)
            .accessibilityHint("Chooses the server to ask")
            Button("History") { model.sheet = .history }.frame(minHeight: 44)
            Button(model.raw ? "Cards" : "Raw") { model.raw.toggle() }.frame(minWidth: 44, minHeight: 44)
        }
        .font(.subheadline.weight(.semibold))
        .padding(.horizontal, 16).padding(.vertical, 6)
        .background(.bar)
        .overlay(alignment: .bottom) { Divider() }
    }

    private func detail(_ s: Server) -> String {
        s.address + (s.port.isEmpty ? "" : " port " + s.port)
    }
}

struct Dock: View {
    @Environment(AppModel.self) private var model
    @FocusState private var typing: Bool
    @State private var copied = false
    @State private var text = ""

    var body: some View {
        VStack(spacing: 8) {
            banner
            transports
            chips
            if typing { suggestions }
            entry
            command
        }
        .padding(.vertical, 10)
        .background(.bar)
        .overlay(alignment: .top) { Divider() }
        .onAppear { if model.shown == nil { typing = true } }
    }

    @ViewBuilder private var banner: some View {
        if let notice = model.notice {
            Banner(text: notice, action: "OK") { model.notice = nil }.padding(.horizontal, 12)
        } else if let problem = model.question.problem {
            Banner(text: problem.text, action: problem.fix.map { "Use " + $0.label }) {
                if let fix = problem.fix { model.question.transport = fix }
            }
            .padding(.horizontal, 12)
        }
    }

    private var transports: some View {
        HStack(spacing: 0) {
            ForEach(Transport.allCases) { t in
                let on = model.question.transport == t
                Button { model.question.transport = t } label: {
                    Text(t.label)
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(on ? (t.isPlain ? Color.primary : .green) : .secondary)
                        .frame(maxWidth: .infinity, minHeight: 40)
                        .background(on ? Color(.systemBackground) : .clear, in: .rect(cornerRadius: 8))
                        .contentShape(.rect)
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(on ? .isSelected : [])
            }
        }
        .padding(2)
        .background(.quaternary, in: .rect(cornerRadius: 10))
        .padding(.horizontal, 12)
    }

    private var chips: some View {
        ScrollView(.horizontal) {
            HStack(spacing: 6) {
                ChipButton(title: "All", on: false) { model.sheet = .options }
                    .accessibilityLabel("All options")
                // The chosen ones in their order; others only while they are on.
                ForEach(model.settings.chips + Chip.allCases.filter { !model.settings.chips.contains($0) && model.isOn($0) }) { chip in
                    ChipButton(title: model.title(chip), on: model.isOn(chip)) { model.toggle(chip) }
                }
            }
            .padding(.horizontal, 12)
        }
        .scrollIndicators(.hidden)
    }

    private var suggestions: some View {
        ScrollView(.horizontal) {
            HStack(spacing: 6) {
                let found = model.suggestions
                ForEach(found) { s in
                    ChipButton(title: s.tail, on: false, mono: true) { model.take(s.full) }
                }
                if found.isEmpty {
                    ForEach(["_dns.", "_dmarc.", "_443._tcp.", "www."].filter { !model.question.name.hasPrefix($0) }, id: \.self) { p in
                        ChipButton(title: p, on: false, mono: true) { model.take(p + model.question.name) }
                    }
                }
            }
            .padding(.horizontal, 12)
        }
        .scrollIndicators(.hidden)
    }

    private var entry: some View {
        HStack(spacing: 8) {
            Button { model.sheet = .types } label: {
                Text(model.question.type)
                    .font(.subheadline.monospaced().weight(.semibold))
                    .padding(.horizontal, 10)
                    .frame(minWidth: 58, minHeight: 48)
                    .background(.quaternary, in: .rect(cornerRadius: 11))
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Record type \(model.question.type)")

            TextField("name or address", text: $text)
                // The model may change what was typed. A field keeps its own
                // text while it reports a key, so the change comes after.
                .onChange(of: text) {
                    if text != model.question.name { model.typed(text) }
                    if text != model.question.name { text = model.question.name }
                }
                .onChange(of: model.question.name, initial: true) { text = model.question.name }
                .font(nameFont)
                .focused($typing)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.webSearch)
                .submitLabel(.go)
                // Once the field is done with the key: the name may change. The
                // last character may not have been reported yet.
                .onSubmit {
                    Task {
                        if text != model.question.name { model.typed(text) }
                        model.ask()
                    }
                }
                .background(alignment: .leading) { ghost }
                .overlay(alignment: .trailing) { clear }
                .padding(.horizontal, 10)
                .frame(height: 48)
                .overlay { RoundedRectangle(cornerRadius: 11).stroke(.tint, lineWidth: 1.5) }

            Button { model.running ? model.stop() : submit() } label: {
                Text(model.running ? "Stop" : "Ask")
                    .fontWeight(.semibold)
                    .foregroundStyle(.white)
                    .frame(width: 58, height: 48)
                    .background(model.running ? Color.red : .accentColor, in: .rect(cornerRadius: 11))
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 12)
    }

    private let nameFont = Font.system(size: 16, weight: .medium, design: .monospaced)

    /// The suggestion, after the typed text. A long name scrolls in the field,
    /// and the two would not line up.
    @ViewBuilder private var ghost: some View {
        if typing && model.question.name.count + model.ghost.count <= 20 && !model.ghost.isEmpty {
            (Text(model.question.name).foregroundStyle(.clear) + Text(model.ghost).foregroundStyle(.secondary))
                .font(nameFont)
                .lineLimit(1)
                .fixedSize()
                .accessibilityHidden(true)
        }
    }

    @ViewBuilder private var clear: some View {
        if typing && !model.question.name.isEmpty {
            Button { model.typed("") } label: {
                Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary).frame(width: 32, height: 44)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Clear the name")
        }
    }

    private var command: some View {
        HStack(spacing: 8) {
            ScrollView(.horizontal) {
                Text(model.commandLine).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1)
            }
            .scrollIndicators(.hidden)
            Button(copied ? "Copied" : "Copy") {
                UIPasteboard.general.string = model.commandLine
                copied = true
                Task {
                    try? await Task.sleep(for: .seconds(1.5))
                    copied = false
                }
            }
            .font(.footnote.weight(.semibold))
            .accessibilityLabel("Copy the command")
        }
        .padding(.horizontal, 14)
    }

    private func submit() {
        typing = false
        model.ask()
    }
}

struct Banner: View {
    var text: String
    var action: String?
    var perform: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Text(text).font(.footnote).frame(maxWidth: .infinity, alignment: .leading)
            if let action {
                Button(action, action: perform).font(.footnote.weight(.bold)).frame(minHeight: 32)
            }
        }
        .padding(.horizontal, 10).padding(.vertical, 5)
        .background(.orange.opacity(0.18), in: .rect(cornerRadius: 9))
    }
}

struct ChipButton: View {
    var title: String
    var on: Bool
    var mono = false
    var action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(mono ? .footnote.monospaced() : .footnote.weight(.medium))
                .foregroundStyle(on ? .white : .primary)
                .padding(.horizontal, 12)
                .frame(minHeight: 36)
                .background(on ? AnyShapeStyle(.tint) : AnyShapeStyle(.quaternary.opacity(mono ? 1 : 0.5)), in: .rect(cornerRadius: 9))
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(on ? .isSelected : [])
    }
}
