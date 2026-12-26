//  Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se

import SwiftUI

/// Links of this scheme are names to look up next.
let lookupScheme = "dogphone-lookup"

struct ResultView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if model.running {
                HStack(spacing: 8) {
                    ProgressView()
                    Text("Asking \(model.question.server?.title ?? "the system resolver")").foregroundStyle(.secondary)
                }
            }
            if let shown = model.shown {
                content(shown.response, shown.question).opacity(model.running ? 0.45 : 1)
            } else if !model.running {
                Text("Ask for a name below. The names you ask about are remembered on this phone and complete the next ones.")
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private func content(_ r: Response, _ q: Question) -> some View {
        if model.raw {
            Notes(lines: r.warnings, color: .orange)
            ScrollView(.horizontal) {
                Text(r.text.isEmpty ? (r.error ?? "") : r.text)
                    .font(.system(size: 11, design: .monospaced))
                    .textSelection(.enabled)
                    .fixedSize()
            }
        } else {
            if let error = r.error {
                Text(q.name.isEmpty ? "Error" : "\(q.name) \(q.type)").font(.headline.monospaced())
                Notes(lines: [error], color: .red)
            }
            Notes(lines: r.notes, color: .orange)
            if let d = r.discovery { DiscoveryView(discovery: d) }
            if let c = r.chain { ChainView(chain: c, question: q) }
            if let a = r.answer { AnswerView(answer: a, question: q) }
        }
    }
}

struct Notes: View {
    var lines: [String]
    var color: Color

    var body: some View {
        if !lines.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(Array(lines.enumerated()), id: \.offset) { Text($0.element).font(.footnote) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(10)
            .background(color.opacity(0.15), in: .rect(cornerRadius: 9))
            .textSelection(.enabled)
        }
    }
}

struct Pill: View {
    var text: String
    var color: Color?

    var body: some View {
        Text(text)
            .font(.caption.monospaced().weight(.semibold))
            .foregroundStyle(color ?? .primary)
            .padding(.horizontal, 8).padding(.vertical, 3)
            .background((color ?? .gray).opacity(0.17), in: .rect(cornerRadius: 6))
    }
}

struct Title: View {
    var name, type: String

    var body: some View {
        (Text(name).fontWeight(.semibold) + Text(" " + type).foregroundStyle(.secondary))
            .font(.system(.body, design: .monospaced))
            .textSelection(.enabled)
    }
}

/// A row that wraps.
struct Wrap: Layout {
    var spacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let rows = arrange(subviews, width: proposal.width ?? .infinity)
        return CGSize(width: rows.map(\.x).max() ?? 0, height: rows.last.map { $0.y + $0.height } ?? 0)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        for row in arrange(subviews, width: bounds.width) {
            var x = bounds.minX
            for i in row.items {
                let size = subviews[i].sizeThatFits(.unspecified)
                subviews[i].place(at: CGPoint(x: x, y: bounds.minY + row.y), proposal: .unspecified)
                x += size.width + spacing
            }
        }
    }

    private struct Row {
        var items: [Int] = []
        var x: CGFloat = 0, y: CGFloat = 0, height: CGFloat = 0
    }

    private func arrange(_ subviews: Subviews, width: CGFloat) -> [Row] {
        var rows = [Row()]
        for i in subviews.indices {
            let size = subviews[i].sizeThatFits(.unspecified)
            var row = rows.removeLast()
            let x = row.items.isEmpty ? size.width : row.x + spacing + size.width
            if x > width && !row.items.isEmpty {
                rows.append(row)
                row = Row(items: [i], x: size.width, y: row.y + row.height + spacing, height: size.height)
            } else {
                row.items.append(i)
                row.x = x
                row.height = max(row.height, size.height)
            }
            rows.append(row)
        }
        return rows
    }
}

func transportLabel(_ dogName: String) -> String {
    switch dogName {
    case "Do53": "UDP"
    case "Do53-TCP": "TCP"
    default: dogName
    }
}

func duration(_ seconds: Double) -> String {
    let f = DateComponentsFormatter()
    f.unitsStyle = .full
    f.maximumUnitCount = 2
    f.allowedUnits = [.day, .hour, .minute, .second]
    return f.string(from: max(0, seconds)) ?? "\(Int(seconds)) s"
}

struct AnswerView: View {
    var answer: Response.Answer
    var question: Question

    var body: some View {
        Title(name: answer.name, type: answer.type)
        Wrap {
            Pill(text: answer.rcode, color: answer.rcode == "NOERROR" ? .green : .red)
            Pill(text: (question.transport == .auto ? "Auto → " : "") + (question.transport == .h3 ? "H3" : transportLabel(answer.transport)),
                 color: answer.transport.hasPrefix("Do53") ? nil : .green)
            Pill(text: "\(answer.millis) ms")
            ForEach(answer.flags, id: \.self) { Pill(text: $0.uppercased(), color: $0 == "ad" ? .green : nil) }
        }
        .accessibilityElement(children: .combine)

        if !answer.sections.contains(where: { $0.title == "Answer" }) {
            if answer.rcode == "NXDOMAIN" {
                Text("This name does not exist." + (answer.zone.map { " The zone is \($0)" } ?? "")).foregroundStyle(.secondary)
            } else if answer.rcode == "NOERROR" {
                Text("No \(answer.type) records in the answer.").foregroundStyle(.secondary)
            }
        }
        ForEach(answer.sections, id: \.title) { SectionView(section: $0, asked: answer.name) }
        if !answer.edns.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                Text("EDNS").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                ForEach(Array(answer.edns.enumerated()), id: \.offset) {
                    Text($0.element).font(.footnote.monospaced()).textSelection(.enabled)
                }
            }
        }
        Text("From \(answer.remote.isEmpty ? answer.server : answer.remote)")
            .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
    }
}

struct SectionView: View {
    var section: Response.Section
    var asked: String

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(section.title).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            ForEach(Array(Self.fold(section.records).enumerated()), id: \.offset) { _, item in
                VStack(alignment: .leading, spacing: 3) {
                    if let sig = item.record.signature {
                        SignatureLine(signature: sig, owner: item.record.name == asked ? nil : item.record.name)
                    } else {
                        RecordView(record: item.record, asked: asked)
                    }
                }
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .overlay(alignment: .bottom) { Divider() }
            }
        }
    }

    struct Item { var record: Response.Record }

    /// The records with each signature after the last record it covers.
    static func fold(_ records: [Response.Record]) -> [Item] {
        var items = records.filter { $0.signature == nil }.map(Item.init)
        for sig in records where sig.signature != nil {
            let after = items.lastIndex {
                $0.record.name.lowercased() == sig.name.lowercased()
                    && ($0.record.signature?.covers ?? $0.record.type) == sig.signature!.covers
            }
            items.insert(Item(record: sig), at: after.map { $0 + 1 } ?? items.count)
        }
        return items
    }
}

struct RecordView: View {
    var record: Response.Record
    var asked: String
    @State private var whole = false

    var body: some View {
        Text(data)
            .font(.system(.subheadline, design: .monospaced))
            .lineLimit(whole ? nil : 4)
            .contentShape(.rect)
            .contextMenu {
                Button("Copy the data") { UIPasteboard.general.string = record.data }
                Button("Copy the record") {
                    UIPasteboard.general.string = "\(record.name) \(record.ttl) IN \(record.type) \(record.data)"
                }
            }
        if record.data.count > 160 {
            Button(whole ? "Less" : "All \(record.data.count) characters") { whole.toggle() }.font(.caption.weight(.semibold))
        }
        Text(details).font(.caption).foregroundStyle(.secondary)
    }

    private var data: AttributedString {
        var s = AttributedString(record.data)
        if let target = record.target, let range = s.range(of: target) {
            var url = URLComponents()
            url.scheme = lookupScheme
            url.path = target
            s[range].link = url.url
            s[range].underlineStyle = .single
        }
        return s
    }

    private var details: String {
        var parts = [record.type]
        if record.name.lowercased() != asked.lowercased() { parts.insert(record.name, at: 0) }
        if let note = record.note { parts.append(note) }
        return parts.joined(separator: " · ") + " · TTL " + duration(Double(record.ttl))
    }
}

struct SignatureLine: View {
    var signature: Response.Signature
    var owner: String?

    var body: some View {
        let left = signature.expires - Date.now.timeIntervalSince1970
        Text("\(owner.map { $0 + " " } ?? "")\(signature.covers) signed by \(signature.signer) \(signature.algorithm), key \(String(signature.keyTag)). ")
            .foregroundStyle(.secondary).font(.caption)
            + Text(left > 0 ? "Expires in \(duration(left))." : "Expired \(duration(-left)) ago.")
            .foregroundStyle(left > 0 ? Color.secondary : .red).font(.caption)
    }
}

struct ChainView: View {
    var chain: Response.Chain
    var question: Question

    var body: some View {
        Title(name: chain.name, type: chain.type)
        Wrap {
            Pill(text: chain.status.uppercased(), color: Self.color(chain.status))
            Pill(text: question.transport.label, color: question.transport.isPlain ? nil : .green)
            Pill(text: "\(chain.millis) ms")
        }
        VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(chain.steps.enumerated()), id: \.offset) { i, step in
                HStack(alignment: .top, spacing: 12) {
                    VStack(spacing: 0) {
                        Image(systemName: Self.symbol(step.status)).foregroundStyle(Self.color(step.status))
                        if i < chain.steps.count - 1 { Rectangle().fill(.quaternary).frame(width: 2) }
                    }
                    StepView(step: step).padding(.bottom, 16)
                }
                .fixedSize(horizontal: false, vertical: true)
            }
        }
        Text("Trust anchor: \(chain.anchor). Asked \(chain.server).").font(.caption).foregroundStyle(.secondary)
    }

    static func color(_ status: String) -> Color {
        switch status {
        case "secure": .green
        case "insecure": .orange
        case "bogus": .red
        default: .gray
        }
    }

    static func symbol(_ status: String) -> String {
        switch status {
        case "secure": "checkmark.circle.fill"
        case "insecure": "lock.open.fill"
        case "bogus": "xmark.octagon.fill"
        default: "questionmark.circle.fill"
        }
    }
}

struct StepView: View {
    var step: Response.Step
    @State private var showNotes: Bool

    init(step: Response.Step) {
        self.step = step
        _showNotes = State(initialValue: step.status != "secure")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            (Text(step.title).font(.subheadline.monospaced().weight(.semibold))
                + Text("  " + step.status).font(.caption).foregroundStyle(ChainView.color(step.status)))
            ForEach(Array(step.lines.enumerated()), id: \.offset) {
                Text($0.element).font(step.answer ? .footnote.monospaced() : .footnote).lineLimit(4)
            }
            if !step.notes.isEmpty {
                if showNotes {
                    ForEach(Array(step.notes.enumerated()), id: \.offset) {
                        Text($0.element).font(.caption).foregroundStyle(.secondary)
                    }
                }
                Button(showNotes ? "Hide details" : "Details") { showNotes.toggle() }.font(.caption.weight(.semibold))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct DiscoveryView: View {
    @Environment(AppModel.self) private var model
    var discovery: Response.Discovery

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("Transports of \(discovery.target)").font(.headline)
            Text(discovery.kind.isEmpty ? discovery.summary : "\(discovery.kind.prefix(1).uppercased() + discovery.kind.dropFirst()), \(discovery.summary)")
                .font(.footnote).foregroundStyle(.secondary).padding(.bottom, 4)
            ForEach(Array(discovery.endpoints.enumerated()), id: \.offset) { _, e in
                HStack(spacing: 10) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(Transport(rawValue: e.transport)?.label ?? e.transport)  \(e.address)")
                            .font(.subheadline.monospaced().weight(.medium))
                        Text(details(e)).font(.caption)
                            .foregroundStyle(e.verdict == "unverified" ? Color.orange : .secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    if Transport(rawValue: e.transport) != nil {
                        Button("Use") { model.use(e) }.fontWeight(.semibold).frame(minWidth: 44, minHeight: 44)
                    }
                }
                .padding(.vertical, 5)
                .overlay(alignment: .bottom) { Divider() }
            }
        }
    }

    private func details(_ e: Response.Endpoint) -> String {
        var parts = ["Port \(e.port)"]
        if let name = e.name { parts.append(name) }
        if let http = e.http, !http.isEmpty { parts.append(http.joined(separator: "+")) }
        if let verdict = e.verdict { parts.append(verdict) }
        parts.append("share \(e.percent)%")
        if let note = e.note { parts.append(note) }
        return parts.joined(separator: " · ")
    }
}
