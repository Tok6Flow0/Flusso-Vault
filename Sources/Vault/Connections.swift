import SwiftUI
import VaultCore

struct VaultSettings: View {
    @Bindable var model: VaultModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Vault settings").font(.title2.bold())
            Picker("Lock after", selection: $model.minutes) {
                ForEach(LockDelay.allCases, id: \.self) { delay in
                    Text(delay == .never ? "Never" : "\(delay.rawValue) min").tag(delay)
                }
            }.pickerStyle(.segmented)
            Text("Your Mac still locks Vault on sleep, screen lock or when you close the window.")
                .font(.callout).foregroundStyle(.secondary)
            Divider()
            Toggle("Refresh balances every minute", isOn: $model.automatic)
            Text("Vault checks supported balances when you unlock. Kraken Spot refreshes pause during signing.")
                .font(.callout).foregroundStyle(.secondary)
            HStack { Spacer(); Button("Done") { dismiss() }.keyboardShortcut(.defaultAction) }
        }.padding(24).frame(width: 440).background(paper).tint(accent)
    }
}

struct ProviderMark: View {
    let provider: Provider
    var body: some View {
        Group {
            if let url = Bundle.main.url(forResource: provider.id, withExtension: "png", subdirectory: "Providers"),
               let image = NSImage(contentsOf: url) {
                Image(nsImage: image).resizable().scaledToFit()
            } else { Text(String(provider.name.prefix(1))).font(.headline) }
        }.frame(width: 28, height: 28).accessibilityHidden(true)
    }
}

struct ProviderPicker: View {
    let model: VaultModel
    @State private var search = ""
    @State private var category = ""
    private var results: [Provider] {
        Provider.all.filter { provider in
            (category.isEmpty || category == provider.category) &&
            (search.isEmpty || provider.name.localizedCaseInsensitiveContains(search)
             || provider.id.localizedCaseInsensitiveContains(search)
             || provider.scopes.contains { $0.label.localizedCaseInsensitiveContains(search) })
        }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Add connection").font(.title2.bold())
                Spacer()
                Button("Cancel", role: .cancel) { model.choosing = false }
            }
            HStack {
                TextField("Search providers or account types", text: $search).textFieldStyle(.roundedBorder)
                Picker("Category", selection: $category) {
                    Text("All providers").tag("")
                    ForEach(Set(Provider.all.map(\.category)).sorted(), id: \.self) { id in
                        Text(id == "propfirm" ? "Prop firms" : id.capitalized).tag(id)
                    }
                }.labelsHidden().fixedSize().pickerStyle(.menu).padding(4).background(accent, in: RoundedRectangle(cornerRadius: 8))
            }
            ScrollView {
                LazyVStack(spacing: 0) {
                    if results.isEmpty { Text("No matches").foregroundStyle(.secondary).padding() }
                    ForEach(results) { provider in
                        let options = provider.scopes.compactMap { Connection(provider.id, type: $0.id) }
                        HStack {
                            ProviderMark(provider: provider)
                            Text(provider.name).font(.headline)
                            Spacer()
                            if options.isEmpty {
                                Text("No local key").foregroundStyle(.secondary)
                            } else if let first = options.first, options.count == 1 {
                                Button(model.saved.contains(first) ? "Saved" : first.label) { model.editing = first }
                                    .disabled(model.saved.contains(first))
                            } else {
                                Menu("Choose type") {
                                    ForEach(options) { entry in
                                        Button(entry.label + (model.saved.contains(entry) ? " · Saved" : "")) {
                                            model.editing = entry
                                        }.disabled(model.saved.contains(entry))
                                    }
                                }.fixedSize().padding(4).background(accent, in: RoundedRectangle(cornerRadius: 8))
                            }
                        }.padding(.vertical, 8)
                        Divider()
                    }
                }
            }
        }.padding(20).frame(width: 460, height: 438).background(paper).tint(accent)
    }
}

struct KeyEntry: View {
    let model: VaultModel
    let venue: Connection
    @State private var values: [String: String] = [:]
    @State private var acknowledged = false
    @State private var trading = false
    @State private var tested = false

    private var wallet: Bool { venue.scope.id == "wallet" }
    private var ready: Bool {
        (!venue.canRead || acknowledged) && venue.savedFields.allSatisfy { $0.optional || values[$0.id]?.isEmpty == false }
    }

    private func submit(_ save: Bool) {
        let fields = values.mapValues { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.value.isEmpty }
        tested = !save
        model.add(fields, to: venue, trading: trading, save: save)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                ProviderMark(provider: venue.provider)
                Text(venue.title).font(.title2.bold())
                Text(venue.label).foregroundStyle(.secondary)
                Spacer()
                if let docs = venue.provider.docs { Link("Guide ↗", destination: docs) }
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    if venue == .kraken {
                        Toggle("Allow limit orders and cancellations", isOn: $trading)
                            .onChange(of: trading) { acknowledged = false; tested = false }
                        Text(trading ? "Enable only Query funds, Query open and closed orders, Create & modify orders and Cancel & close orders." : "Enable only Query funds for this key.")
                    } else if wallet {
                        Text("Use a public address only. Never enter a recovery phrase or wallet private key.")
                    } else {
                        Text("Use read-only access where possible. Enter credentials here, never in a chat.")
                    }
                    if venue.provider.id == "bitmart" { Text("BitMart only tests the public API key for this read.") }
                    if venue.provider.id == "upbit" { Text("Uses the Korean Upbit API.") }
                    if venue.provider.id == "coinbase" { Text("Use an ES256 key. Paste the full PEM including both header lines.") }
                    if venue.provider.id == "luno" { Text("Luno authenticates by receiving your key ID and secret directly over HTTPS.") }
                    ForEach(venue.savedFields, id: \.id) { field in
                        let binding = Binding(get: { values[field.id] ?? "" }, set: { values[field.id] = $0; tested = false })
                        let label = field.label + (field.optional ? " (optional)" : "")
                        if field.id == "keyVersion" {
                            Picker(label, selection: binding) {
                                Text("Choose").tag("")
                                Text("2").tag("2")
                                Text("3").tag("3")
                            }.pickerStyle(.segmented)
                        } else if wallet {
                            TextField(label, text: binding)
                        } else {
                            SecureField(label, text: binding)
                        }
                    }
                    if venue.provider.id == "bitget" { Text("Use either an API secret or an RSA key.") }
                    if !wallet && venue.canRead {
                        Toggle(trading ? "Withdrawals are disabled" : "Trading and withdrawals are disabled", isOn: $acknowledged)
                    }
                    if !venue.canRead {
                        Text("Vault can save this entry and check its format. Live tests and balances are unavailable for this type.").foregroundStyle(.secondary)
                    }
                    if let problem = model.problem { Text(problem).foregroundStyle(.red) }
                    if model.busy { ProgressView("Checking…").controlSize(.small) }
                    if tested, let status = model.status { Text(status).foregroundStyle(accent) }
                }.frame(maxWidth: .infinity, alignment: .leading).padding(3)
            }
            HStack {
                Button(model.choosing ? "Back" : "Cancel", role: .cancel) { model.editing = nil }
                Spacer()
                Button(venue.canRead ? "Test connection" : "Check format") { submit(false) }.disabled(!ready)
                Button(venue.canRead ? "Test and save" : "Save") { submit(true) }
                    .buttonStyle(.borderedProminent).disabled(!ready)
            }
        }.disabled(model.busy).interactiveDismissDisabled(model.busy)
            .onDisappear { values.removeAll() }
            .controlSize(.large).padding(20).frame(width: 460, height: 438).background(paper).tint(accent)
    }
}
