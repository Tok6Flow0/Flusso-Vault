import SwiftUI
import Charts
import VaultCore

@main
struct VaultApp: App {
    @State private var model = VaultModel()

    var body: some Scene {
        Window("Vault by Flusso", id: "vault") {
            VaultHome(model: model)
                .onOpenURL { model.stage($0) }
                .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)) { _ in model.lock() }
                .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.sessionDidResignActiveNotification)) { _ in model.lock() }
                .onReceive(DistributedNotificationCenter.default().publisher(for: .init("com.apple.screenIsLocked"))) { _ in model.lock() }
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in model.hideValue() }
                .onDisappear { model.lock() }
                .onAppear {
                    NSApp.setActivationPolicy(.regular)
                    NSApp.activate(ignoringOtherApps: true)
                }
        }
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentMinSize)
        .defaultSize(width: 560, height: 590)
        .commands { CommandGroup(replacing: .newItem) {} }
    }
}

private let ink = Color(red: 0.09, green: 0.075, blue: 0.063)
let paper = Color(red: 0.984, green: 0.98, blue: 0.965)
let accent = Color(red: 0.055, green: 0.435, blue: 0.4)
private let linkedGreen = Color(red: 0.10, green: 0.45, blue: 0.24)

private struct VaultHome: View {
    @Bindable var model: VaultModel
    @State private var removing: Connection?
    @State private var settings = false
    @State private var disconnect = false
    @State private var showingAccount = false

    var body: some View {
        VStack(spacing: 18) {
            HStack(spacing: 12) {
                Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 46, height: 46)
                VStack(alignment: .leading, spacing: 0) {
                    Text("Vault").font(.system(size: 28, weight: .medium, design: .serif))
                    Text("by Flusso").foregroundStyle(.secondary)
                }
                Spacer()
                if model.busy { ProgressView().controlSize(.small) }
                if model.unlocked {
                    if model.linked { accountBadge }
                    Button("Settings", systemImage: "gearshape") { settings = true }
                        .labelStyle(.iconOnly).help("Settings").disabled(model.order != nil || model.busy)
                        .keyboardShortcut(",", modifiers: .command)
                    Button("Lock", systemImage: "lock", action: model.lock)
                        .keyboardShortcut("l", modifiers: [.command, .shift])
                }
            }
            Divider()
            if model.unlocked {
                if let order = model.order {
                    orderReview(order)
                } else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 18) {
                            if let check = model.check { request(check) }
                            else if let account = model.tradingAccount {
                                VStack(alignment: .leading, spacing: 7) {
                                    Text("Kraken Spot").font(.headline)
                                    Text(account.uuidString).font(.system(size: 11, design: .monospaced))
                                    Text("While signing, Flusso can check funds and order status through Kraken. Approve each limit order or cancellation here.")
                                    if model.signing {
                                        Button("Stop signing", action: model.stopSigning)
                                    } else {
                                        Button("Start signing", action: model.startSigning).buttonStyle(.borderedProminent)
                                                .disabled(model.refreshing == .kraken || model.needsRelink)
                                    }
                                }
                            }
                            if let message = model.problem { Text(message).foregroundStyle(.red) }
                            if let message = model.status { Text(message).foregroundStyle(accent) }
                            Group {
                                HStack {
                                    Text("Connections").font(.title2.weight(.semibold))
                                    Spacer()
                                    Button("Add connection", systemImage: "plus") { model.choosing = true }
                                        .buttonStyle(.borderedProminent)
                                }
                                VStack(spacing: 12) {
                                    if model.saved.isEmpty {
                                        Label("Add a key or public wallet address to get started.", systemImage: "key")
                                            .foregroundStyle(.secondary).padding(.vertical, 18)
                                    }
                                    let rows = model.saved.sorted { $0.id < $1.id }
                                    ForEach(rows) { venue in
                                        venueRow(venue)
                                        if venue != rows.last { Divider() }
                                    }
                                }.frame(maxWidth: .infinity).padding(16).background(.white, in: RoundedRectangle(cornerRadius: 14))
                                HStack {
                                    if model.linked {
                                        Link("Open Connections ↗", destination: URL(string: "https://flusso.stream/app/accounts/connections")!)
                                        Spacer()
                                        Button("Unlink") { disconnect = true }
                                    } else {
                                        VStack(alignment: .leading, spacing: 5) {
                                            Text("Link your Flusso account").font(.headline)
                                            Text("Optional. Sign in through your browser.").foregroundStyle(.secondary)
                                        }
                                        Spacer()
                                        Button("Link with Flusso", action: model.connect).buttonStyle(.borderedProminent)
                                    }
                                }
                            }.disabled(model.signing)
                        }.frame(maxWidth: .infinity, alignment: .leading).disabled(model.busy)
                    }
                }
            } else {
                Spacer()
                Image(systemName: "lock.shield").font(.system(size: 44)).foregroundStyle(accent)
                Text("Your secrets stay on this Mac").font(.title2.weight(.semibold))
                if let problem = model.problem { Text(problem).foregroundStyle(.red) }
                Button("Unlock Vault", action: model.unlock).buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction).disabled(model.busy)
                Spacer()
            }
            Divider()
            HStack {
                Label(model.unlocked ? (model.minutes == .never ? "Timer off" : "Locks after \(model.minutes.rawValue) min") : "Locked",
                      systemImage: model.unlocked ? "clock" : "lock")
                Spacer()
                Link("Source & privacy ↗", destination: URL(string: "https://github.com/Tok6Flow0/Flusso-Vault")!)
            }.font(.callout).foregroundStyle(.secondary)
        }
        .controlSize(.large).padding(26)
        .frame(minWidth: 480, minHeight: 480)
        .background(paper).foregroundStyle(ink).tint(accent).preferredColorScheme(.light)
        .onChange(of: model.unlocked) { if !model.unlocked { settings = false; showingAccount = false; removing = nil; disconnect = false } }
        .onChange(of: model.order) { if model.order != nil { settings = false; showingAccount = false } }
        .sheet(isPresented: Binding(get: { model.revealed != nil }, set: { if !$0 { model.hideValue() } })) {
            if let field = model.revealed {
                VStack(alignment: .leading, spacing: 14) {
                    Text(field.label).font(.headline)
                    ScrollView { Text(field.value).font(.system(.body, design: .monospaced)).privacySensitive() }
                        .frame(maxHeight: 150)
                    HStack {
                        Text("Hidden after 30 seconds").foregroundStyle(.secondary)
                        Spacer()
                        Button("Hide now", action: model.hideValue).keyboardShortcut(.cancelAction)
                    }
                }.padding(24).frame(width: 430).background(paper)
            }
        }
        .sheet(isPresented: $settings) {
            VaultSettings(model: model)
        }
        .sheet(isPresented: Binding(get: { model.choosing || model.editing != nil }, set: {
            if !$0 { model.editing = nil; model.choosing = false }
        })) {
            if let venue = model.editing { KeyEntry(model: model, venue: venue).id(venue.id) }
            else if model.choosing { ProviderPicker(model: model) }
        }
        .alert("Remove this key from Vault?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), presenting: removing) { venue in
            Button("Cancel", role: .cancel) {}
            Button("Remove", role: .destructive) { model.remove(venue) }
        } message: { venue in
            Text("This removes the \(venue.title) key from this Mac. Your exchange and Flusso cloud connections stay as they are.")
        }
        .alert("Unlink this Mac?", isPresented: $disconnect) {
            Button("Cancel", role: .cancel) {}
            Button("Unlink", role: .destructive) { model.unlink() }
        } message: {
            Text("Your exchange keys stay here. To revoke the browser permission too, go to Flusso Settings and revoke the Vault listener.")
        }
    }

    private var linkStatus: String {
        model.currentLink ? "Linked" : model.needsRelink ? "Relink needed" : "Check link"
    }

    private var accountBadge: some View {
        let profile = model.profile
        let color = model.currentLink ? linkedGreen : Color.secondary
        let symbol = model.currentLink ? "checkmark.circle.fill" : "questionmark.circle"
        return Button { showingAccount = true } label: {
            HStack(spacing: 6) {
                Image(systemName: symbol).foregroundStyle(color)
                VStack(alignment: .leading, spacing: 1) {
                    Text(model.currentLink ? profile?.fullName ?? "Flusso account" : linkStatus)
                        .font(.callout.weight(.semibold))
                    Text(profile?.email ?? (model.currentLink ? "Linked to Flusso" : "Flusso account"))
                        .font(.caption).foregroundStyle(.secondary).truncationMode(.middle)
                }.lineLimit(1).privacySensitive()
            }.padding(.vertical, 5).padding(.horizontal, 9)
                .background(color.opacity(0.08), in: RoundedRectangle(cornerRadius: 10))
        }
        .buttonStyle(.plain).disabled(model.order != nil)
        .frame(maxWidth: 200, alignment: .trailing)
        .accessibilityLabel("Flusso account, " + linkStatus)
        .popover(isPresented: $showingAccount, arrowEdge: .bottom) {
            VStack(alignment: .leading, spacing: 7) {
                Label(linkStatus, systemImage: symbol).font(.headline).foregroundStyle(color)
                if let name = profile?.fullName { Text(name).bold() }
                if let email = profile?.email { Text(email) }
                if model.needsRelink {
                    Text("Unlink and sign in again to renew access.")
                } else {
                    Text(model.currentLink ? "Green checks mark connections paired with Flusso. Approve trades separately."
                         : "Couldn’t verify this link. Local connections are still available.")
                        .foregroundStyle(.secondary)
                    Button("Check link") { showingAccount = false; model.checkLink() }
                        .disabled(model.busy || model.signing || model.check != nil)
                }
            }.fixedSize(horizontal: false, vertical: true).privacySensitive().padding(16).frame(width: 276)
        }
    }

    @ViewBuilder private func request(_ check: Check) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Check \(check.venue.title) · \(check.venue.label) with Vault").font(.headline)
            if model.needsRelink {
                Text("Unlink and sign in again to check this connection.")
            } else if let account = model.account {
                Text(account.name).bold()
                Text(account.id.uuidString).font(.system(size: 11, design: .monospaced))
                Text("Only continue if you started this check for this account. Your browser gets a signed confirmation. Your balances stay here.")
                Button("Check balance only") { model.approve(trading: false) }
                if check.venue == .kraken && model.tradingKey {
                    Divider()
                    Text("Optional trading link").font(.headline)
                    Text("Flusso stores a fingerprint of your key. When signing is on, it receives the public key ID and a signature for each request in memory. Kraken sends funds and order details directly to Flusso. Your secret stays here.")
                    Button("Link for Kraken Spot trading") { model.approve(trading: true) }
                        .buttonStyle(.borderedProminent)
                }
            } else if !model.linked {
                Text("Sign in to Flusso to review the account requesting this check.")
                Button("Link with Flusso", action: model.connect)
            } else if !model.saved.contains(check.venue) {
                Text("No matching key on this Mac. Your cloud connection hasn’t changed.")
                Button("Add \(check.venue.title) key") { model.editing = check.venue }
            } else {
                Text("Review the trading account first. Flusso uses one Flow Credit for this lookup if available. Local refreshes are free.")
                Button("Review account", action: model.review).buttonStyle(.borderedProminent)
            }
            Button("Cancel", action: model.cancelCheck)
        }.disabled(model.refreshing == check.venue).padding(14).frame(maxWidth: .infinity, alignment: .leading)
            .background(accent.opacity(0.07), in: RoundedRectangle(cornerRadius: 12))
    }

    private func orderReview(_ request: VaultChallenge) -> some View {
        let fields = request.parameters
        let cancel = request.operation == "CancelOrder"
        return ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text(cancel ? "Cancel a Kraken Spot order?" : "Place a Kraken Spot limit order?").font(.title2.bold())
                Text(model.tradingAccount?.uuidString ?? "").font(.system(size: 11, design: .monospaced))
                Grid(alignment: .leading, horizontalSpacing: 20, verticalSpacing: 8) {
                    ForEach(["pair", "txid", "type", "volume", "price", "timeinforce", "oflags", "cl_ord_id"], id: \.self) { key in
                        if let value = fields[key] ?? (key == "timeinforce" && !cancel ? "GTC" : nil) {
                            GridRow {
                                Text(["pair": "Market", "txid": "Order", "type": "Side", "volume": "Quantity",
                                      "price": "Limit price", "timeinforce": "Time in force", "oflags": "Flags",
                                      "cl_ord_id": "Client ID"][key] ?? key).foregroundStyle(.secondary)
                                Text(value).font(.system(.body, design: .monospaced).weight(.semibold))
                            }
                        }
                    }
                }
                Text("Only approve if these details match your request. An existing order may still fill.")
                HStack {
                    Text("Time left")
                    Text(request.reviewUntil, style: .timer).monospacedDigit()
                    Spacer()
                    Button("Decline", role: .cancel) { model.decide(request.id, approve: false) }
                    Button(cancel ? "Sign cancellation" : "Sign order") { model.decide(request.id, approve: true) }
                        .buttonStyle(.borderedProminent)
                }
            }.frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    @ViewBuilder private func venueRow(_ venue: Connection) -> some View {
        let history = model.snapshots[venue] ?? []
        HStack(spacing: 10) {
            ProviderMark(provider: venue.provider)
            VStack(alignment: .leading, spacing: 2) {
                Text(venue.title).font(.headline)
                Text(venue.label).font(.callout).foregroundStyle(.secondary)
                if model.bound(venue) {
                    Label(linkStatus, systemImage: model.currentLink ? "checkmark.circle.fill" : "link")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(model.currentLink ? linkedGreen : Color.secondary)
                        .help("Paired with a Flusso trading account. Signing requires separate approval.")
                } else {
                    Label("On device", systemImage: "lock").font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if model.refreshing == venue { ProgressView().controlSize(.small) }
            Button(venue.canRead ? "Refresh" : "Check entry") { model.refresh(venue) }
            Menu {
                if venue.canRead { Button("Test connection") { model.refresh(venue) } }
                Menu("View saved field…") {
                    ForEach(venue.savedFields, id: \.id) { field in
                        Button(field.label) { model.reveal(venue, field: field) }
                    }
                }
                Button("Remove from Vault", role: .destructive) { removing = venue }
                    .disabled(model.check?.venue == venue)
            } label: { Image(systemName: "ellipsis") }
                .menuStyle(.borderlessButton).tint(.primary).frame(width: 36).accessibilityLabel("Manage connection")
        }.disabled(model.refreshing == venue)
        if model.failed.contains(venue) {
            Text("Check failed. Any balances below are from the last successful check.").foregroundStyle(.red)
        } else if !venue.canRead {
            Text("Stored locally · No live balance check").font(.callout).foregroundStyle(.secondary)
        }
        if let latest = history.last {
            Text("\(venue.balanceLabel) · \(latest.time.formatted(date: .omitted, time: .standard))")
                .font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary)
            if latest.balances.isEmpty { Text("No nonzero balances.") }
            ForEach(latest.balances, id: \.asset) { balance in
                HStack {
                    Text(balance.asset)
                    Spacer()
                    let points = history.compactMap { snapshot in
                        snapshot.balances.first { $0.asset == balance.asset }.map { (snapshot.time, $0.amount) }
                    }
                    if points.count > 1 {
                        Chart(points, id: \.0) { point in
                            LineMark(x: .value("Time", point.0), y: .value("Balance", point.1))
                                .foregroundStyle(accent)
                        }.chartXAxis(.hidden).chartYAxis(.hidden).frame(width: 90, height: 24)
                            .accessibilityLabel("\(balance.asset) balance this session")
                    }
                    Text(balance.amount.description.replacingOccurrences(of: "-", with: "−")).textSelection(.enabled)
                }.font(.system(size: 13, design: .monospaced))
            }
        }
    }
}
