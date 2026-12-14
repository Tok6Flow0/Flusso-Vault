import AppKit
import LocalAuthentication
import Observation
import VaultCore

struct Snapshot {
    let time = Date()
    let balances: [Balance]
}

private struct SavedKey: Codable {
    let id: String
    let fields: [String: String]
    var credential: Credential { Credential(fields) }
    let trading: Bool
}

private struct Link: Codable {
    let device: Device
    var grant: Grant
    var bindings: [String: UUID] = [:]
    var tradingAccount: UUID?
}

@MainActor @Observable
final class VaultModel {
    private let store = LocalStore()
    private var task: Task<Void, Never>?
    private var listener: Task<Void, Never>?
    private var decision: Bool?
    private(set) var order: VaultChallenge?
    private(set) var tradingKey = false
    var signing: Bool { listener != nil }
    var tradingAccount: UUID? { tradingKey ? link?.tradingAccount : nil }
    private var timeout: Task<Void, Never>?
    private var conceal: Task<Void, Never>?
    private(set) var revealed: (label: String, value: String)?
    private var authentication: LAContext?
    private var link: Link?
    private var linkExpiry: Task<Void, Never>?
    private var linkUnavailable = false
    private(set) var unlocked = false
    private(set) var saved = Set<Connection>()
    private(set) var snapshots = [Connection: [Snapshot]]()
    private(set) var check: Check?
    private(set) var account: VaultAccount?
    private(set) var status: String?
    private(set) var problem: String?
    var editing: Connection? { didSet { problem = nil; status = nil } }
    var choosing = false
    private var opening: Connection?
    private var updates: Task<Void, Never>?
    private(set) var refreshing: Connection?
    private(set) var failed = Set<Connection>()
    var minutes = LockDelay.preference(UserDefaults.standard.object(forKey: "lockMinutes") as? Int) {
        didSet {
            UserDefaults.standard.set(minutes.rawValue, forKey: "lockMinutes")
            resetTimer()
        }
    }
    var automatic = UserDefaults.standard.object(forKey: "automaticBalances") as? Bool ?? true {
        didSet { UserDefaults.standard.set(automatic, forKey: "automaticBalances") }
    }

    var linked: Bool { link != nil }
    var profile: ConnectionProfile? { needsRelink ? nil : link?.grant.profile }
    var needsRelink: Bool {
        link?.grant.rejected == true || (link?.grant.connectionExpiresAt ?? .distantFuture) <= Date()
    }
    var currentLink: Bool {
        !linkUnavailable && !needsRelink && (link?.grant.expiresAt ?? .distantPast) > Date()
    }
    var busy: Bool { task != nil }
    func bound(_ venue: Connection) -> Bool { link?.bindings[venue.id] != nil }

    // Badges show the last confirmed grant, never a claim that live trading is enabled.
    private func setLink(_ next: Link?) {
        linkExpiry?.cancel()
        linkExpiry = nil
        link = next
        guard let grant = next?.grant else { return }
        linkUnavailable = grant.needsRenewal()
        let delay = grant.expiresAt.timeIntervalSinceNow
        if delay > 0 {
            linkExpiry = Task { [weak self] in
                do { try await Task.sleep(for: .seconds(delay)) } catch { return }
                self?.linkUnavailable = true
            }
        }
    }

    private func recordDenial() {
        guard unlocked, !Task.isCancelled, var updated = link, updated.grant.rejected != true else { return }
        updated.grant.markRejected()
        setLink(updated)
        try? store.write(updated, to: .link, replacing: true)
    }

    func checkLink() {
        guard unlocked, let link, !needsRelink, check == nil else { return }
        start { _ = try await self.refreshed(link, force: true) }
    }

    func stage(_ url: URL) {
        guard revealed == nil else { return }
        if url.absoluteString == "stream.flusso.vault://open" {
            NSApp.activate(ignoringOtherApps: true)
            return
        }
        if let selection = Connection.open(url) {
            guard !busy, !signing, check == nil, editing == nil, !choosing else { return }
            opening = selection
            if unlocked { showSelection() }
            NSApp.activate(ignoringOtherApps: true)
            return
        }
        guard !signing, !choosing, opening == nil, let request = Check(url), check?.current() != true, !busy, editing == nil else { return }
        account = nil
        check = request
        status = nil
        problem = nil
        NSApp.activate(ignoringOtherApps: true)
    }

    private func showSelection() {
        guard let venue = opening else { return }
        opening = nil
        if saved.contains(venue) { status = "\(venue.title) · \(venue.label) is already saved." }
        else { editing = venue }
    }

    private func resetTimer() {
        timeout?.cancel()
        guard unlocked, minutes != .never else { return }
        let delay = minutes.rawValue * 60
        timeout = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(delay)) } catch { return }
            self?.lock()
        }
    }

    func cancelCheck() {
        guard !busy else { return }
        check = nil
        account = nil
        problem = nil
    }

    func hideValue() {
        conceal?.cancel()
        conceal = nil
        revealed = nil
    }

    func reveal(_ venue: Connection, field: KeyField) {
        guard unlocked, !signing, saved.contains(venue), venue.savedFields.contains(field), revealed == nil else { return }
        start {
            let auth = LAContext()
            self.authentication = auth
            defer { auth.invalidate() }
            guard try await auth.evaluatePolicy(.deviceOwnerAuthentication,
                                                localizedReason: "Show \(venue.title) · \(field.label)") else { return }
            try Task.checkCancellation()
            guard self.unlocked, let value = try self.stored(venue).fields[field.id] else {
                self.status = "That optional field is empty."
                return
            }
            self.revealed = ("\(venue.title) · \(field.label)", value)
            self.conceal = Task { [weak self] in
                do { try await Task.sleep(for: .seconds(30)) } catch { return }
                self?.hideValue()
            }
        }
    }

    func lock() {
        hideValue()
        stopSigning()
        updates?.cancel()
        updates = nil
        refreshing = nil
        failed.removeAll()
        choosing = false
        opening = nil
        tradingKey = false
        authentication?.invalidate()
        authentication = nil
        task?.cancel()
        task = nil
        timeout?.cancel()
        timeout = nil
        unlocked = false
        editing = nil
        setLink(nil)
        snapshots.removeAll()
        saved.removeAll()
        cancelCheck()
        status = nil
    }

    private func start(_ operation: @escaping @MainActor () async throws -> Void) {
        guard !busy, !signing else { return }
        problem = nil
        status = nil
        task = Task {
            do {
                try Task.checkCancellation()
                try await operation()
            }
            catch {
                guard !Task.isCancelled else { return }
                if case FlussoError.accessDenied = error { recordDenial() }
                switch error {
                case Exchange.Failure.credential:
                    problem = "Check the required fields and key format for this connection."
                case Exchange.Failure.permissions:
                    problem = "Kraken permissions don’t match. Use only the permissions shown for this key."
                case is FlussoError:
                    problem = "Couldn’t verify your Flusso access. Check your connection or unlink and sign in again."
                case is LocalStore.Failure, is DecodingError:
                    problem = "Couldn’t access the local keychain. Check your Mac login and try again."
                case is LAError:
                    problem = "Vault is locked. Unlock with Touch ID or your Mac password."
                default:
                    problem = "Balance check failed. Check your network, key and read permissions."
                }
            }
            if !Task.isCancelled { task = nil }
        }
    }

    func unlock() {
        guard !unlocked else { return }
        start {
            let auth = LAContext()
            self.authentication = auth
            defer { auth.invalidate() }
            guard try await auth.evaluatePolicy(.deviceOwnerAuthentication,
                                                localizedReason: "Unlock Vault on this Mac") else { return }
            try Task.checkCancellation()
            let linked = try self.store.read(Link.self, from: .link)
            let venues = try self.store.saved()
            self.tradingKey = try self.store.read(SavedKey.self, from: .exchange(.kraken))?.trading == true
            self.setLink(linked)
            self.saved = venues
            self.unlocked = true
            self.resetTimer()
            self.showSelection()
            if let linked, !self.needsRelink, linked.grant.needsRenewal() {
                // One best-effort renewal on unlock. Offline use never depends on Flusso.
                do { _ = try await self.refreshed(linked) }
                catch { if case FlussoError.accessDenied = error { self.recordDenial() } }
                try Task.checkCancellation()
            }
            self.updates = Task {
                var first = true
                while !Task.isCancelled {
                    let next = ContinuousClock.now + .seconds(60)
                    if first || self.automatic { await self.refreshAll() }
                    first = false
                    do { try await Task.sleep(until: max(next, .now + .seconds(1)), clock: .continuous) } catch { return }
                }
            }
        }
    }

    func connect() {
        guard unlocked, !linked else { return }
        start {
            let device = Device()
            let grant = try await Flusso.connect(clientName: device.clientName)
            try Task.checkCancellation()
            let link = Link(device: device, grant: grant)
            try self.store.write(link, to: .link)
            self.setLink(link)
        }
    }

    func unlink() {
        guard unlocked, !busy, !signing else { return }
        do {
            try store.remove(.link)
            setLink(nil)
            cancelCheck()
            status = "Link removed on this Mac. Revoke this device in Flusso Settings to end its access everywhere."
        } catch { problem = "Couldn’t remove the link. Check your keychain." }
    }

    func remove(_ venue: Connection) {
        guard unlocked, !busy, !signing else { return }
        guard refreshing != venue else { return }
        do {
            if var updated = link, updated.bindings.removeValue(forKey: venue.id) != nil {
                if venue == .kraken { updated.tradingAccount = nil }
                try store.write(updated, to: .link, replacing: true)
                link = updated
            }
            try store.remove(.exchange(venue))
            if venue == .kraken { tradingKey = false }
            saved.remove(venue)
            failed.remove(venue)
            snapshots[venue] = nil
            status = "Removed from this Mac. You can revoke the key at \(venue.title)."
        } catch { problem = "Couldn’t remove the key. Check your keychain." }
    }

    private func record(_ balances: [Balance], for venue: Connection) {
        failed.remove(venue)
        snapshots[venue] = Array(((snapshots[venue] ?? []) + [Snapshot(balances: balances)]).suffix(30))
    }

    func add(_ fields: [String: String], to venue: Connection, trading: Bool, save: Bool) {
        guard unlocked, !saved.contains(venue), !trading || venue == .kraken, editing == venue else { return }
        start {
            try venue.validate(fields)
            if venue == .kraken { try await Exchange.verifyKraken(Credential(fields), trading: trading) }
            let balances = venue.canRead ? try await venue.balances(fields) : nil
            try Task.checkCancellation()
            guard save else {
                self.status = venue.canRead ? "Balance check passed." : "Format checked. This does not verify access."
                return
            }
            let key = SavedKey(id: venue.id, fields: fields, trading: trading)
            try self.store.write(key, to: .exchange(venue))
            if venue == .kraken { self.tradingKey = trading }
            self.saved.insert(venue)
            if let balances { self.record(balances, for: venue) }
            self.editing = nil
            self.choosing = false
            self.status = venue.canRead ? "\(venue.title) balance checked and key saved." : "\(venue.title) saved locally. Access unverified."
        }
    }

    private func stored(_ venue: Connection) throws -> SavedKey {
        guard let key = try store.read(SavedKey.self, from: .exchange(venue)), key.id == venue.id,
              !key.trading || venue == .kraken else { throw LocalStore.Failure.inaccessible }
        try venue.validate(key.fields)
        return key
    }

    @discardableResult private func read(_ venue: Connection) async throws -> SavedKey {
        let key = try stored(venue)
        let balances = try await venue.balances(key.fields)
        try Task.checkCancellation()
        record(balances, for: venue)
        return key
    }

    private func refreshAll() async {
        for venue in saved.sorted(by: { $0.id < $1.id }) where venue.canRead {
            guard !Task.isCancelled, unlocked, !busy else { return }
            if venue == .kraken && signing { continue }
            refreshing = venue
            do { try await read(venue) }
            catch {
                guard !Task.isCancelled else { return }
                failed.insert(venue)
            }
            refreshing = nil
        }
    }

    func refresh(_ venue: Connection) {
        guard unlocked, saved.contains(venue), refreshing != venue else { return }
        start {
            do {
                if venue.canRead {
                    try await self.read(venue)
                    self.status = "\(venue.title) balance checked just now."
                } else {
                    _ = try self.stored(venue)
                    self.status = "Keychain entry and format checked. Access remains unverified."
                }
            } catch {
                if !Task.isCancelled { self.failed.insert(venue) }
                throw error
            }
        }
    }

    private func ownedAccount(_ request: Check) async throws -> VaultAccount {
        guard request.current(), var link, link.bindings[request.venue.id].map({ $0 == request.account }) ?? true
        else { throw FlussoError.denied }
        link = try await refreshed(link)
        let accounts: [VaultAccount]
        do { accounts = try await Flusso.accounts(link.grant) }
        catch {
            if !Task.isCancelled { linkUnavailable = true }
            throw error
        }
        try Task.checkCancellation()
        guard let match = accounts.first(where: { $0.id == request.account }), request.current() else {
            throw FlussoError.denied
        }
        return match
    }

    private func refreshed(_ original: Link, force: Bool = false) async throws -> Link {
        guard !needsRelink else { throw FlussoError.denied }
        let refreshSoon = original.grant.expiresAt.timeIntervalSinceNow < 60
            && (original.grant.connectionExpiresAt ?? .distantFuture).timeIntervalSinceNow > 60
        guard force || refreshSoon || original.grant.needsRenewal() || linkUnavailable else { return original }
        linkUnavailable = true
        var updated = original
        updated.grant = try await Flusso.renew(original.grant)
        try Task.checkCancellation()
        guard unlocked, link?.grant.connectionID == updated.grant.connectionID else { throw FlussoError.denied }
        try store.write(updated, to: .link, replacing: true)
        setLink(updated)
        return updated
    }

    func review() {
        guard unlocked, let check, linked, saved.contains(check.venue) else { return }
        if let bound = link?.bindings[check.venue.id], bound != check.account {
            problem = "This key is linked to a different trading account. Cancel and unlink before changing accounts."
            return
        }
        start {
            let match = try await self.ownedAccount(check)
            try Task.checkCancellation()
            guard self.unlocked, self.check == check else { return }
            self.account = match
        }
    }

    func approve(trading: Bool) {
        guard unlocked, let check, refreshing != check.venue, let account, account.id == check.account else { return }
        guard check.current() else {
            problem = "This check expired. Start a new one from Connections."
            return
        }
        start {
            let key = try await self.read(check.venue)
            if trading {
                guard check.venue == .kraken, key.trading else { throw FlussoError.denied }
                try await Exchange.verifyKraken(key.credential, trading: true)
            }
            // Account review is metered. Reuse only this pending review, bound
            // to the same grant and challenge. The browser checks revocation again.
            try Task.checkCancellation()
            guard self.unlocked, self.check == check, self.account == account, self.currentLink,
                  var updated = self.link else {
                throw FlussoError.denied
            }
            let url = try updated.device.receipt(for: check, account: account.id, venue: check.venue,
                                                 connection: updated.grant.connectionID,
                                                 tradingKeyID: trading ? key.credential.apiKey : nil)
            if trading { updated.tradingAccount = account.id }
            updated.bindings[check.venue.id] = account.id
            try self.store.write(updated, to: .link, replacing: true)
            self.link = updated
            self.check = nil
            self.account = nil
            self.status = NSWorkspace.shared.open(url)
                ? (trading ? "Confirm signing in Connections, then start signing here." : "Balance checked. Return to Connections to confirm.")
                : "Balance checked locally. Your browser couldn’t open. Try again from Connections."
        }
    }

    func decide(_ id: UUID, approve: Bool) {
        guard unlocked, signing, let order, order.id == id, decision == nil else { return }
        decision = approve && order.reviewUntil > Date()
        self.order = nil
    }

    func stopSigning() {
        listener?.cancel()
        listener = nil
        order = nil
        decision = nil
        status = nil
    }

    func startSigning() {
        guard unlocked, !busy, !signing, !needsRelink, refreshing != .kraken, editing == nil, check == nil, let link,
              let account = tradingAccount, link.bindings[Connection.kraken.id] == account else { return }
        status = "Checking Kraken permissions…"
        problem = nil
        listener = Task {
            do {
                let key = try stored(.kraken)
                guard key.trading else {
                    throw FlussoError.denied
                }
                try await Exchange.verifyKraken(key.credential, trading: true)
                try Task.checkCancellation()
                var active = link
                status = "Waiting for Flusso requests."
                while !Task.isCancelled {
                    active = try await refreshed(active)
                    try Task.checkCancellation()
                    guard let request = try await VaultChannel.poll(grant: active.grant, device: active.device,
                                                                  account: account) else { continue }
                    try Task.checkCancellation()
                    var approved = !request.requiresDecision
                    if request.requiresDecision {
                        decision = nil
                        order = request
                        NSApp.activate(ignoringOtherApps: true)
                        while decision == nil && request.reviewUntil > Date() {
                            try await Task.sleep(for: .milliseconds(100))
                        }
                        approved = decision == true && request.reviewUntil > Date()
                        order = nil
                        decision = nil
                    }
                    try Task.checkCancellation()
                    try await VaultChannel.reply(grant: active.grant, device: active.device, account: account,
                                                 challenge: request, credential: key.credential, approve: approved)
                    try Task.checkCancellation()
                    if request.requiresDecision {
                        status = approved ? "Signature sent. Check order status in Flusso." : "Request declined or expired."
                    }
                }
            } catch {
                guard !Task.isCancelled else { return }
                if case FlussoError.accessDenied = error { recordDenial() }
                else if error is FlussoError { linkUnavailable = true }
                stopSigning()
                problem = "Signing stopped. Check Connections, Kraken permissions and any pending orders before retrying."
            }
        }
    }
}
