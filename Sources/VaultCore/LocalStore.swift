import Foundation
import Security

/// macOS local login keychain. Use default app ACLs and never enable sync or a disk fallback.
public struct LocalStore: Sendable {
    private let service: String
    public init() { service = "stream.flusso.vault.v1" }
    init(testID: UUID) { service = "stream.flusso.vault.tests." + testID.uuidString }

    public enum Slot: Sendable {
        case exchange(Connection), link
        var account: String {
            switch self {
            case .exchange(let venue): venue.id
            case .link: "flusso"
            }
        }
    }

    public enum Failure: Error { case inaccessible }

    private func query(_ slot: Slot) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: slot.account,
         kSecAttrSynchronizable as String: false]
    }

    public func saved() throws -> Set<Connection> {
        var request = query(.link)
        request.removeValue(forKey: kSecAttrAccount as String)
        request[kSecReturnAttributes as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitAll
        var value: CFTypeRef?
        let result = SecItemCopyMatching(request as CFDictionary, &value)
        if result == errSecItemNotFound { return [] }
        guard result == errSecSuccess, let rows = value as? [[String: Any]] else { throw Failure.inaccessible }
        let ids = Set(rows.compactMap { $0[kSecAttrAccount as String] as? String })
        return Set(Connection.all.filter { ids.contains($0.id) })
    }

    public func read<T: Decodable>(_ type: T.Type, from slot: Slot) throws -> T? {
        var request = query(slot)
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var value: CFTypeRef?
        let result = SecItemCopyMatching(request as CFDictionary, &value)
        if result == errSecItemNotFound { return nil }
        guard result == errSecSuccess, let data = value as? Data else { throw Failure.inaccessible }
        return try JSONDecoder().decode(T.self, from: data)
    }

    public func write<T: Encodable>(_ value: T, to slot: Slot, replacing: Bool = false) throws {
        let target = query(slot)
        let data = [kSecValueData as String: try JSONEncoder().encode(value)]
        let status = replacing
            ? SecItemUpdate(target as CFDictionary, data as CFDictionary)
            : SecItemAdd(target.merging(data) { _, new in new } as CFDictionary, nil)
        guard status == errSecSuccess else { throw Failure.inaccessible }
    }

    public func remove(_ slot: Slot) throws {
        let status = SecItemDelete(query(slot) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure.inaccessible }
    }
}
