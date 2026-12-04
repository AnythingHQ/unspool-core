import Foundation
import Security

public protocol SecretStore {
    func load() throws -> Data?
    func save(_ data: Data) throws
    func delete() throws
}

public enum StoreError: Error {
    case keychain(OSStatus)
}

public struct KeychainStore: SecretStore {
    public let service: String
    public let group: String?

    public init(service: String, group: String? = nil) {
        self.service = service
        self.group = group
    }

    private var base: [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "secrets",
        ]
        if let group { query[kSecAttrAccessGroup as String] = group }
        return query
    }

    public func load() throws -> Data? {
        var query = base
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw StoreError.keychain(status) }
        return data
    }

    public func save(_ data: Data) throws {
        var query = base
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw StoreError.keychain(status) }
    }

    public func delete() throws {
        let status = SecItemDelete(base as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw StoreError.keychain(status) }
    }
}

public func loadSecrets(from store: SecretStore) throws -> Secrets {
    if let data = try store.load(), data.count == 96 {
        let bytes = [UInt8](data)
        return Secrets(
            device: Data(bytes[0..<32]),
            agreement: Data(bytes[32..<64]),
            root: Data(bytes[64..<96])
        )
    }
    let fresh = generateSecrets()
    try store.save(fresh.device + fresh.agreement + fresh.root)
    return fresh
}
