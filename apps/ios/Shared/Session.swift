import Foundation

public enum SessionError: Error {
    case notConfigured
    case notPaired
}

public final class Session {
    public static let shared = Session()

    public var appGroup = "group.app.unspool"
    public var keychainGroup: String?

    private var defaults: UserDefaults { UserDefaults(suiteName: appGroup) ?? .standard }

    public var origin: String? {
        get { defaults.string(forKey: "origin") }
        set { defaults.set(newValue, forKey: "origin") }
    }

    public var pairId: String? {
        get { defaults.string(forKey: "pair") }
        set { defaults.set(newValue, forKey: "pair") }
    }

    public func store() -> SecretStore {
        KeychainStore(service: "app.unspool.secrets", group: keychainGroup)
    }

    public func client(store: SecretStore? = nil) throws -> Client {
        guard let origin else { throw SessionError.notConfigured }
        return try Client(origin: origin, secrets: loadSecrets(from: store ?? self.store()))
    }

    public func outbox() throws -> Outbox {
        let base = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
            ?? FileManager.default.temporaryDirectory
        return try Outbox(directory: base.appendingPathComponent("outbox", isDirectory: true))
    }

    public func pair(invite: String, store: SecretStore? = nil) throws {
        guard let uri = URL(string: invite), uri.scheme == "unspool" else { throw SessionError.notConfigured }
        let invite = invite.trimmingCharacters(in: .whitespacesAndNewlines)
        let payload = invite.split(separator: "#", maxSplits: 1).last.map(String.init) ?? ""
        origin = Session.origin(inInvite: payload)
        pairId = try client(store: store).pair(invite: invite).id
    }

    static func origin(inInvite payload: String) -> String? {
        var base64 = payload.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while base64.count % 4 != 0 { base64 += "=" }
        guard let data = Data(base64Encoded: base64),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        return object["origin"] as? String
    }
}
