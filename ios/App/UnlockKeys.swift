import CryptoKit
import Foundation

/// One independently sealed copy of the vault recovery key. The caller pins
/// the allowed domain before requesting the PRF, even for decoded records.
struct UnlockKey: Codable, Identifiable, Sendable {
    let id: Data
    let domain: String
    let salt: Data
    private let version: UInt8
    private let box: Data

    private enum Failure: Error { case invalid }

    private static func metadata(_ version: UInt8, _ domain: String, _ id: Data, _ salt: Data) throws -> Data {
        guard version == 1, (1...1023).contains(id.count), salt.count == 32,
              domain.utf8.count <= 253 else { throw Failure.invalid }
        let labels = domain.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, labels.allSatisfy({ label in
                  (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" &&
                  label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
              }) else { throw Failure.invalid }
        // NUL-terminated ASCII domain, fixed 32-byte salt, then all remaining bytes are the ID.
        return Data([version]) + Data(domain.utf8) + Data([0]) + salt + id
    }

    private static func key(_ prf: Data, _ salt: Data) throws -> SymmetricKey {
        guard prf.count == 32 else { throw Failure.invalid }
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: prf), salt: salt,
            info: Data("passkey-manager/master-wrap/v1".utf8), outputByteCount: 32)
    }

    init(master: Data, domain: String, id: Data, salt: Data, prf: Data) throws {
        guard master.count == 32 else { throw Failure.invalid }
        let aad = try Self.metadata(1, domain, id, salt)
        // CryptoKit generates a fresh 96-bit nonce per seal.
        guard let sealed = try AES.GCM.seal(master, using: Self.key(prf, salt), authenticating: aad).combined
        else { throw Failure.invalid }
        self.id = id
        self.domain = domain
        self.salt = salt
        version = 1
        box = sealed
    }

    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        version = try fields.decode(UInt8.self, forKey: .version)
        domain = try fields.decode(String.self, forKey: .domain)
        id = try fields.decode(Data.self, forKey: .id)
        salt = try fields.decode(Data.self, forKey: .salt)
        box = try fields.decode(Data.self, forKey: .box)
        guard box.count == 12 + 32 + 16 else { throw Failure.invalid }
        _ = try Self.metadata(version, domain, id, salt)
    }

    func open(prf: Data) throws -> Data {
        let aad = try Self.metadata(version, domain, id, salt)
        return try AES.GCM.open(AES.GCM.SealedBox(combined: box), using: Self.key(prf, salt), authenticating: aad)
    }

    #if DEBUG
    static func selfTest() throws {
        let master = Data(repeating: 1, count: 32)
        let prf = Data(repeating: 2, count: 32)
        let salt = Data(repeating: 3, count: 32)
        let key = try Self(master: master, domain: "example.org", id: Data("ID".utf8), salt: salt, prf: prf)
        let bytes = try JSONEncoder().encode(key)
        let copy = try JSONDecoder().decode(Self.self, from: bytes)
        let other = Data(repeating: 4, count: 32)
        let second = try Self(master: master, domain: key.domain, id: Data("ID2".utf8),
                              salt: Data(repeating: 5, count: 32), prf: other)
        guard try copy.open(prf: prf) == master, try second.open(prf: other) == master,
              (try? copy.open(prf: other)) == nil, (try? second.open(prf: prf)) == nil,
              (try? copy.open(prf: Data())) == nil,
              var record = try JSONSerialization.jsonObject(with: bytes) as? [String: Any]
        else { throw Failure.invalid }

        // Independent HKDF/AES-GCM test vector with nonce 00..0b.
        let vector = "AAECAwQFBgcICQoLzfWbgB57Fyi+XdFNsqKjOdu9wTZ1Olkvp/a3YXzPKpJjSs8HXi04fFwLvV/Pu/zJ"
        record["box"] = vector
        func recover(_ fields: [String: Any]) throws -> Data {
            let data = try JSONSerialization.data(withJSONObject: fields)
            return try JSONDecoder().decode(Self.self, from: data).open(prf: prf)
        }
        guard try recover(record) == master else { throw Failure.invalid }
        let changes: [String: Any] = ["version": 2, "domain": "other.org", "id": "SUU=",
            "salt": master.base64EncodedString(), "box": String(vector.dropLast()) + "A"]
        for (name, value) in changes {
            var altered = record
            altered[name] = value
            guard (try? recover(altered)) == nil else { throw Failure.invalid }
        }
    }
    #endif
}
