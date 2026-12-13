#if SIGNED_EXCHANGE
import AuthenticationServices
import CryptoKit
import Foundation

// The system supplies opaque tokens. Never accept a token or secret via URL,
// pasteboard, IPC, command-line argument or a transfer file.
enum CredentialTransfer {
    typealias Record = [String: Any]

    @MainActor
    static func receive(_ token: UUID) async throws -> Data {
        let data = try await ASCredentialImportManager().importCredentials(token: token)
        var passkeys = [Record]()
        for account in data.accounts {
            for item in account.items {
                for credential in item.credentials {
                    guard case .passkey(let key) = credential else { continue }
                    guard passkeys.count < 1000 else { throw Engine.Failure.rejected }
                    passkeys.append(try record(key))
                }
            }
        }
        guard !passkeys.isEmpty else { throw Engine.Failure.rejected }
        let bytes = try JSONSerialization.data(withJSONObject: ["credentials": passkeys])
        guard bytes.count <= 1 << 20 else { throw Engine.Failure.rejected }
        return bytes
    }

    static func record(_ key: ASImportableCredential.Passkey) throws -> Record {
        // Never put a vault recovery passkey inside the vault it recovers.
        guard !key.userHandle.starts(with: "PM1-unlock:".utf8) else { throw Engine.Failure.rejected }
        let encode = Operation.encode
        // The shared Go importer verifies the PKCS#8 P-256 key and RP.
        var row: Record = ["type": "passkey", "credentialId": encode(key.credentialID),
            "rpId": key.relyingPartyIdentifier, "username": key.userName,
            "userDisplayName": key.userDisplayName, "userHandle": encode(key.userHandle),
            "key": encode(key.key)]
        if #available(macOS 26.4, *), let h = key.fido2Extensions?.hmacCredentials {
            guard case .sha256 = h.algorithm, h.credentialWithUV.count == 32,
                  h.credentialWithoutUV.count == 32 else { throw Engine.Failure.rejected }
            row["fido2Extensions"] = ["hmacCredentials": ["algorithm": "hmac-sha256",
                "credWithUV": encode(h.credentialWithUV), "credWithoutUV": encode(h.credentialWithoutUV)]]
        }
        return row
    }

    #if DEBUG
    static func selfTest() throws {
        let p256 = P256.Signing.PrivateKey().derRepresentation
        let handle = Data([1])
        let basic = ASImportableCredential.Passkey(credentialID: Data([2]), relyingPartyIdentifier: "example.org",
            userName: "test", userDisplayName: "Test", userHandle: handle, key: p256)
        var keys = [try record(basic)]
        guard keys[0]["fido2Extensions"] == nil else { throw Engine.Failure.invalid }
        if #available(macOS 26.4, *) {
            let a = Data(repeating: 1, count: 32)
            let b = Data(repeating: 2, count: 32)
            let h = ASImportableFIDO2HMACCredential(algorithm: .sha256, credentialWithUV: a, credentialWithoutUV: b)
            let key = ASImportableCredential.Passkey(credentialID: Data([3]), relyingPartyIdentifier: "example.org",
                userName: "second", userDisplayName: "Test", userHandle: handle, key: p256,
                fido2Extensions: ASImportableFIDO2Extensions(hmacCredentials: h))
            keys.append(try record(key))
            guard let fido = keys[1]["fido2Extensions"] as? [String: [String: String]],
                  fido["hmacCredentials"]?["credWithUV"] == Operation.encode(a),
                  fido["hmacCredentials"]?["credWithoutUV"] == Operation.encode(b) else { throw Engine.Failure.invalid }
        }
        let initial = try Engine.call(["op": "init"])
        guard let root = initial["root"], let blob = initial["blob"] else { throw Engine.Failure.invalid }
        let imported = try Engine.call(["op": "import", "root": root, "blob": blob,
                                        "exchange": ["credentials": keys]])
        guard let rows = imported["entries"] as? [Record], rows.count == keys.count,
              rows[0]["prf"] as? Bool == false, keys.count == 1 || rows[1]["prf"] as? Bool == true
        else { throw Engine.Failure.invalid }
        print("PASS Apple credential exchange data conversion and PRF flags:", keys.count)
    }
    #endif
}
#endif
