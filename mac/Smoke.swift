import CryptoKit
import Foundation

// Offline and in memory. The only inputs are the Android public demo assets.
func macSmoke() throws {
    enum Failure: Error { case fixture, wrapper, identity, vault, exchange, assertion }
    typealias Object = [String: Any]
    func asset(_ name: String, _ ext: String) throws -> Data {
        guard let url = Bundle.main.url(forResource: name, withExtension: ext) else { throw Failure.fixture }
        return try Data(contentsOf: url)
    }
    func digest(_ bytes: Data) -> String {
        SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }
    func encode(_ bytes: Data) -> String {
        bytes.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    func decode32(_ text: String) -> Data? {
        let base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard let data = Data(base64Encoded: base64 + "="), data.count == 32, encode(data) == text else { return nil }
        return data
    }

    #if DEBUG
    try UnlockKey.selfTest()
    #endif
    let original = String(decoding: try asset("key", "txt"), as: UTF8.self)
        .trimmingCharacters(in: .whitespacesAndNewlines)
    guard let master = decode32(original),
          try digest(asset("demo.txt", "filekey")) == "1866a8ded45283f15b4b3f869ff11c74e7e4b450a96557ba9dc332e67614a4ba"
    else { throw Failure.fixture }
    let prf = Data(repeating: 0x51, count: 32)
    let salt = Data(repeating: 0x72, count: 32)
    let key = try UnlockKey(master: master, domain: "vault.example.org", id: Data([1]), salt: salt, prf: prf)
    let copy = try JSONDecoder().decode(UnlockKey.self, from: JSONEncoder().encode(key))
    let root = encode(try copy.open(prf: prf))
    guard root == original, (try? copy.open(prf: salt)) == nil else { throw Failure.wrapper }
    let identity = try Engine.call(["op": "identity", "root": root])
    guard identity["pubkey"] as? String == "b6ee0ee9f1b7c6fb8946d7aa42f3250031a971918746c3ff60d673d1acffb484"
    else { throw Failure.identity }

    let blob = encode(try asset("demo", "pkv"))
    let listing = try Engine.call(["op": "list", "root": root, "blob": blob])
    guard let rows = listing["entries"] as? [Object], rows.count == 1,
          rows[0]["rp"] as? String == "filekey.app", rows[0]["prf"] as? Bool == true,
          let id = rows[0]["id"] as? String, !id.isEmpty,
          (try? Engine.call(["op": "list", "root": encode(salt), "blob": blob])) == nil
    else { throw Failure.vault }

    // Import a throwaway CXF passkey, then reopen the new encrypted vault.
    let exchange: Object = ["type": "passkey", "credentialId": "AQID", "rpId": "example.org",
        "username": "test", "userHandle": "BAUG", "key": encode(P256.Signing.PrivateKey().derRepresentation),
        "fido2Extensions": ["hmacCredentials": ["algorithm": "hmac-sha256",
            "credWithUV": encode(prf), "credWithoutUV": encode(salt)]]]
    let imported = try Engine.call(["op": "import", "root": root, "blob": blob, "exchange": exchange])
    guard let next = imported["blob"] as? String, next != blob,
          let entries = try Engine.call(["op": "list", "root": root, "blob": next])["entries"] as? [Object],
          entries.count == 2, entries[1]["id"] as? String == "AQID", entries[1]["prf"] as? Bool == true
    else { throw Failure.exchange }

    let first = encode(Data(SHA256.hash(data: Data("FILEKEY-v1/prf-input/identity".utf8))))
    let options: Object = ["rpId": "filekey.app", "userVerification": "required",
        "challenge": encode(SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }),
        "extensions": ["prf": ["eval": ["first": first]]]]
    let result = try Engine.call(["op": "get", "root": root, "blob": next, "id": id,
                                  "origin": "https://filekey.app", "options": options])
    guard let credential = result["response"] as? Object, credential["id"] as? String == id,
          let extensions = credential["clientExtensionResults"] as? Object,
          let output = extensions["prf"] as? Object, let values = output["results"] as? Object,
          let encoded = values["first"] as? String, let bytes = decode32(encoded),
          digest(bytes) == "5121e8499e90bec9ffcb804d67de2d383dee80dd9132913ebe07586a059b78d5"
    else { throw Failure.assertion }
    print("PASS macOS master key wrapping, Nostr identity, Android vault, CXF import and FileKey PRF")
}
