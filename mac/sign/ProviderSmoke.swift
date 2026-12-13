// Compile only for --check. Exercise the real Apple input and output types
// around the Android public fixture without touching Keychain or user data.
import AuthenticationServices
import CryptoKit
import Foundation

@main
struct ProviderSmoke {
    static func main() throws {
        enum Failure: Error { case fixture, assertion }
        func fixture(_ name: String) throws -> Data {
            try Data(contentsOf: URL(fileURLWithPath: "android/assets/" + name))
        }
        let root = String(decoding: try fixture("key.txt"), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let blob = encoded(try fixture("demo.pkv"))
        let list = try Engine.call(["op": "list", "root": root, "blob": blob])
        guard let entries = list["entries"] as? [Object], let row = entries.first,
              let rp = row["rp"] as? String, rp == "filekey.app" else { throw Failure.fixture }
        let id = try decoded(row["id"])
        let handle = try decoded(row["userHandle"])
        let hash = Data(SHA256.hash(data: Data("test-client-data".utf8)))
        let salt = Data(SHA256.hash(data: Data("FILEKEY-v1/prf-input/identity".utf8)))
        let input = Input(saltInput1: salt, saltInput2: Data("independent-test".utf8))
        var options = assertionOptions(rp, id, input)
        options["challenge"] = encoded(hash)
        let result = try Engine.call(["op": "get", "root": root, "blob": blob, "id": encoded(id),
                                      "hash": encoded(hash), "origin": "https://" + rp, "options": options])
        guard let credential = result["response"] as? Object, let fields = credential["response"] as? Object,
              let ext = credential["clientExtensionResults"] as? Object, let output = ext["prf"] as? Object
        else { throw Failure.assertion }
        let apple = try assertionResult(rp, hash, id, handle, input, credential, fields, output)
        guard apple.credentialID == id, apple.userHandle == handle, apple.clientDataHash == hash,
              apple.relyingParty == rp, let prf = apple.extensionOutput?.prf, let second = prf.second,
              second != prf.first, second.bitCount == 256,
              (try? assertionResult(rp, hash, id, handle, input, credential, fields, [:])) == nil,
              (try? assertionResult(rp, hash, Data([1]), handle, input, credential, fields, output)) == nil
        else { throw Failure.assertion }
        let digest = prf.first.withUnsafeBytes { SHA256.hash(data: Data($0)) }
        guard digest.map({ String(format: "%02x", $0) }).joined() ==
                "5121e8499e90bec9ffcb804d67de2d383dee80dd9132913ebe07586a059b78d5"
        else { throw Failure.assertion }
        print("PASS Android fixture through macOS ASPasskeyAssertionCredential, two PRF results and negative checks")
    }
}
