// Test adapter for filekey.mjs. Never linked into the iOS app or provider.
import Foundation

let input = FileHandle.standardInput.readDataToEndOfFile()
do {
    guard let request = try JSONSerialization.jsonObject(with: input) as? [String: Any] else {
        throw Engine.Failure.invalid
    }
    let result = try Engine.call(request)
    FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: result))
} catch {
    print("{\"error\":\"request rejected\"}")
}
