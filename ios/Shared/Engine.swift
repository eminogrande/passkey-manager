import Foundation

enum Engine {
    enum Failure: LocalizedError {
        case excluded, invalid, damaged, rejected
        var errorDescription: String? {
            switch self {
            case .excluded: return "This passkey is already registered."
            case .invalid: return "Unable to read the passkey engine response."
            case .damaged: return "Check the recovery key and vault backup."
            case .rejected: return "The passkey engine could not complete this operation."
            }
        }
    }

    static func call(_ request: [String: Any]) throws -> [String: Any] {
        var input = try JSONSerialization.data(withJSONObject: request)
        defer { input.resetBytes(in: 0..<input.count) }
        guard input.count <= 16 << 20 else { throw Failure.rejected }
        input.append(0)
        let output = input.withUnsafeMutableBytes { buffer in
            PMCall(buffer.bindMemory(to: CChar.self).baseAddress)
        }
        guard let output else { throw Failure.invalid }
        defer { PMFree(output) }
        let data = Data(bytesNoCopy: output, count: strlen(output), deallocator: .none)
        guard let result = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw Failure.invalid
        }
        if let error = result["error"] as? String {
            // Network and decoder errors might contain untrusted or private text.
            switch error {
            case "excluded credential already registered": throw Failure.excluded
            case "wrong key or damaged vault": throw Failure.damaged
            default: throw Failure.rejected
            }
        }
        return result
    }
}
