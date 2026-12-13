import AppKit
import AuthenticationServices
import LocalAuthentication

// The request handling, WebAuthn conversion and verification are shared with iOS.
private final class ActionButton: NSButton {
    var tap: (() -> Void)?
    @objc func clicked() { tap?() }
}

extension CredentialProviderViewController {
    func setupMacView() {
        let size = NSSize(width: 440, height: 380)
        preferredContentSize = size
        let scroll = NSScrollView(frame: NSRect(origin: .zero, size: size))
        scroll.hasVerticalScroller = true
        scroll.drawsBackground = false
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 14
        stack.edgeInsets = NSEdgeInsets(top: 22, left: 24, bottom: 22, right: 24)
        stack.translatesAutoresizingMaskIntoConstraints = false
        scroll.documentView = stack
        NSLayoutConstraint.activate([
            stack.widthAnchor.constraint(equalTo: scroll.contentView.widthAnchor),
            stack.leadingAnchor.constraint(equalTo: scroll.contentView.leadingAnchor),
            stack.topAnchor.constraint(equalTo: scroll.contentView.topAnchor)
        ])
        view = scroll
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(hostBackgrounded),
                                                               name: name, object: nil)
        }
    }

    func text(_ value: String, _ style: NSFont.TextStyle, _ color: NSColor = .labelColor) {
        let label = NSTextField(wrappingLabelWithString: value)
        label.font = .preferredFont(forTextStyle: style)
        label.textColor = color
        label.lineBreakMode = .byCharWrapping
        stack.addArrangedSubview(label)
        label.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -48).isActive = true
    }

    func button(_ title: String, primary: Bool = true, tap: @escaping () -> Void) {
        let control = ActionButton(title: title, target: nil, action: #selector(ActionButton.clicked))
        control.target = control
        control.tap = tap
        control.bezelStyle = .rounded
        control.controlSize = .large
        control.cell?.lineBreakMode = .byTruncatingMiddle
        if !primary { control.keyEquivalent = "\u{1b}" }
        stack.addArrangedSubview(control)
        control.widthAnchor.constraint(equalTo: stack.widthAnchor, constant: -48).isActive = true
    }
}

// Provider has no network entitlement. Only the containing app pulls backups.
enum Vault {
    struct Failure: LocalizedError {
        let errorDescription: String?
    }
    static let isDemo = false

    static func call(_ request: [String: Any], context: LAContext) throws -> [String: Any] {
        guard let op = request["op"] as? String, ["list", "get", "create"].contains(op) else {
            throw Engine.Failure.rejected
        }
        guard Store.exists else {
            throw Failure(errorDescription: "Restore your Android test vault in the AutoFill build first.")
        }
        let vault = try Store.load(context: context)
        var fields: [String: Any] = ["op": op, "root": vault.root, "blob": vault.blob]
        for key in ["origin", "hash", "options", "id"] { fields[key] = request[key] }
        var result = try Engine.call(fields)
        if op == "create" {
            guard let next = result.removeValue(forKey: "blob") as? String else { throw Engine.Failure.invalid }
            // Return the registration to the browser only after a durable, conflict-checked save.
            try Store.save(root: vault.root, blob: next, previous: vault.blob, context: context)
        }
        return result
    }
}
