import AVFoundation
import SwiftUI
import Vision

struct Scanner: View {
    let receive: (String?) -> Void
    @StateObject private var camera = RecoveryCamera()

    var body: some View {
        VStack(spacing: 16) {
            Text("Scan your recovery QR").font(.title2.bold())
            CameraPreview(session: camera.session)
                .frame(width: 384, height: 256).background(.black)
                .clipShape(RoundedRectangle(cornerRadius: 12))
            Text(camera.message).multilineTextAlignment(.center).frame(width: 384)
            Button("Cancel") { camera.finish(nil) }.keyboardShortcut(.cancelAction)
        }
        .padding(24)
        .task { await camera.start(receive) }
        .onDisappear { camera.stop() }
    }
}

private struct CameraPreview: NSViewRepresentable {
    let session: AVCaptureSession

    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.videoGravity = .resizeAspectFill
        view.layer = preview
        view.wantsLayer = true
        return view
    }

    func updateNSView(_ view: NSView, context: Context) {}
}

private final class RecoveryCamera: NSObject, ObservableObject, AVCaptureVideoDataOutputSampleBufferDelegate {
    let session = AVCaptureSession()
    @Published var message = "Hold your phone’s recovery QR in front of the camera."
    private let queue = DispatchQueue(label: "pm.recovery.camera")
    private var callback: ((String?) -> Void)?
    private var scanning = false // Accessed only on queue.

    @MainActor func start(_ receive: @escaping (String?) -> Void) async {
        callback = receive
        let allowed = await AVCaptureDevice.requestAccess(for: .video)
        guard !Task.isCancelled, callback != nil else { return }
        guard allowed else {
            message = "Allow camera access in System Settings → Privacy & Security → Camera, or enter the key manually."
            return
        }
        queue.async {
            let output = AVCaptureVideoDataOutput()
            guard let device = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: device),
                  self.session.canAddInput(input), self.session.canAddOutput(output) else {
                self.unavailable()
                return
            }
            self.session.addInput(input)
            output.alwaysDiscardsLateVideoFrames = true
            output.setSampleBufferDelegate(self, queue: self.queue)
            self.session.addOutput(output)
            self.session.startRunning()
            self.scanning = self.session.isRunning
            if !self.scanning { self.unavailable() }
        }
    }

    private func unavailable() {
        DispatchQueue.main.async { self.message = "Camera unavailable. Try again or enter the key manually." }
    }

    func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer,
                       from connection: AVCaptureConnection) {
        guard scanning else { return }
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        let handler = VNImageRequestHandler(cmSampleBuffer: sampleBuffer, options: [:])
        guard (try? handler.perform([request])) != nil,
              let code = request.results?.first?.payloadStringValue,
              code.hasPrefix("PM1:"), code.utf8.count == 47 else { return }
        scanning = false
        DispatchQueue.main.async { self.finish(code) }
    }

    @MainActor func finish(_ code: String?) {
        guard let receive = callback else { return }
        stop()
        receive(code)
    }

    @MainActor func stop() {
        callback = nil
        queue.async {
            self.scanning = false
            self.session.stopRunning()
        }
    }
}
