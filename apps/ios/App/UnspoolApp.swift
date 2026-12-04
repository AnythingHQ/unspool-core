import SwiftUI

@main
struct UnspoolApp: App {
    @State private var message = "Scan the code shown by Unspool on your Mac or Windows PC with the Camera app."
    @State private var invite = ""

    var body: some Scene {
        WindowGroup {
            VStack(spacing: 16) {
                Text(message).multilineTextAlignment(.center)
                TextField("unspool://pair#…", text: $invite)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled()
                Button("Pair") { pair(invite) }
                    .disabled(invite.isEmpty)
            }
            .padding(24)
            .onOpenURL { pair($0.absoluteString) }
            .task { await resume() }
        }
    }

    private func pair(_ link: String) {
        message = "Pairing…"
        Task.detached {
            do {
                try Session.shared.pair(invite: link)
                await MainActor.run { message = "Paired. Share a file to Unspool from any app. Pair again to add another computer."; invite = "" }
            } catch {
                await MainActor.run { message = "Pairing failed: \(error)" }
            }
        }
    }

    private func resume() async {
        await Task.detached {
            guard let outbox = try? Session.shared.outbox(), let client = try? Session.shared.client() else { return }
            for job in outbox.pending() { try? outbox.run(job, client: client) }
        }.value
    }
}
