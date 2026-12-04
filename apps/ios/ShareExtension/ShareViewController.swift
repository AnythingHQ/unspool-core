import UIKit

final class ShareViewController: UIViewController {
    private let label = UILabel()
    private let bar = UIProgressView(progressViewStyle: .default)

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        label.text = "Sending…"
        label.textAlignment = .center
        label.numberOfLines = 0
        let stack = UIStackView(arrangedSubviews: [label, bar])
        stack.axis = .vertical
        stack.spacing = 16
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            stack.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 32),
            stack.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -32),
        ])
        Task { await send() }
    }

    private func finish(_ message: String?, error: Bool = false) {
        DispatchQueue.main.async {
            guard let message else { return self.extensionContext!.completeRequest(returningItems: nil) }
            self.label.text = message
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                if error {
                    self.extensionContext!.cancelRequest(withError: ShareError.nothingToShare)
                } else {
                    self.extensionContext!.completeRequest(returningItems: nil)
                }
            }
        }
    }

    private func choose(_ options: [(id: String, name: String)]) async -> String? {
        await withCheckedContinuation { continuation in
            DispatchQueue.main.async {
                let sheet = UIAlertController(title: "Send to", message: nil, preferredStyle: .actionSheet)
                for option in options {
                    sheet.addAction(UIAlertAction(title: option.name, style: .default) { _ in
                        continuation.resume(returning: option.id)
                    })
                }
                sheet.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in
                    continuation.resume(returning: nil)
                })
                sheet.popoverPresentationController?.sourceView = self.view
                self.present(sheet, animated: true)
            }
        }
    }

    private func send() async {
        let session = Session.shared
        do {
            let options = (try? session.destinations()) ?? []
            let chosen = options.count > 1 ? await choose(options) : (options.first?.id ?? session.pairId)
            guard let pair = chosen else {
                if options.isEmpty { return finish("Open Unspool and pair with a computer first.", error: true) }
                return DispatchQueue.main.async { self.extensionContext!.cancelRequest(withError: ShareError.nothingToShare) }
            }
            session.pairId = pair
            let providers = (extensionContext?.inputItems as? [NSExtensionItem] ?? []).flatMap { $0.attachments ?? [] }
            let outbox = try session.outbox()
            let jobs = try await ShareJob.stage(providers, outbox: outbox, pair: pair)
            let links = await ShareJob.links(providers)
            if jobs.isEmpty && links.isEmpty { throw ShareError.nothingToShare }
            let client = try session.client()
            for link in links { _ = try client.sendLink(pair: pair, url: link) }
            for (index, job) in jobs.enumerated() {
                try outbox.run(job, client: client) { sent, total in
                    let done = (Double(index) + Double(sent) / Double(max(total, 1))) / Double(jobs.count)
                    DispatchQueue.main.async { self.bar.progress = Float(done) }
                    return true
                }
            }
            finish(nil)
        } catch {
            finish("Saved. It will finish sending when you open Unspool.", error: false)
        }
    }
}
