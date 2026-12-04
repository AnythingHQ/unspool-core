import UIKit

final class ShareViewController: UIViewController {
    private let label = UILabel()
    private let bar = UIProgressView(progressViewStyle: .default)

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        label.text = "Sending to your Mac…"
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

    private func send() async {
        let session = Session.shared
        guard let pair = session.pairId else { return finish("Open Unspool and pair with your Mac first.", error: true) }
        do {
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
