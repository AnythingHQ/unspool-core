import Foundation

public struct Job: Codable, Equatable {
    public var id: String
    public var pair: String
    public var path: String
    public var name: String
    public var mime: String?
    public var transfer: String?
}

private final class Relay: UploadProgress, @unchecked Sendable {
    let handler: ((UInt64, UInt64) -> Bool)?

    init(_ handler: ((UInt64, UInt64) -> Bool)?) {
        self.handler = handler
    }

    func update(sent: UInt64, total: UInt64) -> Bool {
        handler?(sent, total) ?? true
    }
}

public final class Outbox: @unchecked Sendable {
    private let directory: URL
    private let fileManager = FileManager.default

    public init(directory: URL) throws {
        self.directory = directory
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    private func folder(_ id: String) -> URL { directory.appendingPathComponent(id, isDirectory: true) }
    private func record(_ id: String) -> URL { folder(id).appendingPathComponent("job.json") }

    private func save(_ job: Job) throws {
        try JSONEncoder().encode(job).write(to: record(job.id), options: .atomic)
    }

    public func enqueue(copying source: URL, name: String, mime: String?, pair: String) throws -> Job {
        let id = UUID().uuidString
        try fileManager.createDirectory(at: folder(id), withIntermediateDirectories: true)
        let target = folder(id).appendingPathComponent("payload")
        try fileManager.copyItem(at: source, to: target)
        let job = Job(id: id, pair: pair, path: target.path, name: name, mime: mime, transfer: nil)
        try save(job)
        return job
    }

    public func pending() -> [Job] {
        let ids = (try? fileManager.contentsOfDirectory(atPath: directory.path)) ?? []
        return ids.compactMap { id in
            (try? Data(contentsOf: record(id))).flatMap { try? JSONDecoder().decode(Job.self, from: $0) }
        }
    }

    public func run(_ job: Job, client: Client, progress: ((UInt64, UInt64) -> Bool)? = nil) throws {
        var job = job
        if job.transfer == nil {
            job.transfer = try client.prepare(pair: job.pair, path: job.path, name: job.name, mime: job.mime)
            try save(job)
        }
        try client.resume(transfer: job.transfer!, path: job.path, progress: Relay(progress))
        try? fileManager.removeItem(at: folder(job.id))
    }

    public func discard(_ job: Job, client: Client?) {
        if let transfer = job.transfer { try? client?.cancel(transfer: transfer) }
        try? fileManager.removeItem(at: folder(job.id))
    }
}
