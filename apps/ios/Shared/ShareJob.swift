import Foundation
import UniformTypeIdentifiers

public enum ShareError: Error {
    case nothingToShare
}

public enum ShareJob {
    public static func stage(_ providers: [NSItemProvider], outbox: Outbox, pair: String) async throws -> [Job] {
        var jobs: [Job] = []
        for provider in providers {
            guard let type = provider.registeredTypeIdentifiers.first(where: {
                UTType($0)?.conforms(to: .data) == true
            }) else { continue }
            let mime = UTType(type)?.preferredMIMEType
            jobs.append(try await withCheckedThrowingContinuation { continuation in
                _ = provider.loadFileRepresentation(forTypeIdentifier: type) { url, error in
                    guard let url else {
                        continuation.resume(throwing: error ?? ShareError.nothingToShare)
                        return
                    }
                    let name = provider.suggestedName.map { name in
                        url.pathExtension.isEmpty || name.hasSuffix(".\(url.pathExtension)")
                            ? name : "\(name).\(url.pathExtension)"
                    } ?? url.lastPathComponent
                    do {
                        continuation.resume(returning: try outbox.enqueue(copying: url, name: name, mime: mime, pair: pair))
                    } catch {
                        continuation.resume(throwing: error)
                    }
                }
            })
        }
        if jobs.isEmpty { throw ShareError.nothingToShare }
        return jobs
    }
}
