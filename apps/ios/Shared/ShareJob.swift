import Foundation
import UniformTypeIdentifiers

public enum ShareError: Error {
    case nothingToShare
}

public enum ShareJob {
    public static func links(_ providers: [NSItemProvider]) async -> [String] {
        var found: [String] = []
        for provider in providers where provider.hasItemConformingToTypeIdentifier(UTType.url.identifier) {
            let item = try? await provider.loadItem(forTypeIdentifier: UTType.url.identifier)
            if let url = item as? URL, !url.isFileURL, ["http", "https"].contains(url.scheme?.lowercased()) {
                found.append(url.absoluteString)
            }
        }
        return found
    }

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
        return jobs
    }
}
