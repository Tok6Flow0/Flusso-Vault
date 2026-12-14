import Foundation
import Network

/// A short-lived OAuth redirect receiver. No Vault operations are exposed on this socket.
@MainActor
final class Callback {
    private let listener: NWListener
    private let state: String
    private let events = AsyncThrowingStream<String, Error>.makeStream(bufferingPolicy: .bufferingOldest(2))
    private var timeout: Task<Void, Never>?
    private var ready = false
    private var finished = false

    init(state: String) throws {
        self.state = state
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        listener = try NWListener(using: parameters)
    }

    func start(timeout duration: Duration = .seconds(300)) async throws -> String {
        listener.stateUpdateHandler = { [weak self] status in
            Task { @MainActor [weak self] in
                guard let self, !finished else { return }
                switch status {
                case .ready:
                    guard let port = listener.port, port != .any else { return stop() }
                    // A second readiness event is never an authorization code.
                    guard !ready else { return }
                    ready = true
                    events.continuation.yield("http://127.0.0.1:\(port.rawValue)/oauth/callback")
                case .failed, .cancelled: stop()
                default: break
                }
            }
        }
        listener.newConnectionLimit = 16
        listener.newConnectionHandler = { [weak self] connection in
            Task { @MainActor [weak self] in
                guard let self, ready, !finished,
                      case let .hostPort(.ipv4(address), _) = connection.endpoint, address == .loopback
                else { return connection.cancel() }
                connection.start(queue: .main)
                DispatchQueue.main.asyncAfter(deadline: .now() + 5) { connection.cancel() }
                receive(connection, buffer: Data())
            }
        }
        timeout = Task { [weak self] in
            do { try await Task.sleep(for: duration) } catch { return }
            self?.stop(.timedOut)
        }
        listener.start(queue: .main)
        return try await next()
    }

    func next() async throws -> String {
        var iterator = events.stream.makeAsyncIterator()
        guard let value = try await iterator.next() else { throw FlussoError.unavailable }
        return value
    }

    func stop(_ error: FlussoError = .unavailable) {
        finished = true
        listener.cancel()
        timeout?.cancel()
        events.continuation.finish(throwing: error)
    }

    private func receive(_ connection: NWConnection, buffer: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 16384 - buffer.count) { [weak self] chunk, _, done, error in
            Task { @MainActor [weak self] in
                guard let self, !finished, let port = listener.port, let chunk, error == nil else {
                    return connection.cancel()
                }
                let request = buffer + chunk
                guard request.range(of: Data("\r\n\r\n".utf8)) != nil else {
                    if done || request.count >= 16384 { return connection.cancel() }
                    return receive(connection, buffer: request)
                }
                guard let result = Self.parse(request, port: port.rawValue, state: state) else {
                    return connection.cancel()
                }
                let reply = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'\r\n\r\nReturn to Vault to see your connection status. You can close this tab."
                connection.send(content: Data(reply.utf8), completion: .contentProcessed { _ in connection.cancel() })
                switch result {
                case .success(let code):
                    events.continuation.yield(code)
                    stop()
                case .failure(let error): stop(error)
                }
            }
        }
    }

    nonisolated static func parse(_ data: Data, port: UInt16, state: String) -> Result<String, FlussoError>? {
        guard data.count <= 16384, let raw = String(data: data, encoding: .ascii),
              let end = raw.range(of: "\r\n\r\n"), end.upperBound == raw.endIndex else { return nil }
        let lines = raw[..<end.lowerBound].components(separatedBy: "\r\n")
        guard lines.allSatisfy({ !$0.isEmpty && !$0.contains(where: \.isNewline) }) else { return nil }
        let request = lines[0].components(separatedBy: " ")
        let hosts = lines.filter { $0.lowercased().hasPrefix("host:") }
        guard request.count == 3, request[0] == "GET", request[2] == "HTTP/1.1",
              hosts.count == 1, hosts[0].dropFirst(5).trimmingCharacters(in: .whitespaces) == "127.0.0.1:\(port)",
              request[1].hasPrefix("/oauth/callback?"), !request[1].contains("#"),
              let items = URLComponents(string: request[1], encodingInvalidCharacters: false)?.queryItems,
              items.count == 3, Set(items.map(\.name)).count == items.count,
              items.contains(URLQueryItem(name: "state", value: state)),
              items.contains(URLQueryItem(name: "iss", value: Flusso.origin)) else { return nil }
        if items.contains(where: { $0.name == "error" }) { return .failure(.denied) }
        guard let code = items.first(where: { $0.name == "code" })?.value,
              Flusso.validOpaque(code, max: 4096) else { return nil }
        return .success(code)
    }
}
