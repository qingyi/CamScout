import Foundation

/// 设备 HTTP 访问（海康 ISAPI、大华 CGI），使用 URLSession 内置的 Digest/Basic 认证。
public final class DeviceHTTPClient: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    public struct Response: Sendable {
        public let status: Int
        public let body: Data
        public var text: String { String(data: body, encoding: .utf8) ?? String(data: body, encoding: .isoLatin1) ?? "" }
    }

    let baseURL: URL
    let username: String
    let password: String
    let log: Logger?
    private var session: URLSession!

    public init(host: String, port: Int?, https: Bool = false, username: String, password: String, timeout: TimeInterval = 8, log: Logger?) {
        var comps = URLComponents()
        comps.scheme = https ? "https" : "http"
        comps.host = host
        if let port, port != (https ? 443 : 80), port > 0 { comps.port = port }
        self.baseURL = comps.url!
        self.username = username
        self.password = password
        self.log = log
        super.init()
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout * 2
        cfg.httpCookieStorage = nil
        cfg.urlCache = nil
        session = URLSession(configuration: cfg, delegate: self, delegateQueue: nil)
    }

    deinit { session.invalidateAndCancel() }

    public func request(_ method: String, _ pathAndQuery: String, body: Data? = nil, contentType: String? = nil) async throws -> Response {
        guard let url = URL(string: pathAndQuery, relativeTo: baseURL) else {
            throw CamError.invalidInput("URL 无效：\(pathAndQuery)")
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.httpBody = body
        if let contentType { req.setValue(contentType, forHTTPHeaderField: "Content-Type") }
        log?.debug("HTTP \(method) \(url.absoluteString)\(body.map { "\n" + Redact.secrets(String(decoding: $0, as: UTF8.self)) } ?? "")")
        do {
            let (data, resp) = try await session.data(for: req)
            let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
            log?.debug("HTTP \(status) \(url.path)\n\(Redact.secrets(String(decoding: data.prefix(4000), as: UTF8.self)))")
            if status == 401 { throw CamError.authFailed }
            return Response(status: status, body: data)
        } catch let e as CamError {
            throw e
        } catch let e as URLError where e.code == .userAuthenticationRequired || e.code == .userCancelledAuthentication {
            throw CamError.authFailed
        } catch let e as URLError {
            throw CamError.network("\(url.host ?? ""): \(e.localizedDescription)")
        }
    }

    // MARK: URLSessionTaskDelegate

    public func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                           completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        let method = challenge.protectionSpace.authenticationMethod
        if method == NSURLAuthenticationMethodServerTrust, let trust = challenge.protectionSpace.serverTrust {
            // 摄像头普遍是自签名证书：只对局域网设备放行
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }
        if method == NSURLAuthenticationMethodHTTPDigest || method == NSURLAuthenticationMethodHTTPBasic || method == NSURLAuthenticationMethodDefault {
            if challenge.previousFailureCount > 0 {
                completionHandler(.cancelAuthenticationChallenge, nil)
                return
            }
            completionHandler(.useCredential, URLCredential(user: username, password: password, persistence: .none))
            return
        }
        completionHandler(.performDefaultHandling, nil)
    }
}
