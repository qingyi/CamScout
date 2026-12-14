import Foundation

/// 海康 ISAPI（HTTP + Digest 认证）。要求本机能直接访问设备 IP（同网段或有路由）。
public struct ISAPI: Sendable {
    let http: DeviceHTTPClient

    public init(device: Device, credentials: Credentials, log: Logger) {
        http = DeviceHTTPClient(host: device.ipv4, port: device.httpPort, username: credentials.username,
                                password: credentials.password, log: log)
    }

    /// GET /ISAPI/System/deviceInfo
    public func deviceInfo() async throws -> [(String, String)] {
        let r = try await http.request("GET", "/ISAPI/System/deviceInfo")
        guard r.status == 200, let x = XMLLeaves(r.body) else { throw Self.statusError(r) }
        return x.orderedPairs
    }

    /// 读取 -> 修改 -> 写回 /ISAPI/System/Network/interfaces/1/ipAddress
    public func setNetwork(_ cfg: NetworkConfig) async throws {
        let path = "/ISAPI/System/Network/interfaces/1/ipAddress"
        let r = try await http.request("GET", path)
        guard r.status == 200 else { throw Self.statusError(r) }
        let newXML = try Self.patchIPAddressXML(r.text, cfg)
        do {
            let w = try await http.request("PUT", path, body: Data(newXML.utf8), contentType: "application/xml")
            try Self.checkResponseStatus(w)
        } catch CamError.network {
            // IP 立即生效时，设备常常来不及回应：视为已提交
            return
        }
    }

    public func reboot() async throws {
        let r = try await http.request("PUT", "/ISAPI/System/reboot")
        try Self.checkResponseStatus(r)
    }

    // MARK: - XML 处理

    /// 在设备返回的 <IPAddress> 文档里替换地址字段，保留其它字段（IPv6、DNS 等）原样
    public static func patchIPAddressXML(_ xml: String, _ cfg: NetworkConfig) throws -> String {
        var s = xml
        s = replaceFirst(in: s, tag: "addressingType", with: cfg.dhcp ? "dynamic" : "static")
        if cfg.dhcp { return s }

        // 网关在 <DefaultGateway><ipAddress>…</ipAddress></DefaultGateway>；先处理网关块，避免误改
        var gwBlock: Range<String.Index>?
        if let open = s.range(of: "<DefaultGateway"), let close = s.range(of: "</DefaultGateway>", range: open.upperBound..<s.endIndex) {
            gwBlock = open.lowerBound..<close.upperBound
        }
        // 设备 IP：网关块之外的第一个 <ipAddress>
        var searchStart = s.startIndex
        var replacedIP = false
        while let r = s.range(of: "<ipAddress>", range: searchStart..<s.endIndex) {
            if let g = gwBlock, g.contains(r.lowerBound) { searchStart = g.upperBound; continue }
            guard let end = s.range(of: "</ipAddress>", range: r.upperBound..<s.endIndex) else { break }
            s.replaceSubrange(r.upperBound..<end.lowerBound, with: cfg.ipv4)
            replacedIP = true
            break
        }
        guard replacedIP else { throw CamError.protocolError("设备返回的网络配置中没有 ipAddress 字段") }
        s = replaceFirst(in: s, tag: "subnetMask", with: cfg.subnetMask)

        if !cfg.gateway.isEmpty, let open = s.range(of: "<DefaultGateway"), let close = s.range(of: "</DefaultGateway>", range: open.upperBound..<s.endIndex) {
            var block = String(s[open.lowerBound..<close.upperBound])
            block = replaceFirst(in: block, tag: "ipAddress", with: cfg.gateway)
            s.replaceSubrange(open.lowerBound..<close.upperBound, with: block)
        }
        return s
    }

    static func replaceFirst(in s: String, tag: String, with value: String) -> String {
        guard let open = s.range(of: "<\(tag)>"), let close = s.range(of: "</\(tag)>", range: open.upperBound..<s.endIndex) else { return s }
        var out = s
        out.replaceSubrange(open.upperBound..<close.lowerBound, with: value.xmlEscaped)
        return out
    }

    /// ISAPI <ResponseStatus>：statusCode 1=OK，7=需重启生效
    static func checkResponseStatus(_ r: DeviceHTTPClient.Response) throws {
        if let x = XMLLeaves(r.body), x.root == "ResponseStatus" {
            let code = x["statusCode"] ?? ""
            if code == "1" || code == "7" { return }
            throw CamError.deviceRejected("\(x["statusString"] ?? "") \(x["subStatusCode"] ?? "")".trimmingCharacters(in: .whitespaces))
        }
        guard (200..<300).contains(r.status) else { throw statusError(r) }
    }

    static func statusError(_ r: DeviceHTTPClient.Response) -> CamError {
        if r.status == 401 { return .authFailed }
        if let x = XMLLeaves(r.body), let s = x["statusString"] ?? x["subStatusCode"] { return .deviceRejected("HTTP \(r.status) \(s)") }
        return .deviceRejected("HTTP \(r.status)")
    }
}
