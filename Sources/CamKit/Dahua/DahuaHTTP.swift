import Foundation

/// 大华 HTTP CGI 接口（Digest 认证），要求本机能直接访问设备 IP。
public struct DahuaHTTP: Sendable {
    let http: DeviceHTTPClient

    public init(device: Device, credentials: Credentials, log: Logger) {
        http = DeviceHTTPClient(host: device.ipv4, port: device.httpPort, username: credentials.username,
                                password: credentials.password, log: log)
    }

    /// 解析 "key=value" 行
    public static func parseKV(_ text: String) -> [(String, String)] {
        text.split(whereSeparator: \.isNewline).compactMap { sub -> (String, String)? in
            let line = String(sub)
            guard let eq = line.firstIndex(of: "=") else { return nil }
            let key = String(line[line.startIndex..<eq]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            return (key, value)
        }
    }

    func get(_ path: String) async throws -> String {
        let r = try await http.request("GET", path)
        guard r.status == 200 else { throw CamError.deviceRejected("HTTP \(r.status) \(r.text.prefix(100))") }
        return r.text
    }

    public func deviceInfo() async throws -> [(String, String)] {
        var out: [(String, String)] = []
        for action in ["getSystemInfo", "getSoftwareVersion", "getDeviceType", "getMachineName"] {
            if let t = try? await get("/cgi-bin/magicBox.cgi?action=\(action)") { out += Self.parseKV(t) }
        }
        if out.isEmpty { _ = try await get("/cgi-bin/magicBox.cgi?action=getSystemInfo") }
        return out
    }

    public func defaultInterface() async throws -> String {
        let t = try await get("/cgi-bin/configManager.cgi?action=getConfig&name=Network")
        return Self.parseKV(t).first { $0.0 == "table.Network.DefaultInterface" }?.1 ?? "eth0"
    }

    public static func setNetworkQuery(interface ifname: String, _ cfg: NetworkConfig) -> String {
        var items = [URLQueryItem(name: "action", value: "setConfig"),
                     URLQueryItem(name: "Network.\(ifname).DhcpEnable", value: cfg.dhcp ? "true" : "false")]
        if !cfg.dhcp {
            items.append(URLQueryItem(name: "Network.\(ifname).IPAddress", value: cfg.ipv4))
            items.append(URLQueryItem(name: "Network.\(ifname).SubnetMask", value: cfg.subnetMask))
            if !cfg.gateway.isEmpty { items.append(URLQueryItem(name: "Network.\(ifname).DefaultGateway", value: cfg.gateway)) }
        }
        var c = URLComponents()
        c.path = "/cgi-bin/configManager.cgi"
        c.queryItems = items
        return c.string!
    }

    public func setNetwork(_ cfg: NetworkConfig) async throws {
        let ifname = try await defaultInterface()
        do {
            let t = try await get(Self.setNetworkQuery(interface: ifname, cfg))
            guard t.trimmingCharacters(in: .whitespacesAndNewlines).uppercased().hasPrefix("OK") else {
                throw CamError.deviceRejected(t.trimmingCharacters(in: .whitespacesAndNewlines))
            }
        } catch CamError.network {
            return // IP 立即生效导致连接中断：视为已提交
        }
    }

    public func reboot() async throws {
        let t = try await get("/cgi-bin/magicBox.cgi?action=reboot")
        guard t.uppercased().contains("OK") else { throw CamError.deviceRejected(t) }
    }
}
