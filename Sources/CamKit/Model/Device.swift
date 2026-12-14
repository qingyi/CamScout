import Foundation

public enum Vendor: String, Sendable, Codable, CaseIterable, Hashable {
    case hikvision, dahua, onvif
    public var displayName: String {
        switch self {
        case .hikvision: return "海康威视"
        case .dahua: return "大华"
        case .onvif: return "ONVIF"
        }
    }
}

public enum DiscoverySource: String, Sendable, Codable, CaseIterable, Hashable {
    case sadp = "SADP", dhip = "DHIP", onvif = "ONVIF"
}

public enum ActivationState: String, Sendable, Codable, Hashable {
    case activated, inactive, unknown
    public var displayName: String {
        switch self {
        case .activated: return "已激活"
        case .inactive: return "未激活"
        case .unknown: return "—"
        }
    }
}

/// 搜索到的一台设备（多个协议的结果按 MAC/IP 合并）
public struct Device: Identifiable, Sendable, Hashable {
    public var id: String
    public var vendor: Vendor
    public var model: String = ""
    public var deviceClass: String = ""
    public var serial: String = ""
    /// 规范化 MAC："AA:BB:CC:DD:EE:FF"
    public var mac: String = ""
    /// 设备原始报文里的 MAC 写法（下发命令时原样带回）
    public var rawMAC: String = ""
    public var ipv4: String = ""
    public var subnetMask: String = ""
    public var gateway: String = ""
    public var dhcp: Bool?
    public var httpPort: Int?
    public var httpsPort: Int?
    /// 海康 CommandPort(8000) / 大华 TCP 端口(37777)
    public var sdkPort: Int?
    public var firmware: String = ""
    public var activation: ActivationState = .unknown
    public var interfaceName: String = ""
    public var sources: Set<DiscoverySource> = []
    public var onvifXAddrs: [String] = []
    public var lastSeen: Date = Date()
    /// 原始字段，键带协议前缀，例如 "SADP.DeviceType"
    public var attributes: [String: String] = [:]

    public init(id: String, vendor: Vendor) {
        self.id = id
        self.vendor = vendor
    }

    public static func key(mac: String, ip: String) -> String {
        let m = MAC.normalize(mac)
        if m.count == 17 && m != "00:00:00:00:00:00" { return m }
        return "ip:\(ip)"
    }

    public var ipSortKey: UInt32 { IPv4.sortKey(ipv4) }
    public var sourcesText: String { sources.map(\.rawValue).sorted().joined(separator: "+") }
    public var httpPortText: String { httpPort.map(String.init) ?? "" }

    /// 浏览器访问地址
    public var webURL: URL? {
        guard !ipv4.isEmpty else { return nil }
        if let p = httpPort, p > 0 { return URL(string: p == 80 ? "http://\(ipv4)/" : "http://\(ipv4):\(p)/") }
        if let p = httpsPort, p > 0 { return URL(string: p == 443 ? "https://\(ipv4)/" : "https://\(ipv4):\(p)/") }
        return URL(string: "http://\(ipv4)/")
    }

    public var canActivate: Bool { activation == .inactive && vendor != .onvif }

    /// 把另一个协议得到的信息合并进来（已有的私有协议字段优先）
    public mutating func merge(_ o: Device) {
        if vendor == .onvif && o.vendor != .onvif { vendor = o.vendor }
        func fill(_ a: inout String, _ b: String) { if a.isEmpty { a = b } }
        let preferOther = o.sources.contains(.sadp) || o.sources.contains(.dhip)
        if preferOther {
            if !o.ipv4.isEmpty { ipv4 = o.ipv4 }
            if !o.subnetMask.isEmpty { subnetMask = o.subnetMask }
            if !o.gateway.isEmpty { gateway = o.gateway }
            if !o.model.isEmpty { model = o.model }
            if !o.firmware.isEmpty { firmware = o.firmware }
            if o.activation != .unknown { activation = o.activation }
            if o.dhcp != nil { dhcp = o.dhcp }
            if o.httpPort != nil { httpPort = o.httpPort }
            if o.sdkPort != nil { sdkPort = o.sdkPort }
            if !o.rawMAC.isEmpty { rawMAC = o.rawMAC }
        }
        fill(&model, o.model); fill(&deviceClass, o.deviceClass); fill(&serial, o.serial)
        fill(&mac, o.mac); fill(&rawMAC, o.rawMAC); fill(&ipv4, o.ipv4)
        fill(&subnetMask, o.subnetMask); fill(&gateway, o.gateway); fill(&firmware, o.firmware)
        fill(&interfaceName, o.interfaceName)
        if dhcp == nil { dhcp = o.dhcp }
        if httpPort == nil { httpPort = o.httpPort }
        if httpsPort == nil { httpsPort = o.httpsPort }
        if sdkPort == nil { sdkPort = o.sdkPort }
        if activation == .unknown { activation = o.activation }
        sources.formUnion(o.sources)
        for x in o.onvifXAddrs where !onvifXAddrs.contains(x) { onvifXAddrs.append(x) }
        lastSeen = max(lastSeen, o.lastSeen)
        attributes.merge(o.attributes) { _, new in new }
    }
}

public enum DeviceMerger {
    /// 先按 MAC 合并，再把只有 IP 的（ONVIF）记录并入同 IP 的设备
    public static func merge(_ records: [Device]) -> [Device] {
        var byID: [String: Device] = [:]
        var order: [String] = []
        for r in records {
            if var existing = byID[r.id] {
                existing.merge(r)
                byID[r.id] = existing
            } else {
                byID[r.id] = r
                order.append(r.id)
            }
        }
        for id in order where id.hasPrefix("ip:") {
            guard let ipOnly = byID[id] else { continue }
            if let targetID = order.first(where: { !$0.hasPrefix("ip:") && byID[$0]?.ipv4 == ipOnly.ipv4 }) {
                byID[targetID]!.merge(ipOnly)
                byID[id] = nil
            }
        }
        return order.compactMap { byID[$0] }
    }
}

/// 设备网络参数
public struct NetworkConfig: Sendable, Hashable {
    public var ipv4: String
    public var subnetMask: String
    public var gateway: String
    public var dhcp: Bool

    public init(ipv4: String, subnetMask: String, gateway: String, dhcp: Bool) {
        self.ipv4 = ipv4
        self.subnetMask = subnetMask
        self.gateway = gateway
        self.dhcp = dhcp
    }

    public func validate() throws {
        if dhcp { return }
        guard IPv4.isValid(ipv4) else { throw CamError.invalidInput("IP 地址格式不正确：\(ipv4)") }
        guard IPv4.isValidMask(subnetMask) else { throw CamError.invalidInput("子网掩码不正确：\(subnetMask)") }
        if !gateway.isEmpty {
            guard IPv4.isValid(gateway) else { throw CamError.invalidInput("网关格式不正确：\(gateway)") }
            guard IPv4.sameSubnet(ipv4, gateway, mask: subnetMask) else {
                throw CamError.invalidInput("网关 \(gateway) 与 IP \(ipv4) 不在同一网段")
            }
        }
    }
}

public struct Credentials: Sendable, Hashable {
    public var username: String
    public var password: String
    public init(username: String, password: String) {
        self.username = username
        self.password = password
    }
}

public enum CamError: Error, LocalizedError, Sendable {
    case invalidInput(String)
    case authFailed
    case timeout(String)
    case deviceRejected(String)
    case network(String)
    case unsupported(String)
    case protocolError(String)

    public var errorDescription: String? {
        switch self {
        case .invalidInput(let s): return s
        case .authFailed: return "用户名或密码错误（或账号已被锁定）"
        case .timeout(let s): return "设备无响应：\(s)"
        case .deviceRejected(let s): return "设备拒绝：\(s)"
        case .network(let s): return "网络错误：\(s)"
        case .unsupported(let s): return "不支持：\(s)"
        case .protocolError(let s): return "协议错误：\(s)"
        }
    }
}

/// 海康/大华通用的密码强度要求：8–16 位，至少包含数字、小写、大写、符号中的两类
public enum PasswordPolicy {
    public static func check(_ pwd: String, username: String = "admin") -> String? {
        if pwd.count < 8 || pwd.count > 16 { return "密码长度需为 8–16 位" }
        if pwd.lowercased().contains(username.lowercased()) { return "密码不能包含用户名" }
        var kinds = 0
        if pwd.contains(where: \.isNumber) { kinds += 1 }
        if pwd.contains(where: \.isLowercase) { kinds += 1 }
        if pwd.contains(where: \.isUppercase) { kinds += 1 }
        if pwd.contains(where: { !$0.isLetter && !$0.isNumber }) { kinds += 1 }
        if kinds < 2 { return "密码需包含数字、小写字母、大写字母、特殊符号中的至少两类" }
        if pwd.contains(where: { $0 == " " || !$0.isASCII }) { return "密码只能使用 ASCII 字符且不能含空格" }
        return nil
    }
}
