import Foundation

/// 海康 SADP（Search Active Devices Protocol）
///
/// UDP 组播 239.255.255.250:37020，XML 报文。
/// 报文格式参考：MatrixEditor/hiktools、cameronnewman/hikvision-tooling（逆向资料，非官方文档）。
public enum SADP {
    public static let port: UInt16 = 37020
    public static let group = "239.255.255.250"

    static var exchange: UDPExchange {
        UDPExchange(destinationPort: port, multicastGroup: group, broadcast: true, listenPort: port)
    }

    static func newUUID() -> String { UUID().uuidString.uppercased() }

    public static func inquiryXML(uuid: String) -> String {
        #"<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>\#(uuid)</Uuid><Types>inquiry</Types></Probe>"#
    }

    // MARK: - 搜索

    public static func discover(interfaces: [NetInterface], duration: TimeInterval, log: Logger) async -> [Device] {
        let uuid = newUUID()
        let payload = Data(inquiryXML(uuid: uuid).utf8)
        log.packet("→ SADP 组播", "\(group):\(port)", payload)
        let packets = await exchange.run(interfaces: interfaces, payload: { _ in payload }, duration: duration,
                                         resendAt: [duration * 0.4], log: log)
        var seen = Set<String>()
        var out: [Device] = []
        for p in packets {
            guard let d = parseProbeMatch(p.data, interface: p.interface) else { continue }
            if seen.insert(d.id).inserted {
                log.packet("← SADP", p.sourceIP, p.data)
                out.append(d)
            }
        }
        log.info("SADP 发现 \(out.count) 台设备")
        return out
    }

    /// 解析设备的 <ProbeMatch> 应答
    public static func parseProbeMatch(_ data: Data, interface: NetInterface?) -> Device? {
        guard let x = XMLLeaves(data), x.root == "ProbeMatch" else { return nil }
        let types = (x["Types"] ?? "").lowercased()
        guard types.isEmpty || types.hasPrefix("inquiry") else { return nil }
        let rawMAC = x["MAC"] ?? ""
        let ip = x["IPv4Address"] ?? ""
        guard !rawMAC.isEmpty || !ip.isEmpty else { return nil }

        var d = Device(id: Device.key(mac: rawMAC, ip: ip), vendor: .hikvision)
        d.rawMAC = rawMAC
        d.mac = MAC.normalize(rawMAC)
        d.ipv4 = ip
        d.subnetMask = x["IPv4SubnetMask"] ?? ""
        d.gateway = x["IPv4Gateway"] ?? ""
        d.dhcp = x["DHCP"].map { $0.lowercased() == "true" }
        d.model = x["DeviceDescription"] ?? ""
        d.deviceClass = x["DeviceType"] ?? ""
        d.serial = x["DeviceSN"] ?? ""
        d.httpPort = x["HttpPort"].flatMap { Int($0) }
        d.sdkPort = x["CommandPort"].flatMap { Int($0) }
        d.firmware = x["SoftwareVersion"] ?? ""
        if let a = x["Activated"]?.lowercased() {
            d.activation = a == "true" ? .activated : a == "false" ? .inactive : .unknown
        }
        d.interfaceName = interface?.name ?? ""
        d.sources = [.sadp]
        for (k, v) in x.orderedPairs { d.attributes["SADP.\(k)"] = v }
        return d
    }

    // MARK: - 命令

    /// 发送一条 SADP 命令并等待该设备的应答（按 Uuid / MAC + Types 匹配）
    static func command(_ xml: String, types: String, device: Device, interfaces: [NetInterface],
                        timeout: TimeInterval, log: Logger) async throws -> XMLLeaves {
        let targets = interfaces.filter { $0.name == device.interfaceName }
        let useIfaces = targets.isEmpty ? interfaces : targets
        let payload = Data(xml.utf8)
        log.packet("→ SADP \(types)", device.mac, payload)

        let uuid = XMLLeaves(payload)?["Uuid"] ?? ""
        let mac = device.mac
        let wantedTypes = types.lowercased()
        let match: @Sendable (UDPPacket) -> Bool = { p in
            guard let x = XMLLeaves(p.data), x.root == "ProbeMatch" else { return false }
            let t = (x["Types"] ?? "").lowercased()
            if t.hasPrefix("inquiry") { return false }
            if let u = x["Uuid"], !uuid.isEmpty, u.uppercased() == uuid { return true }
            if let m = x["MAC"], MAC.normalize(m) == mac, t == wantedTypes { return true }
            return false
        }
        let packets = await exchange.run(interfaces: useIfaces, payload: { _ in payload }, duration: timeout,
                                         resendAt: [1.5], log: log, stopWhen: match)
        guard let p = packets.last(where: match), let x = XMLLeaves(p.data) else {
            throw CamError.timeout("SADP \(types) 未收到 \(device.mac) 的应答")
        }
        log.packet("← SADP \(types)", p.sourceIP, p.data)
        return x
    }

    static func checkResult(_ x: XMLLeaves, action: String) throws {
        let result = (x["Result"] ?? "").lowercased()
        switch result {
        case "success", "succeed", "ok", "true":
            return
        case "denied":
            throw CamError.authFailed
        case "":
            // 部分固件不回 Result，只回同 Types 的报文：视为成功，由用户刷新确认
            return
        default:
            let detail = [x["Result"], x["ErrorCode"], x["Description"]].compactMap { $0 }.joined(separator: " ")
            throw CamError.deviceRejected("\(action) 失败（\(detail)）")
        }
    }

    public static func updateXML(uuid: String, device: Device, config: NetworkConfig, password: String) -> String {
        let mac = MAC.hikvisionFormat(device.rawMAC.isEmpty ? device.mac : device.rawMAC)
        let cmdPort = device.sdkPort ?? 8000
        let ip = config.dhcp ? device.ipv4 : config.ipv4
        let mask = config.dhcp ? device.subnetMask : config.subnetMask
        let gw = config.dhcp ? device.gateway : config.gateway
        return #"<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>\#(uuid)</Uuid><Types>update</Types><PWErrorParse>true</PWErrorParse><MAC>\#(mac)</MAC><Password>\#(password.xmlEscaped)</Password><IPv4Address>\#(ip)</IPv4Address><CommandPort>\#(cmdPort)</CommandPort><IPv4SubnetMask>\#(mask)</IPv4SubnetMask><IPv4Gateway>\#(gw)</IPv4Gateway><DHCP>\#(config.dhcp ? "true" : "false")</DHCP></Probe>"#
    }

    public static func activateXML(uuid: String, device: Device, password: String) -> String {
        let mac = MAC.hikvisionFormat(device.rawMAC.isEmpty ? device.mac : device.rawMAC)
        return #"<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>\#(uuid)</Uuid><MAC>\#(mac)</MAC><Types>activate</Types><Password>\#(password.xmlEscaped)</Password></Probe>"#
    }

    public static func rebootXML(uuid: String, device: Device, password: String) -> String {
        let mac = MAC.hikvisionFormat(device.rawMAC.isEmpty ? device.mac : device.rawMAC)
        return #"<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>\#(uuid)</Uuid><MAC>\#(mac)</MAC><Types>reboot</Types><Password>\#(password.xmlEscaped)</Password></Probe>"#
    }

    /// 修改网络参数（跨网段可用）。SADP 只认 admin 账号的密码。
    public static func update(device: Device, config: NetworkConfig, password: String,
                              interfaces: [NetInterface], log: Logger) async throws {
        let xml = updateXML(uuid: newUUID(), device: device, config: config, password: password)
        let x = try await command(xml, types: "update", device: device, interfaces: interfaces, timeout: 6, log: log)
        try checkResult(x, action: "修改网络参数")
    }

    /// 激活（设置 admin 初始密码）。
    /// 说明：新固件可能要求先 exchangecode 再发送加密密码，该流程无公开资料；
    /// 设备拒绝明文激活时会返回错误，此时可改用浏览器打开设备网页激活。
    public static func activate(device: Device, password: String, interfaces: [NetInterface], log: Logger) async throws {
        let xml = activateXML(uuid: newUUID(), device: device, password: password)
        let x = try await command(xml, types: "activate", device: device, interfaces: interfaces, timeout: 8, log: log)
        try checkResult(x, action: "激活")
    }

    public static func reboot(device: Device, password: String, interfaces: [NetInterface], log: Logger) async throws {
        let xml = rebootXML(uuid: newUUID(), device: device, password: password)
        let x = try await command(xml, types: "reboot", device: device, interfaces: interfaces, timeout: 6, log: log)
        try checkResult(x, action: "重启")
    }
}
