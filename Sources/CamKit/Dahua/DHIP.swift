import Foundation

/// 大华 DHIP 组播发现/配置协议（ConfigTool 使用）
///
/// UDP 组播 239.255.255.251:37810。报文 = 32 字节头 + JSON。
/// 头部：20 00 00 00 'D' 'H' 'I' 'P' | 8 字节 0 | len(LE32) | 0(LE32) | len(LE32) | 0(LE32)
/// 参考：mcw0/DahuaConsole（net.py dh_discover）、Midnight Blue 对 Lorex（大华 OEM）的分析。
public enum DHIP {
    public static let port: UInt16 = 37810
    public static let group = "239.255.255.251"

    static var exchange: UDPExchange {
        UDPExchange(destinationPort: port, multicastGroup: group, broadcast: false, listenPort: port)
    }

    // MARK: - 编解码

    public static func frame(_ json: [String: Any]) -> Data {
        let body = (try? JSONSerialization.data(withJSONObject: json, options: [.sortedKeys])) ?? Data()
        var h = Data([0x20, 0, 0, 0, 0x44, 0x48, 0x49, 0x50])
        h.append(Data(count: 8))
        h.append(le32(body.count)); h.append(le32(0))
        h.append(le32(body.count)); h.append(le32(0))
        return h + body
    }

    static func le32(_ v: Int) -> Data {
        let u = UInt32(truncatingIfNeeded: v)
        return Data([UInt8(u & 0xFF), UInt8(u >> 8 & 0xFF), UInt8(u >> 16 & 0xFF), UInt8(u >> 24 & 0xFF)])
    }

    /// 取出 JSON 部分
    public static func unframe(_ data: Data) -> [String: Any]? {
        var body = data
        if data.count >= 32, data[data.startIndex + 4..<data.startIndex + 8] == Data("DHIP".utf8) {
            body = data.subdata(in: data.startIndex + 32..<data.endIndex)
        } else if let i = data.firstIndex(of: UInt8(ascii: "{")) {
            body = data.subdata(in: i..<data.endIndex)
        }
        while let last = body.last, last == 0 || last == 0x0A || last == 0x0D { body.removeLast() }
        return (try? JSONSerialization.jsonObject(with: body)) as? [String: Any]
    }

    // MARK: - 搜索

    public static func searchRequest() -> [String: Any] {
        ["method": "DHDiscover.search", "params": ["mac": "", "uni": 1]]
    }

    public static func discover(interfaces: [NetInterface], duration: TimeInterval, log: Logger) async -> [Device] {
        let payload = frame(searchRequest())
        log.packet("→ DHIP 组播", "\(group):\(port)", payload)
        let packets = await exchange.run(interfaces: interfaces, payload: { _ in payload }, duration: duration,
                                         resendAt: [duration * 0.4], log: log)
        var seen = Set<String>()
        var out: [Device] = []
        for p in packets {
            guard let json = unframe(p.data), let d = parseDeviceInfo(json, interface: p.interface) else { continue }
            if seen.insert(d.id).inserted {
                log.packet("← DHIP", p.sourceIP, p.data)
                out.append(d)
            }
        }
        log.info("DHIP 发现 \(out.count) 台设备")
        return out
    }

    /// 解析 client.notifyDevInfo 应答
    public static func parseDeviceInfo(_ json: [String: Any], interface: NetInterface?) -> Device? {
        let params = json["params"] as? [String: Any] ?? [:]
        guard let info = params["deviceInfo"] as? [String: Any] else { return nil }
        let rawMAC = (info["mac"] as? String) ?? (json["mac"] as? String) ?? ""
        let v4 = info["IPv4Address"] as? [String: Any] ?? [:]
        let ip = v4["IPAddress"] as? String ?? ""
        guard !rawMAC.isEmpty || !ip.isEmpty else { return nil }

        var d = Device(id: Device.key(mac: rawMAC, ip: ip), vendor: .dahua)
        d.rawMAC = rawMAC
        d.mac = MAC.normalize(rawMAC)
        d.ipv4 = ip
        d.subnetMask = v4["SubnetMask"] as? String ?? ""
        d.gateway = v4["DefaultGateway"] as? String ?? ""
        d.dhcp = v4["DhcpEnable"] as? Bool
        d.model = (info["DeviceType"] as? String) ?? (info["DetailType"] as? String) ?? ""
        d.deviceClass = info["DeviceClass"] as? String ?? ""
        d.serial = info["SerialNo"] as? String ?? ""
        d.firmware = info["Version"] as? String ?? ""
        d.httpPort = intValue(info["HttpPort"])
        d.httpsPort = intValue(info["HttpsPort"])
        d.sdkPort = intValue(info["Port"])
        // NetSDK byInitStatus：bit0~1  0=老设备无初始化功能 1=未初始化 2=已初始化
        if let initStatus = intValue(info["Init"]) {
            switch initStatus & 0x3 {
            case 1: d.activation = .inactive
            case 2: d.activation = .activated
            default: d.activation = .unknown
            }
        }
        if let vendor = info["Vendor"] as? String, !vendor.isEmpty { d.attributes["DHIP.Vendor"] = vendor }
        d.interfaceName = interface?.name ?? ""
        d.sources = [.dhip]
        flatten(info, prefix: "DHIP", into: &d.attributes)
        return d
    }

    static func intValue(_ any: Any?) -> Int? {
        if let i = any as? Int { return i }
        if let n = any as? NSNumber { return n.intValue }
        if let s = any as? String { return Int(s) }
        return nil
    }

    static func flatten(_ obj: [String: Any], prefix: String, into out: inout [String: String]) {
        for (k, v) in obj {
            let key = "\(prefix).\(k)"
            switch v {
            case let dict as [String: Any]: flatten(dict, prefix: key, into: &out)
            case let arr as [Any]: out[key] = arr.map { "\($0)" }.joined(separator: ",")
            case let n as NSNumber where CFGetTypeID(n) == CFBooleanGetTypeID(): out[key] = n.boolValue ? "true" : "false"
            default: out[key] = "\(v)"
            }
        }
    }

    // MARK: - 针对单台设备的组播请求

    static func call(method: String, params: [String: Any], device: Device, interfaces: [NetInterface],
                     timeout: TimeInterval, log: Logger) async throws -> [String: Any] {
        let targets = interfaces.filter { $0.name == device.interfaceName }
        let useIfaces = targets.isEmpty ? interfaces : targets
        let payload = frame(["method": method, "params": params])
        log.packet("→ DHIP \(method)", device.mac, payload)
        let mac = device.mac
        let match: @Sendable (UDPPacket) -> Bool = { p in
            guard let j = unframe(p.data) else { return false }
            let m = (j["method"] as? String) ?? ""
            if m == "DHDiscover.search" || m == "client.notifyDevInfo" { return false }
            let rmac = (j["mac"] as? String) ?? ((j["params"] as? [String: Any])?["mac"] as? String) ?? ""
            return MAC.normalize(rmac) == mac
        }
        let packets = await exchange.run(interfaces: useIfaces, payload: { _ in payload }, duration: timeout,
                                         resendAt: [1.5], log: log, stopWhen: match)
        guard let p = packets.last(where: match), let j = unframe(p.data) else {
            throw CamError.timeout("DHIP \(method) 未收到 \(device.mac) 的应答")
        }
        log.packet("← DHIP \(method)", p.sourceIP, p.data)
        return j
    }

    /// Security.getEncryptInfo -> RSA 公钥（N、E 十六进制）
    static func encryptInfo(device: Device, interfaces: [NetInterface], log: Logger) async throws -> (n: String, e: String, ciphers: [String]) {
        let j = try await call(method: "Security.getEncryptInfo", params: ["mac": MAC.dahuaFormat(device.mac), "uni": 1],
                               device: device, interfaces: interfaces, timeout: 4, log: log)
        let params = j["params"] as? [String: Any] ?? [:]
        guard let pub = params["pub"] as? String else { throw CamError.protocolError("设备未返回加密公钥") }
        var n = "", e = ""
        for part in pub.split(separator: ",") {
            let kv = part.split(separator: ":", maxSplits: 1).map { String($0).trimmingCharacters(in: .whitespaces) }
            guard kv.count == 2 else { continue }
            if kv[0] == "N" { n = kv[1] } else if kv[0] == "E" { e = kv[1] }
        }
        guard !n.isEmpty, !e.isEmpty else { throw CamError.protocolError("公钥格式无法识别：\(pub)") }
        return (n, e, params["cipher"] as? [String] ?? [])
    }

    /// 生成加密参数：salt = RSA(随机 AES 密钥) 的十六进制，content = AES-ECB(零填充 JSON) 的 Base64
    public static func encryptedParams(content: [String: Any], mac: String, rsaN: String, rsaE: String) throws -> [String: Any] {
        let aesKeyString = Crypto.randomAlnum(16)
        let key = try Crypto.rsaPublicKey(modulusHex: rsaN, exponentHex: rsaE)
        let salt = try Crypto.rsaEncrypt(Data(aesKeyString.utf8), key: key).hexString
        let plain = try JSONSerialization.data(withJSONObject: content, options: [.sortedKeys])
        let cipher = try Crypto.aesECBZeroPadded(plain, key: Data(aesKeyString.utf8))
        return ["mac": mac, "uni": 1, "cipher": "AES", "salt": salt, "content": cipher.base64EncodedString()]
    }

    static func checkResult(_ j: [String: Any], action: String) throws {
        let params = j["params"] as? [String: Any]
        let result = (j["result"] as? Bool) ?? (params?["result"] as? Bool)
        if result == true { return }
        let err = j["error"] as? [String: Any]
        let code = DHIP.intValue(err?["code"])
        let msg = (err?["message"] as? String) ?? ""
        if code == 268894209 || code == 268632079 || msg.lowercased().contains("password") { throw CamError.authFailed }
        if result == false || err != nil {
            throw CamError.deviceRejected("\(action) 失败\(code.map { "（错误码 \($0)）" } ?? "") \(msg)")
        }
        throw CamError.protocolError("\(action)：无法识别的应答")
    }

    /// 初始化（激活）设备：设置 admin 初始密码。
    /// 加密字段与内容格式来自逆向资料，需真机确认；失败时可改用浏览器打开设备网页初始化。
    public static func initialize(device: Device, password: String, interfaces: [NetInterface], log: Logger) async throws {
        let info = try await encryptInfo(device: device, interfaces: interfaces, log: log)
        let mac = MAC.dahuaFormat(device.mac)
        let content: [String: Any] = ["Pwd": password, "MacAddr": mac, "PwdResetWay": 0]
        let params = try encryptedParams(content: content, mac: mac, rsaN: info.n, rsaE: info.e)
        let j = try await call(method: "DevInit.account", params: params, device: device, interfaces: interfaces, timeout: 8, log: log)
        try checkResult(j, action: "初始化")
    }

    /// 通过组播修改网络参数（跨网段）。需真机确认，失败时请把电脑加到设备网段后用 HTTP 修改。
    public static func setNetwork(device: Device, config: NetworkConfig, credentials: Credentials,
                                  interfaces: [NetInterface], log: Logger) async throws {
        let info = try await encryptInfo(device: device, interfaces: interfaces, log: log)
        let mac = MAC.dahuaFormat(device.mac)
        let v4: [String: Any] = [
            "DhcpEnable": config.dhcp,
            "IPAddress": config.dhcp ? device.ipv4 : config.ipv4,
            "SubnetMask": config.dhcp ? device.subnetMask : config.subnetMask,
            "DefaultGateway": config.dhcp ? device.gateway : config.gateway,
        ]
        let content: [String: Any] = ["IPv4Address": v4, "UserName": credentials.username, "Password": credentials.password]
        let params = try encryptedParams(content: content, mac: mac, rsaN: info.n, rsaE: info.e)
        let j = try await call(method: "DHDiscover.setConfig", params: params, device: device, interfaces: interfaces, timeout: 8, log: log)
        try checkResult(j, action: "修改网络参数")
    }
}
