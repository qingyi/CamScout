import Foundation

/// ONVIF WS-Discovery（239.255.255.250:3702），作为私有协议之外的兜底发现方式。
public enum WSDiscovery {
    public static let port: UInt16 = 3702
    public static let group = "239.255.255.250"

    public static func probeXML(messageID: String) -> String {
        """
        <?xml version="1.0" encoding="UTF-8"?>\
        <e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" \
        xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" \
        xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" \
        xmlns:dn="http://www.onvif.org/ver10/network/wsdl">\
        <e:Header><w:MessageID>uuid:\(messageID)</w:MessageID>\
        <w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>\
        <w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>\
        <e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>
        """
    }

    public static func discover(interfaces: [NetInterface], duration: TimeInterval, log: Logger) async -> [Device] {
        let payload = Data(probeXML(messageID: UUID().uuidString.lowercased()).utf8)
        log.packet("→ ONVIF 组播", "\(group):\(port)", payload)
        // 应答单播回源端口，不需要监听 3702（系统或其它软件可能占用）
        let ex = UDPExchange(destinationPort: port, multicastGroup: group, broadcast: false, listenPort: nil)
        let packets = await ex.run(interfaces: interfaces, payload: { _ in payload }, duration: duration,
                                   resendAt: [duration * 0.4], log: log)
        var seen = Set<String>()
        var out: [Device] = []
        for p in packets {
            guard let d = parseProbeMatch(p.data, sourceIP: p.sourceIP, interface: p.interface) else { continue }
            if seen.insert(d.id).inserted {
                log.packet("← ONVIF", p.sourceIP, p.data)
                out.append(d)
            }
        }
        log.info("ONVIF 发现 \(out.count) 台设备")
        return out
    }

    public static func parseProbeMatch(_ data: Data, sourceIP: String, interface: NetInterface?) -> Device? {
        guard let x = XMLLeaves(data), x.values["ProbeMatch"] != nil || x.values["XAddrs"] != nil else { return nil }
        let xaddrs = (x["XAddrs"] ?? "").split(separator: " ").map(String.init)
        let scopes = (x["Scopes"] ?? "").split(whereSeparator: \.isWhitespace).map(String.init)

        // 优先取 XAddrs 中与源地址一致的主机，避免多网卡设备报出别的地址
        var ip = sourceIP
        if let host = xaddrs.compactMap({ URL(string: $0)?.host }).first(where: { IPv4.isValid($0) }), host == sourceIP {
            ip = host
        }

        func scope(_ key: String) -> String? {
            for s in scopes {
                guard let r = s.range(of: "onvif://www.onvif.org/\(key)/", options: .caseInsensitive) else { continue }
                return String(s[r.upperBound...]).removingPercentEncoding
            }
            return nil
        }

        let macScope = scope("MAC") ?? ""
        var d = Device(id: Device.key(mac: macScope, ip: ip), vendor: .onvif)
        d.ipv4 = ip
        if !macScope.isEmpty { d.mac = MAC.normalize(macScope) }
        let name = scope("name") ?? ""
        let hardware = scope("hardware") ?? ""
        d.model = hardware.isEmpty ? name : hardware
        let lower = (name + " " + hardware + " " + scopes.joined(separator: " ")).lowercased()
        if lower.contains("hikvision") || lower.contains("hik") { d.vendor = .hikvision }
        else if lower.contains("dahua") { d.vendor = .dahua }
        d.onvifXAddrs = xaddrs
        if let u = xaddrs.compactMap({ URL(string: $0) }).first(where: { $0.host == ip }) {
            if u.scheme == "https" { d.httpsPort = u.port ?? 443 } else { d.httpPort = u.port ?? 80 }
        }
        d.interfaceName = interface?.name ?? ""
        d.sources = [.onvif]
        d.attributes["ONVIF.XAddrs"] = xaddrs.joined(separator: " ")
        d.attributes["ONVIF.Scopes"] = scopes.joined(separator: " ")
        if let addr = x["Address"] { d.attributes["ONVIF.EndpointReference"] = addr }
        return d
    }
}
