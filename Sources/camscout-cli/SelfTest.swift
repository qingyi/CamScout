import Foundation
import CamKit
import Security

/// 没有 Xcode 时 swift-testing/XCTest 不可用，用这个自检代替单元测试。
enum SelfTest {
    nonisolated(unsafe) static var failures = 0
    nonisolated(unsafe) static var passes = 0

    static func expect(_ cond: @autoclosure () -> Bool, _ name: String, file: String = #fileID, line: Int = #line) {
        if cond() { passes += 1 } else { failures += 1; print("✗ \(name)  (\(file):\(line))") }
    }

    static func run() -> Bool {
        ipv4(); mac(); sadp(); dhip(); onvif(); merge(); isapi(); dahuaHTTP(); csv(); crypto(); password(); redact()
        print("自检：通过 \(passes)，失败 \(failures)")
        return failures == 0
    }

    static func ipv4() {
        expect(IPv4.parse("192.168.1.64") == 0xC0A80140, "parse")
        expect(IPv4.parse("192.168.1") == nil && IPv4.parse("1.2.3.256") == nil && IPv4.parse("a.b.c.d") == nil, "parse invalid")
        expect(IPv4.increment("192.168.1.254", by: 1) == "192.168.1.255", "inc no mask")
        expect(IPv4.increment("192.168.1.254", by: 1, mask: "255.255.255.0") == nil, "inc broadcast rejected")
        expect(IPv4.increment("192.168.1.10", by: 5, mask: "255.255.255.0") == "192.168.1.15", "inc")
        expect(IPv4.increment("192.168.0.255", by: 1, mask: "255.255.0.0") == "192.168.1.0", "inc carry /16")
        expect(IPv4.isValidMask("255.255.255.0") && IPv4.isValidMask("255.255.252.0") && !IPv4.isValidMask("255.0.255.0"), "mask")
        expect(IPv4.sameSubnet("192.168.1.64", "192.168.1.1", mask: "255.255.255.0"), "same subnet")
        expect(!IPv4.sameSubnet("192.168.1.64", "192.168.0.1", mask: "255.255.255.0"), "diff subnet")
    }

    static func mac() {
        expect(MAC.normalize("c0-56-e3-aa-bb-0c") == "C0:56:E3:AA:BB:0C", "mac dash")
        expect(MAC.normalize("3cef8c112233") == "3C:EF:8C:11:22:33", "mac bare")
        expect(MAC.hikvisionFormat("C0:56:E3:AA:BB:0C") == "c0-56-e3-aa-bb-0c", "hik mac")
        expect(MAC.dahuaFormat("3C-EF-8C-11-22-33") == "3c:ef:8c:11:22:33", "dahua mac")
    }

    static let sadpSample = """
    <?xml version="1.0" encoding="UTF-8"?>
    <ProbeMatch>
    <Uuid>13A888A9-F1B1-4020-AE9F-05607682D23B</Uuid>
    <Types>inquiry</Types>
    <DeviceType>139264</DeviceType>
    <DeviceDescription>DS-2CD2143G2-I</DeviceDescription>
    <DeviceSN>DS-2CD2143G2-I20210101AAWRF12345678</DeviceSN>
    <CommandPort>8000</CommandPort>
    <HttpPort>80</HttpPort>
    <MAC>c0-56-e3-aa-bb-0c</MAC>
    <IPv4Address>192.168.1.64</IPv4Address>
    <IPv4SubnetMask>255.255.255.0</IPv4SubnetMask>
    <IPv4Gateway>192.168.1.1</IPv4Gateway>
    <IPv6Address>::</IPv6Address>
    <DHCP>false</DHCP>
    <SoftwareVersion>V5.7.3build 220112</SoftwareVersion>
    <DSPVersion>V7.3 build 211206</DSPVersion>
    <Activated>false</Activated>
    <PasswordResetAbility>true</PasswordResetAbility>
    </ProbeMatch>
    """

    static func sadp() {
        let d = SADP.parseProbeMatch(Data(sadpSample.utf8), interface: nil)
        expect(d != nil, "sadp parse")
        guard let d else { return }
        expect(d.id == "C0:56:E3:AA:BB:0C" && d.vendor == .hikvision, "sadp id")
        expect(d.ipv4 == "192.168.1.64" && d.subnetMask == "255.255.255.0" && d.gateway == "192.168.1.1", "sadp net")
        expect(d.model == "DS-2CD2143G2-I" && d.httpPort == 80 && d.sdkPort == 8000 && d.dhcp == false, "sadp fields")
        expect(d.activation == .inactive, "sadp activation")
        expect(d.attributes["SADP.DSPVersion"] == "V7.3 build 211206", "sadp attrs")

        let cfg = NetworkConfig(ipv4: "192.168.0.64", subnetMask: "255.255.255.0", gateway: "192.168.0.1", dhcp: false)
        let xml = SADP.updateXML(uuid: "U1", device: d, config: cfg, password: "a<b&c")
        let x = XMLLeaves(xml)
        expect(x?["Types"] == "update" && x?["MAC"] == "c0-56-e3-aa-bb-0c" && x?["IPv4Address"] == "192.168.0.64", "sadp update xml")
        expect(x?["Password"] == "a<b&c" && x?["CommandPort"] == "8000" && x?["DHCP"] == "false", "sadp update escaping")
        expect(XMLLeaves(SADP.activateXML(uuid: "U2", device: d, password: "Abcd1234"))?["Types"] == "activate", "sadp activate xml")

        // 命令应答不应被当作发现结果
        let resp = "<?xml version=\"1.0\"?><ProbeMatch><Uuid>U1</Uuid><MAC>c0-56-e3-aa-bb-0c</MAC><Types>update</Types><Result>success</Result></ProbeMatch>"
        expect(SADP.parseProbeMatch(Data(resp.utf8), interface: nil) == nil, "sadp ignore cmd response")
    }

    static func dhip() {
        let req = DHIP.frame(DHIP.searchRequest())
        expect(req.count > 32 && Array(req.prefix(8)) == [0x20, 0, 0, 0, 0x44, 0x48, 0x49, 0x50], "dhip header magic")
        let len = Int(req[16]) | Int(req[17]) << 8 | Int(req[18]) << 16 | Int(req[19]) << 24
        expect(len == req.count - 32 && req[24] == req[16], "dhip header length")
        expect((DHIP.unframe(req)?["method"] as? String) == "DHDiscover.search", "dhip roundtrip")

        let body = """
        {"mac":"3c:ef:8c:11:22:33","method":"client.notifyDevInfo","params":{"deviceInfo":{"DeviceClass":"IPC","DeviceType":"IPC-HFW2431S-S-S2","HttpPort":80,"IPv4Address":{"DefaultGateway":"192.168.1.1","DhcpEnable":false,"IPAddress":"192.168.1.108","SubnetMask":"255.255.255.0"},"Init":1,"Port":37777,"SerialNo":"6G0ABCDEF123456","Vendor":"General","Version":"2.800.0000000.16.R","mac":"3c:ef:8c:11:22:33"}}}\u{0}
        """
        var resp = Data([0x20, 0, 0, 0, 0x44, 0x48, 0x49, 0x50]) + Data(count: 24)
        resp.append(Data(body.utf8))
        let d = DHIP.unframe(resp).flatMap { DHIP.parseDeviceInfo($0, interface: nil) }
        expect(d != nil, "dhip parse")
        guard let d else { return }
        expect(d.id == "3C:EF:8C:11:22:33" && d.vendor == .dahua && d.ipv4 == "192.168.1.108", "dhip id/ip")
        expect(d.model == "IPC-HFW2431S-S-S2" && d.deviceClass == "IPC" && d.sdkPort == 37777 && d.httpPort == 80, "dhip fields")
        expect(d.activation == .inactive && d.dhcp == false && d.serial == "6G0ABCDEF123456", "dhip init/dhcp")
        expect(d.attributes["DHIP.IPv4Address.SubnetMask"] == "255.255.255.0", "dhip flatten")
    }

    static func onvif() {
        let xml = """
        <?xml version="1.0" encoding="UTF-8"?><env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:wsadis="http://schemas.xmlsoap.org/ws/2004/08/addressing"><env:Header/><env:Body><d:ProbeMatches><d:ProbeMatch><wsadis:EndpointReference><wsadis:Address>urn:uuid:abc</wsadis:Address></wsadis:EndpointReference><d:Types>dn:NetworkVideoTransmitter</d:Types><d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/HIKVISION%20DS-2CD2143G2-I onvif://www.onvif.org/hardware/DS-2CD2143G2-I onvif://www.onvif.org/MAC/c0:56:e3:aa:bb:0c</d:Scopes><d:XAddrs>http://192.168.1.64/onvif/device_service http://[fe80::1]/onvif/device_service</d:XAddrs><d:MetadataVersion>10</d:MetadataVersion></d:ProbeMatch></d:ProbeMatches></env:Body></env:Envelope>
        """
        let d = WSDiscovery.parseProbeMatch(Data(xml.utf8), sourceIP: "192.168.1.64", interface: nil)
        expect(d != nil, "onvif parse")
        guard let d else { return }
        expect(d.vendor == .hikvision && d.model == "DS-2CD2143G2-I" && d.mac == "C0:56:E3:AA:BB:0C", "onvif fields")
        expect(d.httpPort == 80 && d.onvifXAddrs.count == 2, "onvif xaddrs")
    }

    static func merge() {
        var a = SADP.parseProbeMatch(Data(sadpSample.utf8), interface: nil)!
        a.lastSeen = Date(timeIntervalSince1970: 0)
        var o = Device(id: "ip:192.168.1.64", vendor: .onvif)
        o.ipv4 = "192.168.1.64"; o.sources = [.onvif]; o.onvifXAddrs = ["http://192.168.1.64/onvif/device_service"]
        var other = Device(id: "ip:192.168.1.99", vendor: .onvif)
        other.ipv4 = "192.168.1.99"; other.sources = [.onvif]
        let m = DeviceMerger.merge([o, a, other])
        expect(m.count == 2, "merge count")
        let hik = m.first { $0.id == a.id }
        expect(hik?.sources == [.sadp, .onvif] && hik?.vendor == .hikvision && hik?.onvifXAddrs.count == 1, "merge onvif into sadp")
    }

    static func isapi() {
        let xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <IPAddress version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
        <ipVersion>dual</ipVersion>
        <addressingType>static</addressingType>
        <ipAddress>192.168.1.64</ipAddress>
        <subnetMask>255.255.255.0</subnetMask>
        <ipv6Address>::</ipv6Address>
        <DefaultGateway><ipAddress>192.168.1.1</ipAddress></DefaultGateway>
        <PrimaryDNS><ipAddress>8.8.8.8</ipAddress></PrimaryDNS>
        </IPAddress>
        """
        let cfg = NetworkConfig(ipv4: "10.0.0.20", subnetMask: "255.255.0.0", gateway: "10.0.0.1", dhcp: false)
        let out = try? ISAPI.patchIPAddressXML(xml, cfg)
        expect(out?.contains("<ipAddress>10.0.0.20</ipAddress>\n<subnetMask>255.255.0.0</subnetMask>") == true, "isapi ip/mask")
        expect(out?.contains("<DefaultGateway><ipAddress>10.0.0.1</ipAddress></DefaultGateway>") == true, "isapi gateway")
        expect(out?.contains("<PrimaryDNS><ipAddress>8.8.8.8</ipAddress></PrimaryDNS>") == true, "isapi dns untouched")
        let dhcp = try? ISAPI.patchIPAddressXML(xml, NetworkConfig(ipv4: "", subnetMask: "", gateway: "", dhcp: true))
        expect(dhcp?.contains("<addressingType>dynamic</addressingType>") == true && dhcp?.contains("192.168.1.64") == true, "isapi dhcp")
        // 网关块排在前面时也不能把网关当成设备 IP
        let swapped = "<IPAddress><DefaultGateway><ipAddress>1.1.1.1</ipAddress></DefaultGateway><ipAddress>1.1.1.5</ipAddress><subnetMask>255.0.0.0</subnetMask></IPAddress>"
        let s2 = try? ISAPI.patchIPAddressXML(swapped, cfg)
        expect(s2 == "<IPAddress><DefaultGateway><ipAddress>10.0.0.1</ipAddress></DefaultGateway><ipAddress>10.0.0.20</ipAddress><subnetMask>255.255.0.0</subnetMask></IPAddress>", "isapi gw first")
    }

    static func dahuaHTTP() {
        let kv = DahuaHTTP.parseKV("table.Network.DefaultInterface=eth0\r\ntable.Network.eth0.IPAddress=192.168.1.108\n")
        expect(kv.count == 2 && kv[0].1 == "eth0" && kv[1].0 == "table.Network.eth0.IPAddress", "dahua kv")
        let q = DahuaHTTP.setNetworkQuery(interface: "eth0", NetworkConfig(ipv4: "192.168.0.108", subnetMask: "255.255.255.0", gateway: "192.168.0.1", dhcp: false))
        expect(q.contains("action=setConfig") && q.contains("Network.eth0.IPAddress=192.168.0.108") && q.contains("Network.eth0.DhcpEnable=false"), "dahua set query")
    }

    static func csv() {
        var d = Device(id: "x", vendor: .dahua)
        d.model = "A,B"; d.serial = "=cmd"
        let s = CSVExport.make([d])
        expect(s.hasPrefix("\u{FEFF}厂商,"), "csv bom/header")
        expect(s.contains("\"A,B\"") && s.contains("'=cmd"), "csv escaping")
    }

    static func crypto() {
        // 用系统生成的 RSA 密钥验证"由 N/E 构造公钥 + PKCS1 加密"能被私钥解开
        let attrs: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 1024]
        guard let priv = SecKeyCreateRandomKey(attrs as CFDictionary, nil), let pub = SecKeyCopyPublicKey(priv),
              let der = SecKeyCopyExternalRepresentation(pub, nil) as Data? else { expect(false, "rsa keygen"); return }
        // 解析 PKCS#1：30 len 02 len N 02 len E
        func readTLV(_ d: Data, _ i: inout Int) -> Data {
            i += 1
            var len = Int(d[i]); i += 1
            if len & 0x80 != 0 { let n = len & 0x7F; len = 0; for _ in 0..<n { len = len << 8 | Int(d[i]); i += 1 } }
            defer { i += len }
            return d.subdata(in: i..<i + len)
        }
        var i = 0
        let seq = readTLV(der, &i)
        var j = 0
        let n = readTLV(seq, &j), e = readTLV(seq, &j)
        do {
            let key = try Crypto.rsaPublicKey(modulusHex: n.hexString.uppercased(), exponentHex: e.hexString)
            let c = try Crypto.rsaEncrypt(Data("0123456789abcdef".utf8), key: key)
            let p = SecKeyCreateDecryptedData(priv, .rsaEncryptionPKCS1, c as CFData, nil) as Data?
            expect(p == Data("0123456789abcdef".utf8), "rsa from N/E")

            let params = try DHIP.encryptedParams(content: ["Pwd": "Abcd1234"], mac: "aa:bb:cc:dd:ee:ff",
                                                  rsaN: n.hexString, rsaE: e.hexString)
            let salt = Data(hex: params["salt"] as! String)!
            let aesKey = SecKeyCreateDecryptedData(priv, .rsaEncryptionPKCS1, salt as CFData, nil)! as Data
            let content = Data(base64Encoded: params["content"] as! String)!
            let plain = try Crypto.aesECBDecrypt(content, key: aesKey)
            let json = String(decoding: plain, as: UTF8.self).trimmingCharacters(in: CharacterSet(charactersIn: "\0"))
            expect(json == #"{"Pwd":"Abcd1234"}"# && plain.count % 16 == 0, "dhip encrypted params roundtrip")
        } catch {
            expect(false, "crypto: \(error)")
        }
        expect(Crypto.md5Hex("abc") == "900150983cd24fb0d6963f7d28e17f72", "md5")
    }

    static func password() {
        expect(PasswordPolicy.check("abc") != nil, "pwd short")
        expect(PasswordPolicy.check("abcdefgh") != nil, "pwd one kind")
        expect(PasswordPolicy.check("Abcdefg1") == nil, "pwd ok")
        expect(PasswordPolicy.check("admin1234") != nil, "pwd contains user")
    }

    static func redact() {
        let s = Redact.secrets(#"<Password>secret</Password> {"password":"x1","Pwd":"y"}"#)
        expect(!s.contains("secret") && !s.contains("x1") && !s.contains("\"y\""), "redact")
    }
}
