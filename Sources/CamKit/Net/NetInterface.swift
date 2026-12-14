import Foundation
import Darwin

/// 本机可用于搜索设备的 IPv4 网卡
public struct NetInterface: Hashable, Sendable, Identifiable {
    public var id: String { name }
    public let name: String
    public let index: UInt32
    public let address: String
    public let netmask: String
    public let broadcast: String?
    public let mac: String?

    public var displayName: String {
        let kind: String
        switch name {
        case "en0": kind = "Wi‑Fi/以太网"
        default: kind = name.hasPrefix("en") ? "以太网" : name.hasPrefix("bridge") ? "网桥" : "网卡"
        }
        return "\(name)（\(kind)）\(address)"
    }

    public var subnetBroadcast: String {
        if let broadcast { return broadcast }
        guard let a = IPv4.parse(address), let m = IPv4.parse(netmask) else { return "255.255.255.255" }
        return IPv4.format(a | ~m)
    }

    public func contains(_ ip: String) -> Bool {
        IPv4.sameSubnet(address, ip, mask: netmask)
    }

    /// 枚举处于 UP/RUNNING 状态、支持组播、非回环/非点对点隧道的 IPv4 网卡。
    public static func list() -> [NetInterface] {
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return [] }
        defer { freeifaddrs(ifap) }

        var macs: [String: String] = [:]
        var result: [NetInterface] = []

        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let p = cursor {
            defer { cursor = p.pointee.ifa_next }
            guard let sa = p.pointee.ifa_addr else { continue }
            let name = String(cString: p.pointee.ifa_name)
            if sa.pointee.sa_family == UInt8(AF_LINK) {
                sa.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) { dl in
                    let len = Int(dl.pointee.sdl_alen)
                    guard len == 6 else { return }
                    var data = dl.pointee
                    let bytes = withUnsafeBytes(of: &data.sdl_data) { raw -> [UInt8] in
                        let off = Int(dl.pointee.sdl_nlen)
                        return Array(raw[off..<min(off + len, raw.count)])
                    }
                    if bytes.count == 6 {
                        macs[name] = bytes.map { String(format: "%02X", $0) }.joined(separator: ":")
                    }
                }
            }
        }

        cursor = first
        while let p = cursor {
            defer { cursor = p.pointee.ifa_next }
            guard let sa = p.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) else { continue }
            let flags = Int32(p.pointee.ifa_flags)
            let name = String(cString: p.pointee.ifa_name)
            guard flags & IFF_UP != 0, flags & IFF_RUNNING != 0,
                  flags & IFF_LOOPBACK == 0, flags & IFF_POINTOPOINT == 0,
                  flags & IFF_MULTICAST != 0 else { continue }
            if name.hasPrefix("awdl") || name.hasPrefix("llw") || name.hasPrefix("utun") || name.hasPrefix("anpi") { continue }

            let addr = Self.ipString(sa)
            let mask = p.pointee.ifa_netmask.map(Self.ipString) ?? "255.255.255.0"
            var bcast: String?
            if flags & IFF_BROADCAST != 0, let b = p.pointee.ifa_dstaddr { bcast = Self.ipString(b) }
            result.append(NetInterface(name: name, index: if_nametoindex(name), address: addr,
                                       netmask: mask, broadcast: bcast, mac: macs[name]))
        }
        return result.sorted { ($0.name, $0.address) < ($1.name, $1.address) }
    }

    static func ipString(_ sa: UnsafeMutablePointer<sockaddr>) -> String {
        sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
            var a = sin.pointee.sin_addr
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            inet_ntop(AF_INET, &a, &buf, socklen_t(INET_ADDRSTRLEN))
            return String(cString: buf)
        }
    }
}
