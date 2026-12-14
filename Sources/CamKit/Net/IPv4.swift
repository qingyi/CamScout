import Foundation

/// IPv4 地址工具：解析、格式化、递增、网段判断。
public enum IPv4 {
    /// "192.168.1.64" -> 0xC0A80140（主机字节序）
    public static func parse(_ s: String) -> UInt32? {
        let parts = s.trimmingCharacters(in: .whitespaces).split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var v: UInt32 = 0
        for p in parts {
            guard !p.isEmpty, p.count <= 3, let n = UInt32(p), n <= 255 else { return nil }
            v = (v << 8) | n
        }
        return v
    }

    public static func format(_ v: UInt32) -> String {
        "\(v >> 24 & 0xFF).\(v >> 16 & 0xFF).\(v >> 8 & 0xFF).\(v & 0xFF)"
    }

    public static func isValid(_ s: String) -> Bool { parse(s) != nil }

    /// 合法的子网掩码（连续的 1）
    public static func isValidMask(_ s: String) -> Bool {
        guard let m = parse(s), m != 0 else { return false }
        let inv = ~m
        return inv & (inv &+ 1) == 0
    }

    /// 按偏移量递增 IP，跨越 .255 时进位；结果为网络/广播地址时返回 nil。
    public static func increment(_ s: String, by n: Int, mask: String? = nil) -> String? {
        guard let v = parse(s) else { return nil }
        let r = Int64(v) + Int64(n)
        guard r >= 0, r <= Int64(UInt32.max) else { return nil }
        let out = UInt32(r)
        if let mask, let m = parse(mask) {
            let host = out & ~m
            if host == 0 || host == ~m { return nil }
            if (out & m) != (v & m) { return nil } // 超出原网段
        }
        return format(out)
    }

    public static func sameSubnet(_ a: String, _ b: String, mask: String) -> Bool {
        guard let x = parse(a), let y = parse(b), let m = parse(mask) else { return false }
        return x & m == y & m
    }

    /// 用于表格排序的数值键
    public static func sortKey(_ s: String) -> UInt32 { parse(s) ?? UInt32.max }
}

/// MAC 地址规范化为 "AA:BB:CC:DD:EE:FF"
public enum MAC {
    public static func normalize(_ s: String) -> String {
        let hex = s.uppercased().filter { $0.isHexDigit }
        guard hex.count == 12 else { return s.uppercased() }
        var out: [String] = []
        var idx = hex.startIndex
        for _ in 0..<6 {
            let next = hex.index(idx, offsetBy: 2)
            out.append(String(hex[idx..<next]))
            idx = next
        }
        return out.joined(separator: ":")
    }

    /// 海康 SADP 使用的格式："aa-bb-cc-dd-ee-ff"
    public static func hikvisionFormat(_ s: String) -> String {
        normalize(s).lowercased().replacingOccurrences(of: ":", with: "-")
    }

    /// 大华使用的格式："aa:bb:cc:dd:ee:ff"
    public static func dahuaFormat(_ s: String) -> String {
        normalize(s).lowercased()
    }
}
