import Foundation

public enum CSVExport {
    public static let header = ["厂商", "型号", "设备类型", "序列号", "MAC", "IP", "子网掩码", "网关", "DHCP",
                                "HTTP端口", "SDK端口", "固件版本", "激活状态", "网卡", "发现协议", "最后发现时间"]

    public static func make(_ devices: [Device]) -> String {
        let df = ISO8601DateFormatter()
        df.formatOptions = [.withFullDate, .withTime, .withColonSeparatorInTime, .withSpaceBetweenDateAndTime]
        df.timeZone = .current
        var lines = [header.map(escape).joined(separator: ",")]
        for d in devices {
            let row = [
                d.vendor.displayName, d.model, d.deviceClass, d.serial, d.mac, d.ipv4, d.subnetMask, d.gateway,
                d.dhcp.map { $0 ? "是" : "否" } ?? "", d.httpPortText, d.sdkPort.map(String.init) ?? "",
                d.firmware, d.activation.displayName, d.interfaceName, d.sourcesText, df.string(from: d.lastSeen),
            ]
            lines.append(row.map(escape).joined(separator: ","))
        }
        // 带 BOM，Excel 打开中文不乱码
        return "\u{FEFF}" + lines.joined(separator: "\r\n") + "\r\n"
    }

    static func escape(_ s: String) -> String {
        var v = s
        // 防止以 = + - @ 开头的字段被表格软件当成公式执行
        if let f = v.first, "=+-@".contains(f) { v = "'" + v }
        if v.contains(where: { $0 == "," || $0 == "\"" || $0 == "\n" || $0 == "\r" }) {
            return "\"" + v.replacingOccurrences(of: "\"", with: "\"\"") + "\""
        }
        return v
    }
}
