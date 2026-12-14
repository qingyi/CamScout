import Foundation
import CamKit

// 命令行：用于无界面联调和自检
//   camscout-cli interfaces
//   camscout-cli discover [秒数] [-v]
//   camscout-cli selftest

let args = Array(CommandLine.arguments.dropFirst())
let verbose = args.contains("-v")
let log = Logger(category: "cli") { e in
    guard verbose || e.level != .debug else { return }
    FileHandle.standardError.write("[\(e.level.rawValue)] \(e.category): \(e.message)\n".data(using: .utf8)!)
}

func pad(_ s: String, _ n: Int) -> String {
    let w = s.reduce(0) { $0 + ($1.isASCII ? 1 : 2) }
    return s + String(repeating: " ", count: max(1, n - w))
}

switch args.first ?? "discover" {
case "interfaces":
    for i in NetInterface.list() {
        print("\(i.name)\t\(i.address)/\(i.netmask)\tbcast \(i.subnetBroadcast)\tmac \(i.mac ?? "-")\tidx \(i.index)")
    }

case "discover":
    let seconds = args.dropFirst().compactMap { Double($0) }.first ?? 3
    let ifaces = NetInterface.list()
    let devices = await DeviceService(log: log).discover(interfaces: ifaces, options: .init(duration: seconds))
    print(pad("厂商", 10) + pad("型号", 24) + pad("IP", 17) + pad("MAC", 19) + pad("状态", 8) + pad("固件", 28) + "来源")
    for d in devices.sorted(by: { $0.ipSortKey < $1.ipSortKey }) {
        print(pad(d.vendor.displayName, 10) + pad(d.model, 24) + pad(d.ipv4, 17) + pad(d.mac, 19)
              + pad(d.activation.displayName, 8) + pad(d.firmware, 28) + d.sourcesText)
    }
    print("共 \(devices.count) 台")

case "selftest":
    exit(SelfTest.run() ? 0 : 1)

default:
    print("用法: camscout-cli [interfaces | discover [秒数] [-v] | selftest]")
}
