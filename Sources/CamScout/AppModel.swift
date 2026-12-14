import Foundation
import SwiftUI
import CamKit

@MainActor
@Observable
final class AppModel {
    // 设备
    var devices: [String: Device] = [:]
    var lastScanIDs: Set<String> = []
    var selection: Set<Device.ID> = []
    var sortOrder: [KeyPathComparator<Device>] = [KeyPathComparator(\Device.ipSortKey)]

    // 搜索
    var interfaces: [NetInterface] = []
    var interfaceFilter: String = "all"   // "all" 或网卡名
    var enabledSources: Set<DiscoverySource> = Set(DiscoverySource.allCases)
    var scanDuration: Double = 3
    var isScanning = false
    var autoRefresh = false { didSet { scheduleAutoRefresh() } }
    @ObservationIgnored private var autoTask: Task<Void, Never>?

    // 过滤
    var searchText = ""
    var vendorFilter: Vendor? = nil
    var onlyInactive = false

    // 日志
    var logs: [LogEntry] = []
    var showLog = false
    var showDebugLog = true

    // 本次运行内记住的账号（不落盘）
    var credentials: [Vendor: Credentials] = [:]

    // 界面状态
    var inspectorShown = true
    var activeSheet: SheetKind?
    var alert: AlertInfo?

    enum SheetKind: Identifiable {
        case network([Device]), activate([Device]), reboot([Device])
        var id: String {
            switch self {
            case .network(let d): return "net" + d.map(\.id).joined()
            case .activate(let d): return "act" + d.map(\.id).joined()
            case .reboot(let d): return "reb" + d.map(\.id).joined()
            }
        }
    }

    struct AlertInfo: Identifiable {
        let id = UUID()
        let title: String
        let message: String
    }

    @ObservationIgnored lazy var logger: Logger = {
        Logger(category: "app") { [weak self] entry in
            Task { @MainActor in self?.appendLog(entry) }
        }
    }()

    var service: DeviceService { DeviceService(log: logger) }

    init() {
        refreshInterfaces()
    }

    // MARK: - 计算属性

    var scanInterfaces: [NetInterface] {
        interfaceFilter == "all" ? interfaces : interfaces.filter { $0.name == interfaceFilter }
    }

    var visibleDevices: [Device] {
        let q = searchText.trimmingCharacters(in: .whitespaces).lowercased()
        return devices.values.filter { d in
            if let v = vendorFilter, d.vendor != v { return false }
            if onlyInactive && d.activation != .inactive { return false }
            if interfaceFilter != "all" && !d.interfaceName.isEmpty && d.interfaceName != interfaceFilter { return false }
            if q.isEmpty { return true }
            return [d.ipv4, d.mac, d.model, d.serial, d.firmware, d.vendor.displayName, d.deviceClass]
                .contains { $0.lowercased().contains(q) }
        }.sorted(using: sortOrder)
    }

    var selectedDevices: [Device] {
        visibleDevices.filter { selection.contains($0.id) }
    }

    func isOnline(_ d: Device) -> Bool { lastScanIDs.contains(d.id) }

    // MARK: - 操作

    func refreshInterfaces() {
        interfaces = NetInterface.list()
        if interfaceFilter != "all" && !interfaces.contains(where: { $0.name == interfaceFilter }) {
            interfaceFilter = "all"
        }
    }

    func scan() async {
        guard !isScanning else { return }
        isScanning = true
        defer { isScanning = false }
        refreshInterfaces()
        let found = await service.discover(interfaces: scanInterfaces,
                                           options: .init(sources: enabledSources, duration: scanDuration))
        lastScanIDs = Set(found.map(\.id))
        for d in found {
            if var existing = devices[d.id] {
                // 以最新一次结果为准，保留旧记录里新结果没有的信息
                var fresh = d
                existing.merge(d)
                fresh.merge(existing)
                fresh.lastSeen = d.lastSeen
                devices[d.id] = fresh
            } else {
                devices[d.id] = d
            }
        }
        // IP 变更后旧的 "ip:" 记录可能已被 MAC 记录覆盖
        for (id, d) in devices where id.hasPrefix("ip:") && !lastScanIDs.contains(id) {
            if devices.values.contains(where: { !$0.id.hasPrefix("ip:") && $0.ipv4 == d.ipv4 }) { devices[id] = nil }
        }
        if found.isEmpty {
            logger.warn("未发现设备。请确认：①已在“系统设置 › 隐私与安全性 › 本地网络”中允许 CamScout；②电脑与摄像头连在同一交换机/二层网络；③关闭会接管局域网流量的 VPN/代理（TUN 模式）。")
        }
    }

    func clearDevices() {
        devices.removeAll()
        selection.removeAll()
        lastScanIDs.removeAll()
    }

    private func scheduleAutoRefresh() {
        autoTask?.cancel()
        guard autoRefresh else { return }
        autoTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.scan()
                try? await Task.sleep(for: .seconds(10))
            }
        }
    }

    func appendLog(_ e: LogEntry) {
        logs.append(e)
        if logs.count > 3000 { logs.removeFirst(logs.count - 3000) }
        if e.level == .error || e.level == .warn { showLog = true }
    }

    func openWeb(_ d: Device) {
        guard let url = d.webURL else { return }
        NSWorkspace.shared.open(url)
    }

    func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    func markChanged(_ d: Device, network cfg: NetworkConfig) {
        guard var cur = devices[d.id] else { return }
        if !cfg.dhcp {
            cur.ipv4 = cfg.ipv4
            cur.subnetMask = cfg.subnetMask
            cur.gateway = cfg.gateway
        }
        cur.dhcp = cfg.dhcp
        devices[d.id] = cur
    }

    func markActivated(_ d: Device) {
        devices[d.id]?.activation = .activated
    }

    func csvText(for list: [Device]) -> String { CSVExport.make(list) }
}
