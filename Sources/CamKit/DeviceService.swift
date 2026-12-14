import Foundation

/// 对界面暴露的高层操作：搜索、改 IP、激活、重启、读取详情。
/// 每个操作会根据厂商和"本机能否直连设备 IP"自动选择协议。
public struct DeviceService: Sendable {
    public let log: Logger

    public init(log: Logger) { self.log = log }

    public struct ScanOptions: Sendable {
        public var sources: Set<DiscoverySource> = Set(DiscoverySource.allCases)
        public var duration: TimeInterval = 3
        public init(sources: Set<DiscoverySource> = Set(DiscoverySource.allCases), duration: TimeInterval = 3) {
            self.sources = sources
            self.duration = duration
        }
    }

    // MARK: - 搜索

    public func discover(interfaces: [NetInterface], options: ScanOptions = ScanOptions()) async -> [Device] {
        guard !interfaces.isEmpty else {
            log.error("没有可用的网卡（请检查网线/Wi‑Fi 连接）")
            return []
        }
        log.info("开始搜索：网卡 \(interfaces.map { "\($0.name)(\($0.address))" }.joined(separator: ", "))")
        let dur = options.duration
        let l = log
        async let hik: [Device] = options.sources.contains(.sadp)
            ? SADP.discover(interfaces: interfaces, duration: dur, log: l.scoped("SADP")) : []
        async let dh: [Device] = options.sources.contains(.dhip)
            ? DHIP.discover(interfaces: interfaces, duration: dur, log: l.scoped("DHIP")) : []
        async let onvif: [Device] = options.sources.contains(.onvif)
            ? WSDiscovery.discover(interfaces: interfaces, duration: dur, log: l.scoped("ONVIF")) : []
        let all = await hik + dh + onvif
        let merged = DeviceMerger.merge(all)
        log.info("搜索完成：共 \(merged.count) 台设备")
        return merged
    }

    // MARK: - 判断能否直连

    /// 设备 IP 是否在本机某块网卡的网段内（可直接走 HTTP）
    public static func isReachableDirectly(_ device: Device, interfaces: [NetInterface]) -> Bool {
        guard IPv4.isValid(device.ipv4) else { return false }
        return interfaces.contains { $0.contains(device.ipv4) }
    }

    // MARK: - 修改网络参数

    /// 返回实际使用的方式说明
    @discardableResult
    public func modifyNetwork(_ device: Device, config: NetworkConfig, credentials: Credentials,
                              interfaces: [NetInterface]) async throws -> String {
        try config.validate()
        let l = log.scoped(device.vendor.displayName)
        let direct = Self.isReachableDirectly(device, interfaces: interfaces)
        l.info("修改 \(device.ipv4)（\(device.mac)）→ \(config.dhcp ? "DHCP" : "\(config.ipv4)/\(config.subnetMask) 网关 \(config.gateway)")")

        switch device.vendor {
        case .hikvision:
            if device.sources.contains(.sadp) {
                do {
                    try await SADP.update(device: device, config: config, password: credentials.password,
                                          interfaces: interfaces, log: l)
                    return "SADP"
                } catch CamError.authFailed {
                    throw CamError.authFailed
                } catch {
                    guard direct else { throw error }
                    l.warn("SADP 修改失败（\(error.localizedDescription)），改用 ISAPI")
                }
            }
            guard direct else { throw CamError.unsupported("设备不在本机网段，且未通过 SADP 发现") }
            try await ISAPI(device: device, credentials: credentials, log: l).setNetwork(config)
            return "ISAPI"

        case .dahua:
            if direct {
                do {
                    try await DahuaHTTP(device: device, credentials: credentials, log: l).setNetwork(config)
                    return "HTTP"
                } catch CamError.authFailed {
                    throw CamError.authFailed
                } catch {
                    guard device.sources.contains(.dhip) else { throw error }
                    l.warn("HTTP 修改失败（\(error.localizedDescription)），改用 DHIP 组播")
                }
            }
            guard device.sources.contains(.dhip) else { throw CamError.unsupported("设备不在本机网段，且未通过 DHIP 发现") }
            try await DHIP.setNetwork(device: device, config: config, credentials: credentials, interfaces: interfaces, log: l)
            return "DHIP"

        case .onvif:
            throw CamError.unsupported("仅通过 ONVIF 发现的设备暂不支持修改网络参数")
        }
    }

    // MARK: - 激活

    public func activate(_ device: Device, password: String, interfaces: [NetInterface]) async throws {
        if let msg = PasswordPolicy.check(password) { throw CamError.invalidInput(msg) }
        let l = log.scoped(device.vendor.displayName)
        l.info("激活 \(device.ipv4)（\(device.mac)）")
        switch device.vendor {
        case .hikvision:
            guard device.sources.contains(.sadp) else { throw CamError.unsupported("需要通过 SADP 发现的设备才能激活") }
            try await SADP.activate(device: device, password: password, interfaces: interfaces, log: l)
        case .dahua:
            guard device.sources.contains(.dhip) else { throw CamError.unsupported("需要通过 DHIP 发现的设备才能初始化") }
            try await DHIP.initialize(device: device, password: password, interfaces: interfaces, log: l)
        case .onvif:
            throw CamError.unsupported("ONVIF 设备不支持激活")
        }
    }

    // MARK: - 重启

    public func reboot(_ device: Device, credentials: Credentials, interfaces: [NetInterface]) async throws {
        let l = log.scoped(device.vendor.displayName)
        let direct = Self.isReachableDirectly(device, interfaces: interfaces)
        l.info("重启 \(device.ipv4)")
        switch device.vendor {
        case .hikvision:
            if direct {
                try await ISAPI(device: device, credentials: credentials, log: l).reboot()
            } else if device.sources.contains(.sadp) {
                try await SADP.reboot(device: device, password: credentials.password, interfaces: interfaces, log: l)
            } else {
                throw CamError.unsupported("设备不在本机网段")
            }
        case .dahua:
            guard direct else { throw CamError.unsupported("大华设备重启需要本机与设备在同一网段（可先修改设备 IP）") }
            try await DahuaHTTP(device: device, credentials: credentials, log: l).reboot()
        case .onvif:
            throw CamError.unsupported("ONVIF 设备暂不支持重启")
        }
    }

    // MARK: - 详情

    public func fetchDetails(_ device: Device, credentials: Credentials, interfaces: [NetInterface]) async throws -> [(String, String)] {
        guard Self.isReachableDirectly(device, interfaces: interfaces) else {
            throw CamError.unsupported("设备 \(device.ipv4) 不在本机网段，无法通过 HTTP 读取")
        }
        let l = log.scoped(device.vendor.displayName)
        switch device.vendor {
        case .hikvision: return try await ISAPI(device: device, credentials: credentials, log: l).deviceInfo()
        case .dahua: return try await DahuaHTTP(device: device, credentials: credentials, log: l).deviceInfo()
        case .onvif: throw CamError.unsupported("ONVIF 设备暂不支持读取详情")
        }
    }
}
