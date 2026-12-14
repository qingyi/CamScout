import Foundation
import Darwin

/// 收到的一个 UDP 报文
public struct UDPPacket: Sendable {
    public let data: Data
    public let sourceIP: String
    public let sourcePort: UInt16
    /// 收到报文的本机网卡（尽力识别）
    public let interface: NetInterface?
}

/// 一次"发送探测 -> 在一段时间内收集应答"的 UDP 交互。
///
/// 每块网卡各开一个绑定到该网卡 IP 的发送套接字（设备通常把应答单播回源端口），
/// 另开一个绑定 0.0.0.0:listenPort 并加入组播组的监听套接字（有些设备把应答发到组播组）。
public struct UDPExchange: Sendable {
    public var destinationPort: UInt16
    /// 目标组播地址（可为空）
    public var multicastGroup: String?
    /// 同时发到 255.255.255.255 和网卡子网广播地址
    public var broadcast: Bool
    /// 监听端口（加入 multicastGroup）；为 nil 时不监听组播应答
    public var listenPort: UInt16?
    /// 单播目标（例如已知设备 IP）
    public var unicastTargets: [String] = []

    public init(destinationPort: UInt16, multicastGroup: String?, broadcast: Bool, listenPort: UInt16?) {
        self.destinationPort = destinationPort
        self.multicastGroup = multicastGroup
        self.broadcast = broadcast
        self.listenPort = listenPort
    }

    /// 执行交互。阻塞调用，请在后台任务中运行（见 `run(...) async`）。
    /// - Parameters:
    ///   - payload: 每块网卡发送的内容（可以根据网卡生成不同内容）
    ///   - duration: 收集应答的总时长（秒）
    ///   - resendAt: 在这些时间点（秒）重发探测，提高丢包时的发现率
    ///   - stopWhen: 返回 true 时立即结束（用于命令类交互）
    public func runBlocking(interfaces: [NetInterface],
                            payload: (NetInterface) -> Data,
                            duration: TimeInterval,
                            resendAt: [TimeInterval] = [],
                            log: Logger?,
                            stopWhen: ((UDPPacket) -> Bool)? = nil) -> [UDPPacket] {
        var senders: [(fd: Int32, iface: NetInterface)] = []
        var listener: Int32 = -1
        defer {
            for s in senders { Darwin.close(s.fd) }
            if listener >= 0 { Darwin.close(listener) }
        }

        for iface in interfaces {
            do {
                let fd = try Self.makeSocket(bindIP: iface.address, port: 0, reuse: false)
                try Self.configureSender(fd, iface: iface)
                senders.append((fd, iface))
            } catch {
                log?.warn("网卡 \(iface.name) 创建套接字失败：\(error)")
            }
        }

        if let lp = listenPort, let group = multicastGroup {
            do {
                listener = try Self.makeSocket(bindIP: "0.0.0.0", port: lp, reuse: true)
                var on: Int32 = 1
                setsockopt(listener, IPPROTO_IP, IP_RECVIF, &on, socklen_t(MemoryLayout<Int32>.size))
                for iface in interfaces {
                    var mreq = ip_mreq()
                    inet_pton(AF_INET, group, &mreq.imr_multiaddr)
                    inet_pton(AF_INET, iface.address, &mreq.imr_interface)
                    if setsockopt(listener, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, socklen_t(MemoryLayout<ip_mreq>.size)) != 0 {
                        log?.debug("网卡 \(iface.name) 加入组播 \(group) 失败：\(String(cString: strerror(errno)))")
                    }
                }
            } catch {
                log?.debug("监听 \(lp) 端口失败（可能被其他程序占用），仅接收单播应答：\(error)")
                listener = -1
            }
        }

        guard !senders.isEmpty else {
            log?.error("没有可用的网卡")
            return []
        }

        let localIPs = Set(interfaces.map(\.address))
        func sendAll() {
            for s in senders {
                let data = payload(s.iface)
                var targets: [String] = []
                if let g = multicastGroup { targets.append(g) }
                if broadcast {
                    targets.append("255.255.255.255")
                    targets.append(s.iface.subnetBroadcast)
                }
                targets.append(contentsOf: unicastTargets)
                for t in Set(targets) {
                    if !Self.send(fd: s.fd, data: data, to: t, port: destinationPort) {
                        log?.debug("[\(s.iface.name)] 发送到 \(t):\(destinationPort) 失败：\(String(cString: strerror(errno)))")
                    }
                }
            }
        }

        let start = Date()
        var pendingResends = resendAt.sorted()
        sendAll()

        var results: [UDPPacket] = []
        var pfds: [pollfd] = senders.map { pollfd(fd: $0.fd, events: Int16(POLLIN), revents: 0) }
        if listener >= 0 { pfds.append(pollfd(fd: listener, events: Int16(POLLIN), revents: 0)) }
        var buffer = [UInt8](repeating: 0, count: 65_536)

        loop: while true {
            let elapsed = Date().timeIntervalSince(start)
            if elapsed >= duration { break }
            if let next = pendingResends.first, elapsed >= next {
                pendingResends.removeFirst()
                sendAll()
            }
            let remaining = duration - elapsed
            let waitMs = Int32(max(10, min(100, remaining * 1000)))
            for i in pfds.indices { pfds[i].revents = 0 }
            let n = poll(&pfds, nfds_t(pfds.count), waitMs)
            if n <= 0 { continue }
            for i in pfds.indices where pfds[i].revents & Int16(POLLIN) != 0 {
                let fd = pfds[i].fd
                let senderIface = i < senders.count ? senders[i].iface : nil
                guard let pkt = Self.receive(fd: fd, buffer: &buffer, knownIface: senderIface, interfaces: interfaces) else { continue }
                if localIPs.contains(pkt.sourceIP) { continue } // 本机发出的组播/广播回环
                results.append(pkt)
                if let stopWhen, stopWhen(pkt) { break loop }
            }
        }
        return results
    }

    public func run(interfaces: [NetInterface],
                    payload: @escaping @Sendable (NetInterface) -> Data,
                    duration: TimeInterval,
                    resendAt: [TimeInterval] = [],
                    log: Logger?,
                    stopWhen: (@Sendable (UDPPacket) -> Bool)? = nil) async -> [UDPPacket] {
        let me = self
        return await Task.detached(priority: .userInitiated) {
            me.runBlocking(interfaces: interfaces, payload: payload, duration: duration,
                           resendAt: resendAt, log: log, stopWhen: stopWhen)
        }.value
    }

    // MARK: - BSD socket 辅助

    struct SocketError: Error, CustomStringConvertible {
        let op: String
        let code: Int32
        var description: String { "\(op): \(String(cString: strerror(code)))" }
    }

    static func makeSocket(bindIP: String, port: UInt16, reuse: Bool) throws -> Int32 {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw SocketError(op: "socket", code: errno) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, socklen_t(MemoryLayout<Int32>.size))
        if reuse {
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, socklen_t(MemoryLayout<Int32>.size))
        }
        var bufSize: Int32 = 1 << 20
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        inet_pton(AF_INET, bindIP, &addr.sin_addr)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if rc != 0 {
            let e = errno
            Darwin.close(fd)
            throw SocketError(op: "bind \(bindIP):\(port)", code: e)
        }
        return fd
    }

    static func configureSender(_ fd: Int32, iface: NetInterface) throws {
        var ifAddr = in_addr()
        inet_pton(AF_INET, iface.address, &ifAddr)
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &ifAddr, socklen_t(MemoryLayout<in_addr>.size))
        var ttl: UInt8 = 4
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, socklen_t(MemoryLayout<UInt8>.size))
        var loop: UInt8 = 0
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, socklen_t(MemoryLayout<UInt8>.size))
        // 让广播从指定网卡发出
        var idx = iface.index
        setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
    }

    static func send(fd: Int32, data: Data, to ip: String, port: UInt16) -> Bool {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return false }
        let sent = data.withUnsafeBytes { raw in
            withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, raw.baseAddress, raw.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        return sent == data.count
    }

    static func receive(fd: Int32, buffer: inout [UInt8], knownIface: NetInterface?, interfaces: [NetInterface]) -> UDPPacket? {
        var from = sockaddr_in()
        var ctlLen = 0
        var control = [UInt8](repeating: 0, count: 128)
        let count: Int = buffer.withUnsafeMutableBytes { bufRaw in
            control.withUnsafeMutableBytes { ctlRaw in
                withUnsafeMutablePointer(to: &from) { fromPtr in
                    var iov = iovec(iov_base: bufRaw.baseAddress, iov_len: bufRaw.count)
                    return withUnsafeMutablePointer(to: &iov) { iovPtr in
                        var msg = msghdr()
                        msg.msg_name = UnsafeMutableRawPointer(fromPtr)
                        msg.msg_namelen = socklen_t(MemoryLayout<sockaddr_in>.size)
                        msg.msg_iov = iovPtr
                        msg.msg_iovlen = 1
                        msg.msg_control = ctlRaw.baseAddress
                        msg.msg_controllen = socklen_t(ctlRaw.count)
                        let n = recvmsg(fd, &msg, 0)
                        if n > 0 { ctlLen = Int(msg.msg_controllen) }
                        return n
                    }
                }
            }
        }
        guard count > 0 else { return nil }

        var a = from.sin_addr
        var ipBuf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        inet_ntop(AF_INET, &a, &ipBuf, socklen_t(INET_ADDRSTRLEN))
        let ip = String(cString: ipBuf)

        var iface = knownIface
        if iface == nil, let idx = Self.recvIfIndex(control: control, length: ctlLen) {
            iface = interfaces.first { $0.index == idx }
        }
        if iface == nil { iface = interfaces.first { $0.contains(ip) } }
        return UDPPacket(data: Data(buffer[0..<count]), sourceIP: ip,
                         sourcePort: UInt16(bigEndian: from.sin_port), interface: iface)
    }

    /// 从 IP_RECVIF 控制信息里取出 sockaddr_dl.sdl_index
    static func recvIfIndex(control: [UInt8], length: Int) -> UInt32? {
        let hdrSize = MemoryLayout<cmsghdr>.size
        var offset = 0
        while offset + hdrSize <= length {
            let hdr: cmsghdr = control.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: offset, as: cmsghdr.self) }
            guard hdr.cmsg_len >= UInt32(hdrSize) else { return nil }
            if hdr.cmsg_level == IPPROTO_IP && hdr.cmsg_type == IP_RECVIF {
                let dataOff = offset + ((hdrSize + 3) & ~3)
                // sockaddr_dl: sdl_len(1) sdl_family(1) sdl_index(2)
                guard dataOff + 4 <= control.count else { return nil }
                let idx = UInt16(control[dataOff + 2]) | (UInt16(control[dataOff + 3]) << 8)
                return UInt32(idx)
            }
            offset += (Int(hdr.cmsg_len) + 3) & ~3
        }
        return nil
    }
}
