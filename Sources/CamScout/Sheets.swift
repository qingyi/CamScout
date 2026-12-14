import SwiftUI
import CamKit

/// 批量操作中每台设备的进度
struct TaskRow: Identifiable {
    enum State { case pending, running, ok(String), failed(String) }
    let id: String
    let device: Device
    var target: String
    var state: State = .pending
}

struct TaskList: View {
    let rows: [TaskRow]
    var body: some View {
        Table(rows) {
            TableColumn("设备") { r in Text("\(r.device.vendor.displayName) \(r.device.model)").lineLimit(1) }
            TableColumn("当前 IP") { r in Text(r.device.ipv4).monospacedDigit() }.width(110)
            TableColumn("目标") { r in Text(r.target).monospacedDigit() }.width(110)
            TableColumn("结果") { r in
                switch r.state {
                case .pending: Text("等待").foregroundStyle(.secondary)
                case .running: ProgressView().controlSize(.small)
                case .ok(let s): Label(s, systemImage: "checkmark.circle.fill").foregroundStyle(.green)
                case .failed(let s): Label(s, systemImage: "xmark.octagon.fill").foregroundStyle(.red).help(s)
                }
            }
        }
        .frame(minHeight: 120, idealHeight: CGFloat(min(rows.count, 8)) * 26 + 30)
    }
}

// MARK: - 修改网络参数

struct NetworkSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let devices: [Device]

    @ViewState private var dhcp = false
    @ViewState private var startIP = ""
    @ViewState private var mask = "255.255.255.0"
    @ViewState private var gateway = ""
    @ViewState private var username = "admin"
    @ViewState private var password = ""
    @ViewState private var rows: [TaskRow] = []
    @ViewState private var running = false
    @ViewState private var done = false

    var isBatch: Bool { devices.count > 1 }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(isBatch ? "批量修改网络参数（\(devices.count) 台）" : "修改网络参数").font(.title3.bold())
            if !isBatch, let d = devices.first {
                Text("\(d.vendor.displayName) \(d.model)  ·  \(d.mac)").foregroundStyle(.secondary)
            }
            Form {
                Toggle("使用 DHCP 自动获取", isOn: $dhcp)
                TextField(isBatch ? "起始 IP（依次递增）" : "IP 地址", text: $startIP)
                    .disabled(dhcp)
                TextField("子网掩码", text: $mask).disabled(dhcp)
                TextField("网关", text: $gateway).disabled(dhcp)
                TextField("用户名", text: $username)
                    .help("海康 SADP 只认 admin 密码；大华/ISAPI 使用该账号")
                SecureField("设备密码", text: $password)
            }
            .formStyle(.grouped)
            .disabled(running || done)

            if let err = validationError, !(running || done) {
                Label(err, systemImage: "exclamationmark.triangle").foregroundStyle(.orange).font(.callout)
            }
            TaskList(rows: rows)

            HStack {
                Text("跨网段的设备通过组播修改；修改后点“搜索”刷新。").font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button(done ? "完成" : "取消") { dismiss() }.keyboardShortcut(.cancelAction).disabled(running)
                if !done {
                    Button("开始修改") { Task { await run() } }
                        .keyboardShortcut(.defaultAction)
                        .disabled(running || validationError != nil)
                }
            }
        }
        .padding(20)
        .frame(width: 620)
        .onAppear(perform: prefill)
        .onChange(of: startIP) { recomputeTargets() }
        .onChange(of: mask) { recomputeTargets() }
        .onChange(of: dhcp) { recomputeTargets() }
    }

    func prefill() {
        guard let first = devices.first else { return }
        startIP = first.ipv4
        mask = first.subnetMask.isEmpty ? "255.255.255.0" : first.subnetMask
        gateway = first.gateway
        dhcp = first.dhcp ?? false
        if let c = model.credentials[first.vendor] {
            username = c.username
            password = c.password
        }
        rows = devices.map { TaskRow(id: $0.id, device: $0, target: "") }
        recomputeTargets()
    }

    func targetIP(_ i: Int) -> String? {
        dhcp ? "DHCP" : IPv4.increment(startIP, by: i, mask: mask)
    }

    func recomputeTargets() {
        for i in rows.indices { rows[i].target = targetIP(i) ?? "无效" }
    }

    var validationError: String? {
        if devices.isEmpty { return "未选择设备" }
        if devices.contains(where: { $0.vendor == .onvif }) { return "列表中有仅 ONVIF 发现的设备，暂不支持修改" }
        if password.isEmpty { return "请输入设备密码" }
        if dhcp { return nil }
        if !IPv4.isValid(startIP) { return "IP 地址格式不正确" }
        if !IPv4.isValidMask(mask) { return "子网掩码不正确" }
        if !gateway.isEmpty {
            if !IPv4.isValid(gateway) { return "网关格式不正确" }
            if !IPv4.sameSubnet(startIP, gateway, mask: mask) { return "网关与 IP 不在同一网段" }
        }
        if (0..<devices.count).contains(where: { targetIP($0) == nil }) { return "IP 递增后超出网段范围" }
        if !dhcp && (0..<devices.count).contains(where: { targetIP($0) == gateway }) { return "某台设备的目标 IP 与网关相同" }
        // 与列表中其它设备 IP 冲突
        let ids = Set(devices.map(\.id))
        let others = Set(model.devices.values.filter { !ids.contains($0.id) }.map(\.ipv4))
        if let clash = (0..<devices.count).compactMap({ targetIP($0) }).first(where: { others.contains($0) }) {
            return "目标 IP \(clash) 已被列表中的其它设备使用"
        }
        return nil
    }

    func run() async {
        running = true
        defer { running = false; done = true }
        let creds = Credentials(username: username, password: password)
        var anyOK = false
        for i in rows.indices {
            rows[i].state = .running
            let d = rows[i].device
            let cfg = NetworkConfig(ipv4: dhcp ? d.ipv4 : (targetIP(i) ?? ""), subnetMask: dhcp ? d.subnetMask : mask,
                                    gateway: dhcp ? d.gateway : gateway, dhcp: dhcp)
            do {
                let via = try await model.service.modifyNetwork(d, config: cfg, credentials: creds, interfaces: model.interfaces)
                rows[i].state = .ok("成功（\(via)）")
                model.markChanged(d, network: cfg)
                anyOK = true
            } catch {
                rows[i].state = .failed(error.localizedDescription)
            }
        }
        if anyOK {
            model.credentials[devices[0].vendor] = creds
            try? await Task.sleep(for: .seconds(2))
            await model.scan()
        }
    }
}

// MARK: - 激活

struct ActivateSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let devices: [Device]

    @ViewState private var password = ""
    @ViewState private var confirm = ""
    @ViewState private var rows: [TaskRow] = []
    @ViewState private var running = false
    @ViewState private var done = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(devices.count > 1 ? "激活 \(devices.count) 台设备" : "激活设备").font(.title3.bold())
            Text("为未激活设备设置 admin 密码。密码 8–16 位，至少包含数字、小写、大写、符号中的两类。")
                .font(.callout).foregroundStyle(.secondary)
            Form {
                SecureField("新密码", text: $password)
                SecureField("确认密码", text: $confirm)
            }
            .formStyle(.grouped)
            .disabled(running || done)
            if let err = validationError, !password.isEmpty, !(running || done) {
                Label(err, systemImage: "exclamationmark.triangle").foregroundStyle(.orange).font(.callout)
            }
            TaskList(rows: rows)
            HStack {
                Text("若设备拒绝，可在浏览器中打开设备网页完成激活。").font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button(done ? "完成" : "取消") { dismiss() }.keyboardShortcut(.cancelAction).disabled(running)
                if !done {
                    Button("激活") { Task { await run() } }
                        .keyboardShortcut(.defaultAction)
                        .disabled(running || validationError != nil)
                }
            }
        }
        .padding(20)
        .frame(width: 600)
        .onAppear { rows = devices.map { TaskRow(id: $0.id, device: $0, target: "admin") } }
    }

    var validationError: String? {
        if devices.isEmpty { return "没有未激活的设备" }
        if let e = PasswordPolicy.check(password) { return e }
        if password != confirm { return "两次输入的密码不一致" }
        return nil
    }

    func run() async {
        running = true
        defer { running = false; done = true }
        var anyOK = false
        for i in rows.indices {
            rows[i].state = .running
            let d = rows[i].device
            do {
                try await model.service.activate(d, password: password, interfaces: model.interfaces)
                rows[i].state = .ok("已激活")
                model.markActivated(d)
                model.credentials[d.vendor] = Credentials(username: "admin", password: password)
                anyOK = true
            } catch {
                rows[i].state = .failed(error.localizedDescription)
            }
        }
        if anyOK {
            try? await Task.sleep(for: .seconds(2))
            await model.scan()
        }
    }
}

// MARK: - 重启

struct RebootSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let devices: [Device]

    @ViewState private var username = "admin"
    @ViewState private var password = ""
    @ViewState private var rows: [TaskRow] = []
    @ViewState private var running = false
    @ViewState private var done = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("重启 \(devices.count) 台设备").font(.title3.bold())
            Text("设备重启约需 1–2 分钟，期间无法访问。").font(.callout).foregroundStyle(.secondary)
            Form {
                TextField("用户名", text: $username)
                SecureField("密码", text: $password)
            }
            .formStyle(.grouped)
            .disabled(running || done)
            TaskList(rows: rows)
            HStack {
                Spacer()
                Button(done ? "完成" : "取消") { dismiss() }.keyboardShortcut(.cancelAction).disabled(running)
                if !done {
                    Button("重启", role: .destructive) { Task { await run() } }
                        .keyboardShortcut(.defaultAction)
                        .disabled(running || password.isEmpty || devices.isEmpty)
                }
            }
        }
        .padding(20)
        .frame(width: 560)
        .onAppear {
            rows = devices.map { TaskRow(id: $0.id, device: $0, target: "重启") }
            if let c = devices.first.flatMap({ model.credentials[$0.vendor] }) {
                username = c.username
                password = c.password
            }
        }
    }

    func run() async {
        running = true
        defer { running = false; done = true }
        let creds = Credentials(username: username, password: password)
        for i in rows.indices {
            rows[i].state = .running
            do {
                try await model.service.reboot(rows[i].device, credentials: creds, interfaces: model.interfaces)
                rows[i].state = .ok("已发送重启")
                model.credentials[rows[i].device.vendor] = creds
            } catch {
                rows[i].state = .failed(error.localizedDescription)
            }
        }
    }
}
