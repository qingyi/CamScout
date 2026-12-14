import SwiftUI
import CamKit

// MARK: - 右侧详情

struct DeviceInspector: View {
    @Environment(AppModel.self) private var model
    @ViewState private var details: [(String, String)] = []
    @ViewState private var detailsFor: String?
    @ViewState private var loading = false
    @ViewState private var username = "admin"
    @ViewState private var password = ""
    @ViewState private var error: String?

    var body: some View {
        let sel = model.selectedDevices
        Group {
            if sel.count == 1, let d = sel.first {
                single(d)
            } else if sel.count > 1 {
                ContentUnavailableView("已选择 \(sel.count) 台设备", systemImage: "square.stack.3d.up",
                                       description: Text("可批量修改网络参数、激活或重启。"))
            } else {
                ContentUnavailableView("未选择设备", systemImage: "video", description: Text("在左侧列表中选择设备查看详情。"))
            }
        }
    }

    @ViewBuilder
    func single(_ d: Device) -> some View {
        let direct = DeviceService.isReachableDirectly(d, interfaces: model.interfaces)
        Form {
            Section {
                LabeledContent("厂商", value: d.vendor.displayName)
                LabeledContent("型号", value: d.model)
                if !d.deviceClass.isEmpty { LabeledContent("设备类型", value: d.deviceClass) }
                LabeledContent("序列号") { Text(d.serial).textSelection(.enabled) }
                LabeledContent("固件", value: d.firmware)
                LabeledContent("状态", value: d.activation.displayName)
            }
            Section("网络") {
                LabeledContent("IP 地址") { Text(d.ipv4).textSelection(.enabled) }
                LabeledContent("子网掩码", value: d.subnetMask)
                LabeledContent("网关", value: d.gateway)
                LabeledContent("DHCP", value: d.dhcp.map { $0 ? "开启" : "关闭" } ?? "—")
                LabeledContent("MAC") { Text(d.mac).textSelection(.enabled) }
                if let p = d.httpPort { LabeledContent("HTTP 端口", value: "\(p)") }
                if let p = d.httpsPort { LabeledContent("HTTPS 端口", value: "\(p)") }
                if let p = d.sdkPort { LabeledContent(d.vendor == .dahua ? "TCP 端口" : "SDK 端口", value: "\(p)") }
                LabeledContent("本机网卡", value: d.interfaceName.isEmpty ? "—" : d.interfaceName)
                if !direct {
                    Label("与本机不在同一网段，只能通过组播协议修改 IP/激活。", systemImage: "exclamationmark.triangle")
                        .font(.caption).foregroundStyle(.orange)
                }
            }
            Section {
                HStack {
                    Button("修改网络…") { model.activeSheet = .network([d]) }
                    Button("激活…") { model.activeSheet = .activate([d]) }.disabled(!d.canActivate)
                    Button("重启…") { model.activeSheet = .reboot([d]) }.disabled(d.vendor == .onvif)
                }
                Button("在浏览器中打开 \(d.webURL?.absoluteString ?? "")") { model.openWeb(d) }
                    .disabled(d.webURL == nil)
            }
            if direct && d.vendor != .onvif {
                Section("从设备读取详细信息（HTTP）") {
                    TextField("用户名", text: $username)
                    SecureField("密码", text: $password)
                    Button {
                        Task { await load(d) }
                    } label: {
                        if loading { ProgressView().controlSize(.small) } else { Text("读取") }
                    }
                    .disabled(password.isEmpty || loading)
                    if let error { Text(error).foregroundStyle(.red).font(.caption) }
                    if detailsFor == d.id {
                        ForEach(Array(details.enumerated()), id: \.offset) { _, kv in
                            LabeledContent(kv.0) { Text(kv.1).textSelection(.enabled) }
                        }
                    }
                }
            }
            Section("原始字段") {
                ForEach(d.attributes.keys.sorted(), id: \.self) { k in
                    LabeledContent(k) { Text(d.attributes[k] ?? "").textSelection(.enabled).lineLimit(3) }
                        .font(.caption)
                }
            }
        }
        .formStyle(.grouped)
        .onAppear { prefill(d) }
        .onChange(of: d.id) { prefill(d) }
    }

    func prefill(_ d: Device) {
        error = nil
        if let c = model.credentials[d.vendor] {
            username = c.username
            password = c.password
        }
    }

    func load(_ d: Device) async {
        loading = true
        error = nil
        defer { loading = false }
        let creds = Credentials(username: username, password: password)
        do {
            details = try await model.service.fetchDetails(d, credentials: creds, interfaces: model.interfaces)
            detailsFor = d.id
            model.credentials[d.vendor] = creds
        } catch {
            self.error = error.localizedDescription
        }
    }
}

// MARK: - 协议日志

struct LogPanel: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        let entries = model.showDebugLog ? model.logs : model.logs.filter { $0.level != .debug }
        VStack(spacing: 0) {
            HStack {
                Text("协议日志").font(.headline)
                Toggle("显示报文", isOn: $model.showDebugLog).toggleStyle(.checkbox)
                Spacer()
                Button("复制全部") {
                    model.copy(entries.map(Self.line).joined(separator: "\n"))
                }
                Button("清空") { model.logs.removeAll() }
                Button { model.showLog = false } label: { Image(systemName: "xmark") }.buttonStyle(.borderless)
            }
            .padding(.horizontal, 10).padding(.vertical, 4)
            Divider()
            ScrollViewReader { proxy in
                List(entries) { e in
                    Text(Self.line(e))
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(Self.color(e.level))
                        .textSelection(.enabled)
                        .id(e.id)
                }
                .listStyle(.plain)
                .onChange(of: entries.last?.id) { _, id in
                    if let id { proxy.scrollTo(id, anchor: .bottom) }
                }
            }
        }
    }

    static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss.SSS"
        return f
    }()

    static func line(_ e: LogEntry) -> String {
        "\(timeFormatter.string(from: e.date)) [\(e.category)] \(e.message)"
    }

    static func color(_ l: LogEntry.Level) -> Color {
        switch l {
        case .debug: return .secondary
        case .info: return .primary
        case .warn: return .orange
        case .error: return .red
        }
    }
}
