import SwiftUI
import CamKit

struct ContentView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        VSplitView {
            DeviceTable()
                .frame(minHeight: 240)
            if model.showLog {
                LogPanel()
                    .frame(minHeight: 120, idealHeight: 200)
            }
        }
        .inspector(isPresented: $model.inspectorShown) {
            DeviceInspector()
                .inspectorColumnWidth(min: 280, ideal: 320, max: 460)
        }
        .searchable(text: $model.searchText, placement: .toolbar, prompt: "IP / MAC / 型号 / 序列号")
        .toolbar { MainToolbar() }
        .sheet(item: $model.activeSheet) { kind in
            switch kind {
            case .network(let list): NetworkSheet(devices: list)
            case .activate(let list): ActivateSheet(devices: list)
            case .reboot(let list): RebootSheet(devices: list)
            }
        }
        .alert(item: $model.alert) { a in
            Alert(title: Text(a.title), message: Text(a.message))
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { StatusBar() }
    }
}

// MARK: - 工具栏

struct MainToolbar: ToolbarContent {
    @Environment(AppModel.self) private var model

    var body: some ToolbarContent {
        @Bindable var model = model
        ToolbarItemGroup(placement: .navigation) {
            Button {
                Task { await model.scan() }
            } label: {
                if model.isScanning {
                    ProgressView().controlSize(.small)
                } else {
                    Label("搜索", systemImage: "arrow.clockwise")
                }
            }
            .help("搜索局域网设备（⌘R）")
            .disabled(model.isScanning)
        }
        ToolbarItemGroup {
            Picker("网卡", selection: $model.interfaceFilter) {
                Text("全部网卡").tag("all")
                ForEach(model.interfaces) { i in Text(i.displayName).tag(i.name) }
            }
            .frame(width: 220)
            .help("选择用于搜索的网卡")

            Picker("厂商", selection: $model.vendorFilter) {
                Text("全部厂商").tag(Vendor?.none)
                ForEach(Vendor.allCases, id: \.self) { v in Text(v.displayName).tag(Vendor?.some(v)) }
            }
            .frame(width: 120)

            Menu {
                Toggle("自动刷新（每 10 秒）", isOn: $model.autoRefresh)
                Toggle("只看未激活设备", isOn: $model.onlyInactive)
                Divider()
                Section("搜索协议") {
                    ForEach(DiscoverySource.allCases, id: \.self) { s in
                        Toggle(s.rawValue, isOn: Binding(
                            get: { model.enabledSources.contains(s) },
                            set: { on in if on { model.enabledSources.insert(s) } else { model.enabledSources.remove(s) } }))
                    }
                }
                Picker("搜索时长", selection: $model.scanDuration) {
                    Text("2 秒").tag(2.0); Text("3 秒").tag(3.0); Text("5 秒").tag(5.0); Text("8 秒").tag(8.0)
                }
                Divider()
                Button("清空列表") { model.clearDevices() }
                Button("导出 CSV…") { ExportPanel.save(model) }
            } label: {
                Label("选项", systemImage: "line.3.horizontal.decrease.circle")
            }

            Button {
                model.activeSheet = .network(model.selectedDevices)
            } label: { Label("修改网络", systemImage: "network") }
            .disabled(model.selectedDevices.isEmpty)
            .help("修改选中设备的 IP 参数（⌘E）")

            Button {
                model.activeSheet = .activate(model.selectedDevices.filter(\.canActivate))
            } label: { Label("激活", systemImage: "key") }
            .disabled(!model.selectedDevices.contains(where: \.canActivate))
            .help("激活/初始化选中的未激活设备")

            Button { model.showLog.toggle() } label: { Label("日志", systemImage: "text.alignleft") }
                .help("显示/隐藏协议日志（⇧⌘L）")

            Button { model.inspectorShown.toggle() } label: { Label("详情", systemImage: "sidebar.right") }
        }
    }
}

// MARK: - 设备表格

struct DeviceTable: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        let rows = model.visibleDevices
        Table(rows, selection: $model.selection, sortOrder: $model.sortOrder) {
            TableColumn("状态", value: \.activation.rawValue) { d in
                StatusBadge(device: d, online: model.isOnline(d))
            }
            .width(min: 60, ideal: 70, max: 90)
            TableColumn("厂商", value: \.vendor.rawValue) { d in Text(d.vendor.displayName) }
                .width(min: 50, ideal: 70, max: 90)
            TableColumn("型号", value: \.model) { d in Text(d.model).help(d.deviceClass) }
                .width(min: 100, ideal: 170)
            TableColumn("IP 地址", value: \.ipSortKey) { d in
                Text(d.ipv4).monospacedDigit()
                    .foregroundStyle(DeviceService.isReachableDirectly(d, interfaces: model.interfaces) ? .primary : Color.orange)
                    .help(DeviceService.isReachableDirectly(d, interfaces: model.interfaces) ? "与本机同网段" : "与本机不在同一网段：只能用组播协议操作")
            }
            .width(min: 100, ideal: 120)
            TableColumn("端口", value: \.httpPortText) { d in
                Text([d.httpPort.map { "HTTP \($0)" }, d.sdkPort.map { "SDK \($0)" }].compactMap { $0 }.joined(separator: " · "))
                    .foregroundStyle(.secondary)
            }
            .width(min: 80, ideal: 130)
            TableColumn("MAC", value: \.mac) { d in Text(d.mac).font(.system(.body, design: .monospaced)) }
                .width(min: 130, ideal: 150)
            TableColumn("固件版本", value: \.firmware) { d in Text(d.firmware).foregroundStyle(.secondary) }
                .width(min: 80, ideal: 160)
            TableColumn("序列号", value: \.serial) { d in Text(d.serial).foregroundStyle(.secondary) }
                .width(min: 80, ideal: 160)
            TableColumn("来源", value: \.sourcesText) { d in Text(d.sourcesText).foregroundStyle(.secondary) }
                .width(min: 60, ideal: 90)
        }
        .contextMenu(forSelectionType: Device.ID.self) { ids in
            let list = model.visibleDevices.filter { ids.contains($0.id) }
            if !list.isEmpty {
                Button("修改网络参数…") { model.activeSheet = .network(list) }
                Button("激活…") { model.activeSheet = .activate(list.filter(\.canActivate)) }
                    .disabled(!list.contains(where: \.canActivate))
                Button("重启…") { model.activeSheet = .reboot(list) }
                Divider()
                if list.count == 1, let d = list.first {
                    Button("在浏览器中打开") { model.openWeb(d) }
                    Button("复制 IP") { model.copy(d.ipv4) }
                    Button("复制 MAC") { model.copy(d.mac) }
                }
                Button("复制设备信息") {
                    model.copy(list.map { "\($0.vendor.displayName)\t\($0.model)\t\($0.ipv4)\t\($0.mac)\t\($0.serial)\t\($0.firmware)" }.joined(separator: "\n"))
                }
            }
        } primaryAction: { ids in
            if ids.count == 1, let d = model.visibleDevices.first(where: { ids.contains($0.id) }) { model.openWeb(d) }
        }
        .overlay {
            if rows.isEmpty {
                if model.isScanning {
                    ProgressView("正在搜索…")
                } else {
                    ContentUnavailableView {
                        Label(model.devices.isEmpty ? "未发现设备" : "没有符合条件的设备", systemImage: "video.slash")
                    } description: {
                        Text(model.devices.isEmpty
                             ? "确认电脑与摄像头在同一个二层网络，并在“系统设置 › 隐私与安全性 › 本地网络”中允许 CamScout。"
                             : "调整搜索词或筛选条件。")
                    } actions: {
                        Button("重新搜索") { Task { await model.scan() } }
                    }
                }
            }
        }
    }
}

struct StatusBadge: View {
    let device: Device
    let online: Bool

    var body: some View {
        HStack(spacing: 4) {
            Circle().fill(online ? Color.green : Color.gray.opacity(0.5)).frame(width: 7, height: 7)
                .help(online ? "本次搜索在线" : "本次搜索未响应")
            switch device.activation {
            case .inactive:
                Text("未激活").font(.caption).foregroundStyle(.white)
                    .padding(.horizontal, 5).padding(.vertical, 1)
                    .background(Capsule().fill(Color.orange))
            case .activated:
                Text("已激活").font(.caption).foregroundStyle(.secondary)
            case .unknown:
                Text("—").foregroundStyle(.tertiary)
            }
        }
    }
}

// MARK: - 状态栏

struct StatusBar: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let all = model.devices.values
        HStack(spacing: 14) {
            Text("共 \(all.count) 台")
            Text("海康 \(all.filter { $0.vendor == .hikvision }.count)")
            Text("大华 \(all.filter { $0.vendor == .dahua }.count)")
            Text("其他 \(all.filter { $0.vendor == .onvif }.count)")
            let inactive = all.filter { $0.activation == .inactive }.count
            if inactive > 0 { Text("未激活 \(inactive)").foregroundStyle(.orange) }
            if !model.selection.isEmpty { Text("已选 \(model.selection.count)") }
            Spacer()
            Text(model.interfaces.isEmpty ? "无可用网卡" : model.interfaces.map { "\($0.name) \($0.address)" }.joined(separator: "  "))
                .foregroundStyle(.secondary)
        }
        .font(.callout)
        .padding(.horizontal, 12)
        .padding(.vertical, 5)
        .background(.bar)
    }
}
