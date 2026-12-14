import SwiftUI
import AppKit
import UniformTypeIdentifiers
import CamKit

@main
struct CamScoutApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @ViewState private var model = AppModel()

    var body: some Scene {
        WindowGroup("CamScout") {
            ContentView()
                .environment(model)
                .frame(minWidth: 980, minHeight: 560)
                .task { await model.scan() }
        }
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandMenu("设备") {
                Button("搜索") { Task { await model.scan() } }
                    .keyboardShortcut("r")
                    .disabled(model.isScanning)
                Button("清空列表") { model.clearDevices() }
                    .keyboardShortcut(.delete, modifiers: [.command, .shift])
                Divider()
                Button("修改网络参数…") { model.activeSheet = .network(model.selectedDevices) }
                    .keyboardShortcut("e")
                    .disabled(model.selectedDevices.isEmpty)
                Button("激活…") { model.activeSheet = .activate(model.selectedDevices.filter(\.canActivate)) }
                    .disabled(!model.selectedDevices.contains(where: \.canActivate))
                Button("重启…") { model.activeSheet = .reboot(model.selectedDevices) }
                    .disabled(model.selectedDevices.isEmpty)
                Divider()
                Button("导出 CSV…") { ExportPanel.save(model) }
                    .keyboardShortcut("s", modifiers: [.command, .shift])
            }
            CommandGroup(after: .sidebar) {
                Button(model.showLog ? "隐藏协议日志" : "显示协议日志") { model.showLog.toggle() }
                    .keyboardShortcut("l", modifiers: [.command, .shift])
            }
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        // 用 swift run 直接启动可执行文件时，也让窗口出现在前台
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@MainActor
enum ExportPanel {
    static func save(_ model: AppModel) {
        let list = model.selectedDevices.isEmpty ? model.visibleDevices : model.selectedDevices
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        let df = DateFormatter()
        df.dateFormat = "yyyyMMdd-HHmm"
        panel.nameFieldStringValue = "设备列表-\(df.string(from: Date())).csv"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try model.csvText(for: list).write(to: url, atomically: true, encoding: .utf8)
            model.logger.info("已导出 \(list.count) 台设备到 \(url.path)")
        } catch {
            model.alert = .init(title: "导出失败", message: error.localizedDescription)
        }
    }
}

/// 新版 SDK 把 `@State` 实现为宏，而命令行工具（CLT）不带 SwiftUIMacros 插件；
/// 通过类型别名使用属性包装器本身，Xcode 与 CLT 都能编译。
typealias ViewState = SwiftUI.State
