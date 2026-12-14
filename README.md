# CamScout

原生 macOS（Apple 芯片）局域网摄像头管理工具，对应海康 SADP 与大华 ConfigTool 的常用功能。Swift 6 工具链 + SwiftUI，最低 macOS 14，无第三方依赖。

## 功能（第一版）

- 多网卡同时搜索：海康 SADP、大华 DHIP、ONVIF WS-Discovery，按 MAC/IP 合并去重
- 设备列表：厂商、型号、IP（不同网段标橙）、端口、MAC、固件、序列号、激活状态，支持排序、搜索、筛选
- 修改网络参数：单台或批量（起始 IP 自动递增，校验网段/网关/IP 冲突）
- 激活 / 初始化未激活设备（密码强度校验）
- 详情面板（含原始字段）、HTTP 读取设备信息、在浏览器打开、重启
- 导出 CSV（带 BOM，Excel 直接打开）
- 协议日志面板：所有收发报文（密码已脱敏），用于和真机联调

## 构建

只需命令行工具（`xcode-select --install`），不需要 Xcode：

```bash
scripts/build-app.sh            # 生成 build/CamScout.app（arm64，ad-hoc 签名）
scripts/build-app.sh --universal   # 同时包含 Intel
scripts/build-app.sh --sign "Developer ID Application: 你的名字 (TEAMID)"   # 正式签名，之后可公证
```

命令行工具（联调用）：

```bash
swift build && .build/debug/camscout-cli selftest      # 解析/加密/组包自检
.build/debug/camscout-cli discover 4 -v                # 搜索并打印报文
```

> 首次运行 App 时 macOS 会请求“本地网络”权限，必须允许，否则组播发送会报 `No route to host`。
> 从终端运行 `camscout-cli` 时，权限归属于终端程序本身。
> 开启 TUN 模式的代理/VPN 可能吞掉组播，搜不到设备时先关闭。

## 各操作使用的协议

| 操作 | 海康 | 大华 |
|---|---|---|
| 搜索 | SADP 组播 239.255.255.250:37020 | DHIP 组播 239.255.255.251:37810 |
| 改 IP | SADP `update`（可跨网段）→ 失败且同网段时改用 ISAPI | 同网段：HTTP CGI `configManager.cgi`；跨网段：DHIP `DHDiscover.setConfig` |
| 激活 | SADP `activate` | DHIP `Security.getEncryptInfo` + `DevInit.account`（RSA+AES） |
| 重启 | 同网段 ISAPI，否则 SADP `reboot` | HTTP CGI（需同网段） |
| 详情 | ISAPI `/ISAPI/System/deviceInfo` | `magicBox.cgi` |

## 验证状态（重要）

| 部分 | 状态 |
|---|---|
| 报文组包/解析、IP 计算、CSV、RSA/AES 加密往返 | 自检通过（53 项） |
| SADP / DHIP / ONVIF 搜索报文格式 | 与开源实现一致，**未用真机测试** |
| 海康 SADP `update` 明文密码 | 来自开源工具，老固件可用；新固件可能要求加密，**需真机确认** |
| 海康 SADP `activate` 明文密码 | **需真机确认**；新固件可能要求 `exchangecode` 加密流程（无公开资料） |
| 大华 `DevInit.account` / `DHDiscover.setConfig` 加密参数 | 依据逆向资料实现（salt 用十六进制、content 用 Base64、AES-128-ECB 零填充），**需真机确认** |
| ISAPI / 大华 CGI（Digest 认证） | 依据公开 API 实现，**未用真机测试** |

设备拒绝操作时，界面会显示原因，协议日志里有完整的收发报文。把日志发回来即可据此修正报文格式。激活失败时，也可以先在浏览器中打开设备网页完成激活。

## 目录

```
Sources/CamKit/        协议与网络核心（与界面无关）
  Net/                 网卡枚举、组播收发、HTTP(Digest)
  Hikvision/           SADP、ISAPI
  Dahua/               DHIP、HTTP CGI
  ONVIF/               WS-Discovery
  DeviceService.swift  按厂商/网段自动选择协议
Sources/CamScout/      SwiftUI 界面
Sources/camscout-cli/  命令行与自检
```
