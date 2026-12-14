import Foundation

public struct LogEntry: Identifiable, Sendable, Hashable {
    public enum Level: String, Sendable { case debug, info, warn, error }
    public let id = UUID()
    public let date: Date
    public let level: Level
    public let category: String
    public let message: String
}

/// 协议日志：发出的/收到的报文都写进来（密码字段自动脱敏），方便和真机联调。
public final class Logger: Sendable {
    public let category: String
    private let sink: @Sendable (LogEntry) -> Void

    public init(category: String, sink: @escaping @Sendable (LogEntry) -> Void) {
        self.category = category
        self.sink = sink
    }

    public func scoped(_ category: String) -> Logger { Logger(category: category, sink: sink) }

    public func debug(_ m: String) { emit(.debug, m) }
    public func info(_ m: String) { emit(.info, m) }
    public func warn(_ m: String) { emit(.warn, m) }
    public func error(_ m: String) { emit(.error, m) }

    public func packet(_ direction: String, _ peer: String, _ data: Data) {
        let text = String(data: data, encoding: .utf8)
            ?? String(data: data, encoding: .isoLatin1)
            ?? data.map { String(format: "%02x", $0) }.joined()
        emit(.debug, "\(direction) \(peer) \(data.count)B\n\(Redact.secrets(text))")
    }

    private func emit(_ level: LogEntry.Level, _ m: String) {
        sink(LogEntry(date: Date(), level: level, category: category, message: m))
    }

    public static let stderr = Logger(category: "cli") { e in
        FileHandle.standardError.write("[\(e.level.rawValue)] \(e.category): \(e.message)\n".data(using: .utf8)!)
    }
}

public enum Redact {
    private static let patterns: [NSRegularExpression] = [
        try! NSRegularExpression(pattern: #"(<(?:\w+:)?(?:Password|password|Pwd|SecurityCode)[^>]*>)[^<]*(</)"#),
        try! NSRegularExpression(pattern: #"("(?:password|Password|Pwd|passwd|newPassword)"\s*:\s*")[^"]*(")"#),
    ]

    public static func secrets(_ s: String) -> String {
        var out = s
        for re in patterns {
            out = re.stringByReplacingMatches(in: out, range: NSRange(out.startIndex..., in: out), withTemplate: "$1***$2")
        }
        // 去掉大华报文头之类的不可见字符
        return String(out.unicodeScalars.map { $0.value < 0x20 && $0 != "\n" && $0 != "\t" ? "." : Character($0) })
    }
}
