import Foundation

/// 把 XML 拍平成"叶子元素名（去掉命名空间前缀）-> 文本"的字典。
/// 海康 SADP、ISAPI、ONVIF 的报文都足够扁平，用它解析最省事且不怕字段增减。
public struct XMLLeaves: Sendable {
    public private(set) var values: [String: [String]] = [:]
    public private(set) var order: [String] = []
    public private(set) var root: String?

    public init?(_ data: Data) {
        let d = Delegate()
        let p = XMLParser(data: data)
        p.shouldProcessNamespaces = false
        p.delegate = d
        guard p.parse() || !d.values.isEmpty else { return nil }
        values = d.values
        order = d.order
        root = d.root
    }

    public init?(_ string: String) { self.init(Data(string.utf8)) }

    /// 大小写不敏感地取第一个值
    public subscript(_ key: String) -> String? {
        if let v = values[key]?.first { return v }
        let lk = key.lowercased()
        return values.first { $0.key.lowercased() == lk }?.value.first
    }

    public func all(_ key: String) -> [String] { values[key] ?? [] }

    public var orderedPairs: [(String, String)] {
        order.compactMap { k in values[k]?.first.map { (k, $0) } }
    }

    private final class Delegate: NSObject, XMLParserDelegate {
        var values: [String: [String]] = [:]
        var order: [String] = []
        var root: String?
        var stack: [String] = []
        var text = ""
        var hadChild: [Bool] = []

        static func local(_ name: String) -> String {
            name.split(separator: ":").last.map(String.init) ?? name
        }

        func parser(_ parser: XMLParser, didStartElement elementName: String, namespaceURI: String?,
                    qualifiedName qName: String?, attributes attributeDict: [String: String] = [:]) {
            let n = Self.local(elementName)
            if root == nil { root = n }
            if !hadChild.isEmpty { hadChild[hadChild.count - 1] = true }
            stack.append(n)
            hadChild.append(false)
            text = ""
        }

        func parser(_ parser: XMLParser, foundCharacters string: String) { text += string }

        func parser(_ parser: XMLParser, didEndElement elementName: String, namespaceURI: String?, qualifiedName qName: String?) {
            let n = stack.popLast() ?? Self.local(elementName)
            let leaf = !(hadChild.popLast() ?? false)
            if leaf {
                let v = text.trimmingCharacters(in: .whitespacesAndNewlines)
                if values[n] == nil { order.append(n) }
                values[n, default: []].append(v)
            }
            text = ""
        }
    }
}

extension String {
    /// XML 文本转义
    var xmlEscaped: String {
        self.replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
            .replacingOccurrences(of: "'", with: "&apos;")
    }
}
