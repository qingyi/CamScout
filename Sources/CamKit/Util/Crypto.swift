import Foundation
import Security
import CommonCrypto

public enum CryptoError: Error, LocalizedError {
    case badKey(String)
    case failed(String)
    public var errorDescription: String? {
        switch self {
        case .badKey(let s): return "密钥无效：\(s)"
        case .failed(let s): return "加密失败：\(s)"
        }
    }
}

public enum Crypto {
    /// 用模数 N、指数 E（十六进制字符串）构造 RSA 公钥
    public static func rsaPublicKey(modulusHex: String, exponentHex: String) throws -> SecKey {
        guard let n = Data(hex: modulusHex), let e = Data(hex: exponentHex), !n.isEmpty, !e.isEmpty else {
            throw CryptoError.badKey("N/E 不是十六进制")
        }
        // PKCS#1 RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
        let der = DER.sequence([DER.integer(n), DER.integer(e)])
        let attrs: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits: n.drop(while: { $0 == 0 }).count * 8,
        ]
        var err: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(der as CFData, attrs as CFDictionary, &err) else {
            throw CryptoError.badKey(err?.takeRetainedValue().localizedDescription ?? "SecKeyCreateWithData")
        }
        return key
    }

    /// RSA PKCS#1 v1.5 加密
    public static func rsaEncrypt(_ plain: Data, key: SecKey) throws -> Data {
        var err: Unmanaged<CFError>?
        guard let out = SecKeyCreateEncryptedData(key, .rsaEncryptionPKCS1, plain as CFData, &err) else {
            throw CryptoError.failed(err?.takeRetainedValue().localizedDescription ?? "RSA")
        }
        return out as Data
    }

    /// AES-ECB，零填充（大华 DHIP 加密内容使用的方式）
    public static func aesECBZeroPadded(_ plain: Data, key: Data) throws -> Data {
        var input = plain
        let rem = input.count % kCCBlockSizeAES128
        if rem != 0 || input.isEmpty { input.append(Data(repeating: 0, count: kCCBlockSizeAES128 - rem)) }
        return try aes(input, key: key, op: CCOperation(kCCEncrypt))
    }

    public static func aesECBDecrypt(_ cipher: Data, key: Data) throws -> Data {
        try aes(cipher, key: key, op: CCOperation(kCCDecrypt))
    }

    private static func aes(_ input: Data, key: Data, op: CCOperation) throws -> Data {
        guard [16, 24, 32].contains(key.count) else { throw CryptoError.badKey("AES 密钥长度 \(key.count)") }
        var out = Data(count: input.count + kCCBlockSizeAES128)
        let outCap = out.count
        var moved = 0
        let status = out.withUnsafeMutableBytes { o in
            input.withUnsafeBytes { i in
                key.withUnsafeBytes { k in
                    CCCrypt(op, CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode),
                            k.baseAddress, key.count, nil,
                            i.baseAddress, input.count,
                            o.baseAddress, outCap, &moved)
                }
            }
        }
        guard status == kCCSuccess else { throw CryptoError.failed("CCCrypt \(status)") }
        return out.prefix(moved)
    }

    public static func md5Hex(_ s: String) -> String {
        let d = Data(s.utf8)
        var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
        d.withUnsafeBytes { _ = CC_MD5($0.baseAddress, CC_LONG(d.count), &digest) }
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    public static func sha256Hex(_ s: String) -> String {
        let d = Data(s.utf8)
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        d.withUnsafeBytes { _ = CC_SHA256($0.baseAddress, CC_LONG(d.count), &digest) }
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// 由数字和字母组成的随机字符串（用作一次性 AES 密钥）
    public static func randomAlnum(_ n: Int) -> String {
        let chars = Array("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
        var rng = SystemRandomNumberGenerator()
        return String((0..<n).map { _ in chars[Int(rng.next(upperBound: UInt32(chars.count)))] })
    }
}

enum DER {
    static func length(_ n: Int) -> Data {
        if n < 0x80 { return Data([UInt8(n)]) }
        var bytes: [UInt8] = []
        var v = n
        while v > 0 { bytes.insert(UInt8(v & 0xFF), at: 0); v >>= 8 }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }

    static func integer(_ raw: Data) -> Data {
        var v = Data(raw.drop(while: { $0 == 0 }))
        if v.isEmpty { v = Data([0]) }
        if v.first! & 0x80 != 0 { v.insert(0, at: 0) }
        return Data([0x02]) + length(v.count) + v
    }

    static func sequence(_ items: [Data]) -> Data {
        let body = items.reduce(Data(), +)
        return Data([0x30]) + length(body.count) + body
    }
}

extension Data {
    public init?(hex: String) {
        let s = hex.filter { !$0.isWhitespace }
        guard s.count % 2 == 0 else { return nil }
        var d = Data(capacity: s.count / 2)
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            guard let b = UInt8(s[i..<j], radix: 16) else { return nil }
            d.append(b)
            i = j
        }
        self = d
    }

    public var hexString: String { map { String(format: "%02x", $0) }.joined() }
}
