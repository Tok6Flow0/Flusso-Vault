import CryptoKit
import Foundation
import Security

enum KeySignature {
    static func sign(_ data: Data, pem: String, ed25519: Bool, pss: Bool = false) throws -> String {
        let label = !ed25519 && pem.hasPrefix("-----BEGIN RSA PRIVATE KEY-----") ? "RSA PRIVATE KEY" : "PRIVATE KEY"
        let start = "-----BEGIN \(label)-----", end = "-----END \(label)-----"
        guard pem.utf8.count <= 16_384, pem.hasPrefix(start), pem.hasSuffix(end) else { throw Exchange.Failure.credential }
        let text = pem.dropFirst(start.count).dropLast(end.count).replacingOccurrences(of: "\\n", with: "")
        guard var der = Data(base64Encoded: text.filter { !$0.isWhitespace }) else { throw Exchange.Failure.credential }
        if ed25519 {
            // RFC 8410 PrivateKeyInfo, id-Ed25519 and a single 32-byte seed.
            let prefix: [UInt8] = [0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x04,0x22,0x04,0x20]
            guard !pss, der.count == 48, der.starts(with: prefix) else { throw Exchange.Failure.credential }
            let key = try Curve25519.Signing.PrivateKey(rawRepresentation: der.suffix(32))
            return try key.signature(for: data).base64EncodedString()
        }
        if label == "PRIVATE KEY" {
            // Security imports RSA as PKCS#1. Accept only an unencrypted PKCS#8
            // wrapper with the rsaEncryption identifier and exact DER lengths.
            let header: [UInt8] = [2,1,0,48,13,6,9,42,134,72,134,247,13,1,1,1,5,0,4,130]
            guard der.count > 26, der.starts(with: [48,130]),
                  Int(der[2]) * 256 + Int(der[3]) == der.count - 4,
                  der.dropFirst(4).starts(with: header),
                  Int(der[24]) * 256 + Int(der[25]) == der.count - 26 else { throw Exchange.Failure.credential }
            der = Data(der.dropFirst(26))
        }
        let attributes = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate] as CFDictionary
        guard let key = SecKeyCreateWithData(der as CFData, attributes, nil),
              SecKeyGetBlockSize(key) >= 256,
              let signature = SecKeyCreateSignature(key, pss ? .rsaSignatureMessagePSSSHA256 : .rsaSignatureMessagePKCS1v15SHA256, data as CFData, nil)
        else { throw Exchange.Failure.credential }
        return (signature as Data).base64EncodedString()
    }
}
