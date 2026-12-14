import Foundation
import Security
import XCTest
@testable import VaultCore

final class ConnectionTests: XCTestCase {
    func testEveryLocalTypeHasUniqueStorageAndLaunchScope() throws {
        XCTAssertEqual(Connection.all.count, 101)
        XCTAssertEqual(Connection.all.filter { $0.canRead }.count, 52)
        XCTAssertEqual(Set(Connection.all.map(\.id)).count, Connection.all.count)
        XCTAssertEqual(Set(Connection.all.map(\.receiptID)).count, Connection.all.count)
        for entry in Connection.all {
            let uri = "stream.flusso.vault://open?venue=\(entry.provider.id)&scope=\(entry.scope.id)"
            XCTAssertEqual(Connection.open(try XCTUnwrap(URL(string: uri))), entry)
            XCTAssertNil(Connection.open(try XCTUnwrap(URL(string: uri + "&secret=x"))))
            let check = "stream.flusso.vault://check?account=\(UUID())&venue=\(entry.provider.id)&challenge=\(UUID())"
                + (entry.legacyVenue == nil ? "&scope=\(entry.scope.id)" : "")
            XCTAssertEqual(Check(try XCTUnwrap(URL(string: check)))?.venue, entry.canRead ? entry : nil)
        }
    }

    func testDistinctKeysSurviveIndependentDeletion() throws {
        let store = LocalStore(testID: UUID())
        let futures = try XCTUnwrap(Connection("kraken", type: "futures"))
        defer { try? store.remove(.exchange(.kraken)); try? store.remove(.exchange(futures)) }
        try store.write("fixture", to: .exchange(.kraken))
        try store.write("other", to: .exchange(futures))
        XCTAssertEqual(try store.saved(), [.kraken, futures])
        try store.remove(.exchange(.kraken))
        XCTAssertEqual(try store.saved(), [futures])
        XCTAssertEqual(try store.read(String.self, from: .exchange(futures)), "other")
    }

    func testRequiredFieldsAndWalletSafety() throws {
        for entry in Connection.all { XCTAssertThrowsError(try entry.validate([:]), entry.id) }
        XCTAssertThrowsError(try Connection.kraken.validate(["apiKey": "key", "apiSecret": "secret", "other": "x"]))
        let wallet = try XCTUnwrap(Connection("ledger", type: "wallet"))
        XCTAssertThrowsError(try wallet.validate(["apiKey": String(repeating: "word ", count: 12)]))
        let matchbook = try XCTUnwrap(Connection("matchbook", type: "all"))
        XCTAssertThrowsError(try matchbook.validate(["apiKey": "a", "apiSecret": "b", "passphrase": "123456"]))
        XCTAssertThrowsError(try Connection.kucoin.validate(["apiKey": "a", "apiSecret": "b", "passphrase": "c", "keyVersion": "1"]))
        XCTAssertThrowsError(try Connection.binance.validate(["apiKey": "foo\r\nbar", "apiSecret": "b"]))
    }

    func testLockDelayIsSafeByDefault() {
        XCTAssertEqual(LockDelay.preference(nil), .five)
        XCTAssertEqual(LockDelay.preference(-1), .five)
        XCTAssertEqual(LockDelay.preference(60), .five)
        XCTAssertEqual(LockDelay.preference(0), .never)
        XCTAssertEqual(LockDelay.allCases.map(\.rawValue), [5,10,20,0])
    }

    func testRSAAndPKCS8SigningMatchesSecurityFramework() throws {
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048]
        let key = try XCTUnwrap(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        let pub = try XCTUnwrap(SecKeyCopyPublicKey(key))
        let der = try XCTUnwrap(SecKeyCopyExternalRepresentation(key, nil) as Data?)
        func wrapped(_ tag: UInt8, _ data: Data) -> Data {
            Data([tag,0x82,UInt8(data.count / 256),UInt8(data.count % 256)]) + data
        }
        let version = Data([2,1,0,48,13,6,9,42,134,72,134,247,13,1,1,1,5,0])
        let pkcs8 = wrapped(48, version + wrapped(4, der))
        let message = Data("synthetic".utf8)
        for (label, data) in [("RSA PRIVATE KEY",der),("PRIVATE KEY",pkcs8)] {
            let pem = "-----BEGIN \(label)-----\n\(data.base64EncodedString())\n-----END \(label)-----"
            for pss in [false, true] {
                let result = try KeySignature.sign(message, pem: pem, ed25519: false, pss: pss)
                let bytes = try XCTUnwrap(Data(base64Encoded: result))
                XCTAssertTrue(SecKeyVerifySignature(pub, pss ? .rsaSignatureMessagePSSSHA256 : .rsaSignatureMessagePKCS1v15SHA256,
                                                   message as CFData, bytes as CFData, nil))
            }
        }
    }
}
