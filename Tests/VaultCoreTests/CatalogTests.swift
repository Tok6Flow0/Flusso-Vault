import Foundation
import ImageIO
import VaultCore
import XCTest

final class CatalogTests: XCTestCase {
    func testDesktopDirectoryMatchesAllPublicFields() throws {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appending(path: "Desktop/catalog.json")
        let desktop = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? NSArray)
        let rows = Provider.all.map { provider -> [String: Any] in
            ["id": provider.id, "name": provider.name, "category": provider.category, "docs": provider.docs!.absoluteString,
             "scopes": provider.scopes.map { scope -> [String: Any] in
                 ["id": scope.id, "label": scope.label, "fields": scope.fields.map { field -> [String: Any] in
                     ["id": field.id, "label": field.label, "optional": field.optional]
                 }]
             }]
        }
        XCTAssertTrue(desktop.isEqual(to: rows), "Update Desktop/catalog.json to match the Swift directory")
    }

    func testDirectoryHasDistinctFormsSafeHelpLinksAndLocalIcons() throws {
        let fields = Set(["apiKey", "apiSecret", "passphrase", "keyVersion", "privateKey", "subaccount"])
        let marks = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appending(path: "Artwork/Providers")
        XCTAssertEqual(Provider.all.count, 87)
        XCTAssertEqual(Set(Provider.all.map(\.id)).count, Provider.all.count)
        XCTAssertEqual(Provider.all.filter { !$0.scopes.isEmpty }.count, 72)
        for p in Provider.all {
            XCTAssertTrue(p.id.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 95 })
            XCTAssertFalse(p.name.isEmpty)
            let url = try XCTUnwrap(p.docs)
            XCTAssertEqual(url.scheme, "https")
            XCTAssertNotNil(url.host)
            XCTAssertNil(url.user)
            XCTAssertNil(url.password)
            XCTAssertNil(url.query)
            XCTAssertNil(url.fragment)
            let icon = marks.appending(path: p.id + ".png")
            let source = try XCTUnwrap(CGImageSourceCreateWithURL(icon as CFURL, nil), p.id)
            XCTAssertEqual(CGImageSourceGetCount(source), 1)
            let image = try XCTUnwrap(CGImageSourceCreateImageAtIndex(source, 0, nil), p.id)
            XCTAssertTrue((1...144).contains(image.width) && (1...144).contains(image.height), p.id)
            XCTAssertEqual(Set(p.scopes.map(\.id)).count, p.scopes.count)
            for scope in p.scopes {
                XCTAssertFalse(scope.label.isEmpty)
                XCTAssertFalse(["relayer", "spot_vault"].contains(scope.id))
                let ids = Set(scope.fields.map(\.id))
                XCTAssertTrue(ids.isSubset(of: fields))
                XCTAssertEqual(ids.count, scope.fields.count)
                XCTAssertTrue(scope.fields.contains { !$0.optional })
                XCTAssertTrue(scope.fields.allSatisfy { !$0.label.isEmpty })
            }
        }
    }

    func testExchangeScopesSeparateCredentialTypes() throws {
        XCTAssertEqual(try provider("kraken").scopes.map(\.id), ["spot", "futures"])
        let kucoin = try XCTUnwrap(provider("kucoin").scopes.first)
        XCTAssertEqual(kucoin.id, "all")
        XCTAssertEqual(kucoin.fields.map(\.id), ["apiKey", "apiSecret", "passphrase", "keyVersion"])
        XCTAssertFalse(kucoin.fields.contains(where: \.optional))
        let binance = try provider("binance")
        XCTAssertEqual(binance.scopes.count, 15)
        for scope in binance.scopes + (try provider("bybit").scopes) {
            let asymmetric = scope.id.hasSuffix("_rsa") || scope.id.hasSuffix("_ed25519")
            XCTAssertEqual(scope.fields.map(\.id), ["apiKey", asymmetric ? "privateKey" : "apiSecret"])
            XCTAssertFalse(scope.fields.contains(where: \.optional))
        }
        for id in ["coinbase", "kalshi"] { XCTAssertEqual(try provider(id).scopes.map(\.id), ["api"]) }
        for id in ["schwab", "tradestation", "zerodha", "polymarket", "metamask", "coinex"] {
            XCTAssertTrue(try provider(id).scopes.isEmpty)
        }
    }

    func testWalletFormsOnlyAcceptPublicAddresses() throws {
        let evm = "0x" + String(repeating: "aB", count: 20)
        let tron = "TA4Wt1DUCqz6YegbnsmqsWC5uUfbdBqPxm" // synthetic 20-byte payload filled with 0x01
        for p in Provider.all {
            for scope in p.scopes {
                if scope.id == "wallet" {
                    XCTAssertEqual(scope.fields.map(\.id), ["apiKey"])
                    XCTAssertTrue(scope.acceptsAddress(p.id == "tronlink" ? tron : evm))
                    XCTAssertFalse(scope.acceptsAddress(p.id == "tronlink" ? evm : tron))
                } else {
                    XCTAssertNotEqual(p.category, "wallet")
                    XCTAssertFalse(scope.acceptsAddress(evm))
                }
                for invalid in ["", String(repeating: "word ", count: 12), String(repeating: "a", count: 64),
                                "0x" + String(repeating: "0", count: 40), evm + "\n", evm + "00",
                                String(tron.dropLast()) + "n", "T" + String(repeating: "0", count: 33)] {
                    XCTAssertFalse(scope.acceptsAddress(invalid))
                }
            }
        }
    }

    private func provider(_ id: String) throws -> Provider {
        try XCTUnwrap(Provider.all.first { $0.id == id })
    }
}
