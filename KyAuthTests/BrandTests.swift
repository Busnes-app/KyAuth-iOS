import Foundation
import Testing
@testable import KyAuth

/// The names users see come from ky-ui's Brand/brand-build.json, through scripts/brand.py
/// (Brand.swift, Brand.xcconfig). This checks the built app, not only the generated files.
struct BrandTests {
    static func build() throws -> [String: Any] {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Brand/brand-build.json")
        return try #require(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    static func native(_ product: String) throws -> [String: String] {
        let products = try #require(build()["products"] as? [String: [String: Any]])
        return try #require(products[product]?["native"] as? [String: String])
    }

    @Test func swiftNamesMatchKyUI() throws {
        #expect(Brand.name == (try Self.native("kyauth")["name"]))
        #expect(Brand.identityName == (try Self.native("kyidentity")["name"]))
        #expect(Brand.mailName == (try Self.native("kypost")["name"]))
    }

    @Test func infoPlistNamesComeFromTheBrand() throws {
        let info = try #require(Bundle.main.infoDictionary)
        #expect(info["CFBundleDisplayName"] as? String == (try Self.native("kyauth")["launcherLabel"]))
        #expect(info["NSCameraUsageDescription"] as? String
            == "\(Brand.name) scans \(Brand.identityName) pairing codes and authenticator setup codes.")
        #expect(info["NSFaceIDUsageDescription"] as? String
            == "\(Brand.name) uses Face ID to unlock your codes and to approve sign-in requests.")
    }
}
