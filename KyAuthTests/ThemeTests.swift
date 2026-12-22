import Foundation
import Testing
@testable import KyAuth

struct ThemeMigrationTests {
    @Test func freshInstallIsHeatherFollowingTheSystem() {
        #expect(ThemeChoice(storedPair: nil, storedAppearance: nil) == ThemeChoice(pair: .heather, appearance: .system))
    }

    @Test func anAppearanceSavedBeforeThePairsForcesThatHalf() {
        #expect(ThemeChoice(storedPair: nil, storedAppearance: "light") == ThemeChoice(pair: .heather, appearance: .light))
        #expect(ThemeChoice(storedPair: nil, storedAppearance: "dark") == ThemeChoice(pair: .heather, appearance: .dark))
        #expect(ThemeChoice(storedPair: nil, storedAppearance: "system") == ThemeChoice(pair: .heather, appearance: .system))
    }

    @Test func unknownAppearanceFollowsTheSystem() {
        #expect(ThemeChoice(storedPair: nil, storedAppearance: "oled") == ThemeChoice())
        #expect(ThemeChoice(storedPair: "keystone-pair", storedAppearance: "sepia") == ThemeChoice(pair: .keystone, appearance: .system))
    }

    @Test func removedOrUnknownPairResetsToHeatherFollowingTheSystem() {
        for removed in ["tropics", "tropic-night", "coffee", "cyber-punk", "neon-purple", "space", "sky", "sun", "cyber", "oled", "ocean-pair", "ky-pair", "", "Busnes"] {
            #expect(ThemeChoice(storedPair: removed, storedAppearance: "dark") == ThemeChoice(), "\(removed)")
        }
    }

    @Test func aSavedBusnesBecomesHeatherAndKeepsItsAppearance() {
        for appearance in Appearance.allCases {
            #expect(ThemeChoice(storedPair: "busnes-pair", storedAppearance: appearance.rawValue) == ThemeChoice(pair: .heather, appearance: appearance))
        }
    }

    @Test func theDefaultIsTheBrands() throws {
        #expect(ThemeChoice().pair.rawValue == (try BrandTests.build()["defaultTheme"] as? String))
    }

    @Test func everySavedPairRoundTrips() {
        for pair in ThemePair.allCases {
            for appearance in Appearance.allCases {
                #expect(ThemeChoice(storedPair: pair.rawValue, storedAppearance: appearance.rawValue) == ThemeChoice(pair: pair, appearance: appearance))
            }
        }
    }

    @Test func pairIDsAreKyUISuiteIDs() {
        #expect(ThemePair.allCases.map(\.rawValue) == ["heather-pair", "matter-pair", "keystone-pair", "forest-pair", "damson-pair", "nord-pair"])
        #expect(ThemePair.allCases.map(\.title) == ["Heather", "Matter", "Keystone", "Forest", "Damson", "Nord"])
    }

    @Test func readsBothKeysFromDefaults() throws {
        let name = "ThemeMigrationTests-\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        defaults.set("dark", forKey: Appearance.defaultsKey)
        #expect(ThemeChoice(defaults: defaults) == ThemeChoice(pair: .heather, appearance: .dark))
        defaults.set("nord-pair", forKey: ThemePair.defaultsKey)
        #expect(ThemeChoice(defaults: defaults) == ThemeChoice(pair: .nord, appearance: .dark))
        defaults.set("cyber-punk", forKey: ThemePair.defaultsKey)
        #expect(ThemeChoice(defaults: defaults) == ThemeChoice())
    }

    @Test func heatherAccentIsTheGlobalAccentColor() {
        #expect(ThemePair.heather.assetName(.accent) == "AccentColor")
        #expect(ThemePair.heather.assetName(.background) == "HeatherBackground")
        #expect(ThemePair.forest.assetName(.successSoft) == "ForestSuccessSoft")
    }
}
