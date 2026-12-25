import SwiftUI
import UIKit
import UserNotifications

@main
struct KyAuthApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootView()
                .environment(delegate.model)
                .onOpenURL {
                    delegate.prepare(UIApplication.shared)
                    delegate.model.handleOpenURL($0)
                }
        }
        .onChange(of: scenePhase) { _, phase in
            switch phase {
            case .background:
                // Leaving the app locks it at once; the idle timer only covers the foreground.
                delegate.model.lock(leavingApp: true)
            case .active:
                delegate.prepare(UIApplication.shared)
                delegate.model.checkIdle()
                delegate.model.retryLoadingPairings()
                delegate.model.retryUnsentResponses()
                Task { await delegate.model.refreshPendingChallenge() }
                // Back from another app with the lock screen already up: its own task does not rerun.
                Task {
                    try? await Task.sleep(for: .milliseconds(400))
                    await delegate.model.autoUnlock()
                }
            default:
                break
            }
        }
    }
}

/// APNs registration and notification delivery. Every KyIdentity push goes through
/// `AppModel.handlePush`, whichever way it arrives.
final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    let model = AppModel(isReady: false)

    /// Everything that needs the phone's storage, once it is open. iOS can start KyAuth before the phone's
    /// first unlock; then this does nothing, and is called again when the storage opens, when KyAuth comes
    /// to the front, and for a push or a link.
    func prepare(_ application: UIApplication, available: Bool? = nil) {
        let available = available ?? application.isProtectedDataAvailable
        guard !model.isReady, available else { return }
        LocalWipe.clearLeftoversFromPreviousInstall(protectedDataAvailable: available)
        PairingStore.removeOrphans()
        model.loadStored()
        application.registerForRemoteNotifications()
    }

    func applicationProtectedDataDidBecomeAvailable(_ application: UIApplication) {
        prepare(application)
        model.retryLoadingPairings()
        model.retryUnsentResponses()
        Task {
            await model.refreshPendingChallenge()
            await model.autoUnlock() // does nothing unless KyAuth is in front and has not asked yet
        }
    }

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        AppFont.applyToUIKit()
        UNUserNotificationCenter.current().delegate = self
        UNUserNotificationCenter.current().setNotificationCategories([
            UNNotificationCategory(identifier: "MFA_CHALLENGE", actions: [], intentIdentifiers: [], options: []),
        ])
        prepare(application)
        return true
    }

    /// Third-party keyboards can read and send anything typed, including TOTP setup keys and PINs.
    func application(
        _ application: UIApplication,
        shouldAllowExtensionPointIdentifier extensionPointIdentifier: UIApplication.ExtensionPointIdentifier
    ) -> Bool {
        extensionPointIdentifier != .keyboard
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        model.didReceiveDeviceToken(deviceToken)
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        model.didFailToRegisterForPush(error)
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        let userInfo = notification.request.content.userInfo
        await MainActor.run {
            prepare(UIApplication.shared)
            model.handlePush(userInfo)
        }
        return [.banner, .list, .sound]
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let userInfo = response.notification.request.content.userInfo
        await MainActor.run {
            prepare(UIApplication.shared)
            model.handlePush(userInfo, opened: true)
        }
    }
}
