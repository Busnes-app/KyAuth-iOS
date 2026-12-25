# KyAuth iOS app

## Purpose

KyAuth for iPhone and iPad: the KyIdentity authenticator (TOTP, Push MFA, KyIdentity sign-on for
suite apps). A port of `Busnes-app/KyAuth-android` with native iOS UI. iOS 17+, iPhone and iPad
only: no macOS, Mac Catalyst, visionOS or tvOS.

## Ownership

- `App/`: `KyAuthApp` (scene phase, URL handling), `AppDelegate` (APNs, notifications), `AppModel`
  (all state and workflows; views only call it), `DemoMode` (App Store review demo data).
- `Pairing/`: QR/link parsing, endpoint validation, `ManualPairing` (typed and store-review codes,
  Krotri's server addresses), `PairingClient`, `PairingStore`, `PendingPairing`,
  `DeviceSigningKey` (Secure Enclave), `AppAttestor` + `AttestationReason`, `PushStore`,
  `PushRefreshClient`.
- `Mfa/`: push parsing, the signed response message, the pending-request store, `MfaResponseClient`.
- `SignOn/`: `DeviceAssertion`, `TokenClient`, `SignOnHandoff` + `TrustedConsumers`.
- `Totp/`: entries, generator, `otpauth://` parsing, `TotpVault`.
- `Security/`: `UserPresence`, PIN policy and store, `IdleLock`, `LocalWipe`.
- `Networking/`: the ephemeral HTTPClient session, native trust plus literal certificate-key floors and redirect refusal.
- `../Shared/` (compiled into the app and the extension): `Keychain` + `KeychainCodable`, `PushKeyStore`,
  `PushCrypto` (`PushKeys`, RFC 8291 `WebPush.decrypt`, `PushPayload`).
- `../KyAuthPush/`: the notification service extension (`org.kysecurity.authenticator.push`).
- `UI/`: SwiftUI screens.
- `PrivacyInfo.xcprivacy`: the App Store privacy manifest.

## Local Contracts

- KyAuth does not pin KyIdentity's certificate (owner, 2026-11-16, after a request-by-request
  audit; `docs/ASSURANCE-CASE.md`, Trust boundaries 1). MFA answers and push refreshes are
  device-signed and bound, so they hold without one. A new request that changes server state must
  carry a device-key signature over a domain-separated message binding origin and device; a reply
  field must never grant anything on its own. The sign-on `id_token` is bound to the consumer's
  key (`cnf`, sign-on token binding v1), so it is not a bearer. Only PIN pairing is trust
  on first use (Residual risk).
- Wire contracts with KyIdentity are byte-exact and covered by golden-vector tests:
  `kyidentity-push-v2` (MFA answers), `kyidentity-push-token-v2` with transport `fcm` (the relay
  transport, which also carries APNs; KyIdentity master since PR #87), RFC 7523 device assertions (raw
  `r||s`), pairing proof v1. Registration always sends `platform: "ios"`; an omitted platform is
  stored as Android.
- Pairing proof v1 (QR pairing; `Pairing/PairingProof.swift`, counterpart KyIdentity-server): the
  token never crosses the wire. K = HMAC-SHA256(key: token, `kyidentity-pair-key/1`), never
  SHA-256(token), which KyIdentity stores as the token hash. The body omits `pairingToken` and `pinCode`
  and names `userId` (a QR code without one is refused); header `KyIdentity-Pairing-Proof` is
  base64url, no padding, of HMAC-SHA256(K, `kyidentity-pair/1\n` + origin + `\n` + body) over the
  exact bytes sent, origin as for `kyidentity-push-v2`. A 2xx reply is read only if its header
  equals HMAC-SHA256(K, `kyidentity-pair-reply/1\n` + origin + `\n` + base64url(SHA-256(request
  body)) + `\n` + the exact response bytes), checked in constant time; else "The server's pairing
  reply could not be verified." and nothing is saved. App Attest `credential` is `pair1:` +
  hex(K). This build needs a KyIdentity with pairing proof v1: an older one refuses the body. PIN
  pairing sends what it always did (a 6-digit PIN would fall to an offline search of a MAC).
- Sealed pushes: every pairing makes a software P-256 key and 16-byte auth secret (`PushKeys`), stored
  before registration as one `AfterFirstUnlockThisDeviceOnly` item in access group
  `group.org.kysecurity.authenticator.push` (the only group the extension holds), and sends them as
  `pushP256dh`/`pushAuth` (base64url, no padding). KyIdentity then sends only `type` and `kyauth`, the
  RFC 8291 `aes128gcm` body of the challenge JSON. A refresh re-sends the keys: one without them clears
  them on the server. A pairing with keys refuses plaintext pushes; only a pairing made before keys
  existed reads plaintext. Unpair, re-pair and erase delete the keys. Vectors: `PushCryptoTests`.
- The extension rebuilds every alert from fixed text ("Sign-in request", "Confirm a sensitive action", or "New request" when it cannot read the purpose,
  "Open Krotri Auth to review.", from `Brand.name`), never payload text or the username. It opens the payload only to choose
  the title; the app opens it again in `handlePush`, so nothing the extension writes is trusted.
- App Attest grading: `docs/specs/2026-10-11-ios-app-attest.md`. Sign-on handoff:
  `docs/specs/2026-10-11-ios-signon-handoff.md`. Change either only together with its counterpart
  (KyIdentity-server, KyPost-for-Mac).
- Sign-on token binding: a handoff request may carry `cnf`, the consumer's per-attempt proof-key
  thumbprint (base64url SHA-256 of its SPKI DER, `^[A-Za-z0-9_-]{43}$`). Present but malformed
  (any non-string included) is refused like a bad origin, before any prompt. Valid, the assertion
  claims gain `"cnf": {"spki#S256": "<thumb>"}`; absent stays absent. KyIdentity copies it into the
  ID token and KyPost-Server requires proof of the key; KyAuth only checks the format.
- Names users see come from `Brand` (`Shared/Brand.swift`) and the `KY_BRAND_NAME`,
  `KY_LAUNCHER_LABEL` and `KY_IDENTITY_NAME` build settings (`Brand/Brand.xcconfig`, the
  project-level base configuration), both generated by `scripts/brand.py` from ky-ui's
  `Brand/brand-build.json`: never type a product name into a user-visible string, an Info.plist
  key or a listing field. The Home Screen shows the launcher label ("Auth"); the store and the
  app show the full name. Bundle IDs, the App Group, Keychain service and access groups,
  entitlements, `PRODUCT_NAME`, target and scheme names, the `kyauth://` scheme, wire strings
  (`KyIdentity-Pairing-Proof`, `kyidentity-push-v2`) and storage keys are identities and keep
  their Ky names.
- One app for Krotri and self-hosted servers (owner, 2026-12-22): a typed code goes to
  `KrotriService.identityServer` unless "Use my own server" is on; a QR code or link names its server.
  A `KR-` store-review code goes only to `KrotriService.reviewPairUrl`, which the form says before
  pairing; a malformed one, or one typed with "Use my own server" on, goes nowhere, and
  no other typed code reaches the review server; the reply must name the review origin.
- Several pairings, at most one per server origin (`PairingStore`, key `pairings`). Each owns its
  device key, push keys, pending request and registered token under `PairingItem.name(item, id)`; the
  first keeps the names of the single-pairing layout (id `default`), which migrates on first read.
  The device identifier differs per server. One left by an old unpair goes to the
  first server paired. A pairing, failed re-pair or unpair touches only its own
  server. A Keychain read error or a value that does not decode throws; it never reads as "no
  pairings", so a write cannot drop one. Settings then says so, and Erase all data is the way out.
  `Keychain.set` changes an item in place and adds only a missing one; never delete first. Launch
  removes keys whose pairing is in neither list, paired or pending (`PairingStore.removeOrphans`), only
  after reading both.
- A push is opened with one pairing's keys and parsed against that same pairing. One that fits two
  pairings (only an unsealed one can) is ignored. Requests are kept
  per pairing; another server's never replaces the card on screen unless its notification is tapped.
  A sign-on request uses the pairing whose server is its `issuer`, and only for the person it had when
  the request arrived (`AppModel.signOnAccount`).
- Release builds require HTTPS; debug builds also accept loopback HTTP.
- HTTPS retains the challenge’s normal SSL/hostname/time/anchor evaluation, then
  checks every evaluated certificate including its anchor: actual RSA at least
  2048 bits or prime EC at least 256 bits. Those types are an allowlist and
  `TransportPolicy.hasStrongKey` fails closed — an unreadable key, an absent key
  size or any other key type refuses the challenge. Never use rounded RSA block
  bytes, replace trust policies/roots, add an insecure override or follow a
  redirect to recover from refusal.
- Keep that decision per certificate so it stays testable without TLS: the
  platform can refuse a strong peer during the handshake, which is a native
  refusal and not an application verdict. Observed and scoped in
  `docs/native-tls-evidence.md`; never widen it into a claim about Apple TLS.
- `PrivacyInfo.xcprivacy` declares every required-reason API the app uses (now `UserDefaults`
  CA92.1, `systemUptime` 35F9.1, file timestamps C617.1) and no tracking. Collected data: Device ID
  and User ID, app functionality, linked to the user (they are part of signing in), because the
  developer-run APNs relay receives the push token (and keeps its hash) and, for a pairing without
  push keys only, KyIdentity's IDs in plaintext; sealed pushes carry none. Adding a use from another category, or for another reason,
  updates it in the same change, together with `Distribution/AppStore/app-privacy.md`.
- Device key: Secure Enclave P-256, `.privateKeyUsage` + `.userPresence`, replaced at every pairing
  (`AppModel.replacePairing`: the new keys stay beside the old until the new pairing is saved). A
  failure never removes the old pairing. Only a 4xx with KyIdentity's own `registration_failed` or
  `invalid_request`, never a 408 or 429, means nothing changed there. Every other failure after sending (`unconfirmed`:
  no answer, 5xx, a proxy's 4xx, an unverified reply, a reply not naming the code's account, a failed
  save) leaves a `PendingPairing` with its keys beside the old pairing. Unpairing saves the shorter list before it deletes keys. A software key exists only in the simulator.
- Lost registration answer (contract: ky-launch `docs/kyauth/2026-12-22-device-registration-retry.md`):
  no connection, a timeout or 502/503/504 sends the same bytes once more, at most 90 s after the first
  request on `ContinuousClock`; any other status is an answer. Any 4xx to the retry is unclear, because
  the first request may have paired the phone. The `PendingPairing` is saved before anything is sent.
- Which key the server holds is asked with the signed push-address request, newest key first
  (`AppModel.settlePairing`): before a sign-in answer or sign-on, and from Settings. After unlocking
  there is only a notice, never a prompt nobody asked for. Never delete a key on an unclear answer: only after the server accepted another key,
  after 401 `device_authentication_failed` on a pending pairing with no old one whose device ID the
  server itself named (`PendingPairing.serverNamedDevice`), or when the person
  removes it. A pairing without push keys is asked too; only a failed read is unclear. A first pairing learns its device ID only from a push sealed to its own keys that names
  the code's user. A check stops, changing nothing, while a
  pairing is being made or once any pairing differs from before its Face ID prompt (`PairingSnapshot`).
- While a pairing is being made, a sign-on waits for it (`checkPairingWhenFree`) until its consumer stops
  waiting or the person cancels, and checks again if a pairing began during its check. A push request is
  not answered then: the notice asks to finish pairing first.
- Refused under a device ID taken over from an older pairing, the new pairing stays: the server may
  hold it under another ID. The text says that the old one no longer works and the new one is not
  confirmed, never that the phone is not paired. Nothing is then signed for a waiting request
  (`PairingCheck.refused`).
- A pairing whose device key is gone (`DeviceKeyError.missing`; a failed read throws as itself) is
  skipped, and the others are asked. It stays until the person removes it or pairs again.
- `409 replayed_request` confirms the key but not the push address: `PushStore.requireReconnect` is
  written before the pairing is saved, and its failure leaves everything unclear.
- A sign-in request is answered only by the pairing with exactly the device ID it names
  (`MfaChallengeStore.load` deletes any other). Pairing and request are compared again after the Face ID
  wait, and the pairing once more before an ID token is handed over.
- One pairing per server, by design: a pairing that gets its 200 replaces everything the phone held for
  that server, also another person's. That person's device stays listed there until it is removed there.
  Before anything is sent for another person, `AppModel.confirmReplacing` asks; Cancel changes nothing.
- Every signature and every vault unlock takes exactly one Face ID / passcode check (one check covers
  all keys asked about in one `checkPairing`); the evaluated
  `LAContext` is passed to the Keychain or key and invalidated after use. Push MFA and sign-on never
  touch the vault key, so they work while locked.
- TOTP vault: AES-256-GCM file excluded from backup, key in a `.userPresence`,
  `WhenPasscodeSetThisDeviceOnly` Keychain item. No backup, export or sync, by decision. A device
  without a passcode cannot use KyAuth.
- New/imported/replaced and existing TOTP keys need 10 decoded bytes (80 bits); generation
  checks the same floor, including Codable-restored or mutable entries. Keys of 10-15 bytes work
  and their rows show a short-key warning: the issuer chooses the length (RFC 4226's 128 bits is
  on the issuer). Keep records below the floor and their exact secrets readable/editable/deletable;
  metadata edits may retain an unchanged secret. Never pad, replace or drop one silently. Rows
  below the floor explain issuer re-enrolment, hide countdowns and refuse copy/generation. No
  export or sync is added.
- Keychain items are this-device-only and never synced; a fresh install erases leftovers. Only an installation known to be
  new does (`LocalWipe.installation`): no marker, no vault file, and a preferences file that is absent or readable without
  the marker. iOS can start KyAuth before the phone's first unlock, when all of that looks missing. `AppDelegate.prepare`
  therefore waits for protected data before it clears, reads or registers for push; until then `AppModel.isReady` is
  false, nothing saved is read or written, and one push and one sign-on link wait in memory for `loadStored`. New startup
  work that reads or writes storage belongs in `prepare`.
- Only an absent vault file loads as empty; an empty or unreadable file is an error and saving
  stays disabled, so a write can never replace entries that failed to load.
- A vault file whose key is gone (the passcode was removed) is never given a new key: it unlocks
  with no codes, saving disabled and the reason shown, so Erase all data stays reachable.
- The Codes tab scanner (`ScannedCode`) adds `otpauth://` accounts and hands a KyIdentity pairing
  code to `PairingView(scanned:)`, which pairs only after a tap.
- The pairing form's contents (`AppModel.pairingDraft`, memory only) survive a lock, and the form
  reopens after unlock: pairing by link or by hand means leaving KyAuth. Pairing waits up to 15 s
  for an APNs token and fails with Apple Push's reason when it refuses. One pairing at a time
  (`AppModel.isPairing`); its spinner and error live in the model and the draft, so a lock does not
  lose them. Unpair and erase stop a pairing in flight before it saves anything; an expired code is
  refused before the current pairing is cleared.
- `otpauth://` defaults apply only to omitted parameters; an unsupported algorithm or a malformed
  or valueless `digits`/`period`/`algorithm` is refused.
- Secrets are typed only into secure fields (setup key, PINs), and third-party keyboards are
  refused app-wide.
- Whether the device may sign on is KyIdentity's decision at `/oauth/token`; KyAuth does not gate on
  the `canSignOn` saved at pairing, which goes stale when the devices page changes it. A successful
  sign-on records it as on, for Settings.
- One sign-on at a time: a request arriving during another is answered with a busy error, unless the
  one on screen is from the same consumer (which waits only for its newest nonce) or older than the
  consumer's 180 s wait: that one is answered "expired" without leaving KyAuth and the new one
  replaces it. Sign In on a request older than 180 s answers "expired" without signing.
  KyAuth does not switch to its consumer while a sign-in is on screen. A sign-on answer that cannot
  be written is kept in memory and retried (on activation and on the next sign-on link) until the
  consumer's 180 s wait ends; the request file is already consumed, so the answer is never dropped.
- Locking: immediate on background; foreground idle lock 1/5/15/30/60 minutes (default 5) on system
  uptime. Locking clears codes and the key. Copied codes are local-only and expire at the end of
  their period; leaving KyAuth keeps one so it can be pasted (as on Android), any other lock clears
  it. The app switcher and screen capture show a cover over the app and every sheet
  (`privacyCovered()` on each sheet's content). The lock screen prompts for Face ID on its own only
  at launch and on returning to KyAuth (`AppModel.autoUnlock`, only while active), never after Lock,
  the idle lock or the PIN screen's Cancel. Copy takes the code and its expiry from one clock reading.
- The request card is keyed by pairing and challenge ID, so a new request never inherits typed digits.
- Optional PIN after Face ID: delays 0/5/30/300 s on system uptime (a restart restarts the delay,
  never shortens it), the fifth failure erases all local data. A PIN whose verifier is gone with
  the passcode is turned off at unlock, not counted as failures; nor is a Keychain error reading
  it. A saved fifth failure whose erase did not finish is finished at the next PIN attempt.
- A device key whose enclave key is gone (passcode removed) signs nothing: `DeviceKeyError.missing`
  ("Pair KyAuth again").
- Push MFA: a push must name this device and account, carry `purpose` and an expiry at most 10
  minutes ahead; a payload `serverUrl` is ignored. The card shows the paired account's
  username, or its user ID, never a name from the push, and the server's full origin with any port. Approve needs the two digits typed from the
  browser: the phone never holds the answer, so match or decoy numbers in a payload are dropped
  and no choice of numbers is ever offered. A 2xx answer without a decision is an error.
- Demo mode ("Try Demo" on the lock screen, or "Explore the Demo" on an empty Codes tab; unpaired
  phones only) is for App Store review: fixed
  codes and a simulated request every 15 s with `.invalid` server, held in memory. With no browser,
  the card names the number to type as demo text, kept in `AppModel` and never in the request. It needs no Face
  ID, reads and writes no vault, Keychain, pairing or network; Settings hides PIN, auto-lock, pairing
  and erase. Any lock (background, idle, Lock, Exit demo) ends it.
- The lock screen prompts for Face ID on its own only when paired or a vault file exists; a fresh
  install waits for a tap, so Try Demo is reachable without a passcode prompt.
- `docs/ASSURANCE-CASE.md` argues that these contracts meet KyAuth's security requirements, with
  file paths as evidence. A change that moves a trust boundary or a cited path updates it in the
  same change. `docs/VERIFYING-RELEASES.md` says what a user can and cannot check of a store build.
- No Android features without an iOS counterpart: no UnifiedPush, no credential provider/passkeys
  (dropped by decision), no `AccountManager` (replaced by the handoff).

## Work Guidance

- Native iOS look: system `TabView` (Codes, Settings), forms and lists, text in system label
  colors, on the six theme pairs of a Krotri build (ky-ui 0.22.0 `pairsForBrand('krotri')`): Heather
  (default), Matter, Keystone, Forest, Damson, Nord. Each pair is `<Pair><Role>.colorset` (Background, Surface, Accent,
  OnAccent, Danger, Warning, Success and their `Soft` tints) with light and dark halves; Heather's
  accent is `AccentColor`. `scripts/theme-colorsets.py --write` generates them from values copied
  from ky-ui; change ky-ui first, never a color set by hand.
- Use `ThemedForm`/`ThemedList` instead of `Form`/`List`, `.themeBackground` behind other screens,
  `.themeSurface` for cards and `themedProminentButton()` for filled buttons. Colors come from
  `ThemeColor`, which reads `\.themePair`, set once on `RootView`.
- Type is Space Grotesk, the suite face (`UI/AppFont.swift`, `Resources/Fonts`, `UIAppFonts`, its
  OFL beside the TTFs): `AppFont.ui(textStyle, weight:)` for text, which follows Dynamic Type, set as
  the default on `RootView`; `AppFont.applyToUIKit()` covers navigation titles, bar buttons and tab
  labels. Codes and countdowns add `.monospacedDigit()`; the setup key and the license stay system
  monospaced. System alerts and confirmation dialogs keep the system face.
- Section headers and Settings rows are sentence case ("Exit demo", "Source code"); section
  headers use `.sectionHeaderStyle()` and footers `.sectionFooterStyle()`; field prompts use
  `.placeholderStyle()` (both ink at 60%, at least 4.5:1 on every half). Settings rows are ink
  (`SettingsRowLabel`): a chevron when they open a sheet or screen, `arrow.up.right` when they
  leave KyAuth. The accent marks only Exit demo; destructive rows stay system red.
- Tab icons name the outline symbol unless selected (`TabLabel`, template `UIImage`s: the iOS 26
  tab bar fills SF Symbols and ignores `symbolVariants`). The inactive Settings gear still draws
  solid on iOS 26, with `.tabItem` or `Tab`; the cause is not known.
- No `.pickerStyle(.navigationLink)`: its pushed list keeps the system background. Push a
  `ThemedForm` instead (`ThemePickerView`).
- Appearance setting (`UI/Theme.swift`, applied on the window by `UI/Appearance.swift`): the row
  "Light or dark" (System, default, follows iOS; Light; Dark), saved as `appearance`, and Theme,
  a pair, saved as `theme-pair` (ky-ui pair IDs). A saved `light`/`dark` with no pair, or
  a saved Busnes, becomes Heather with that appearance; any other pair that is not one of the six
  resets to Heather following the system. Android's other themes are not ported.
- States use `StatusLabel` (a word with its icon, in `.themeDanger`, `.themeWarning` or
  `.themeSuccess`), never color alone; a row that carries a state may use its `Soft` tint. Danger is
  ky-ui's crimson (vermilion on Damson), never the accent. Destructive buttons and system alerts keep system red.
- App icons are the Krotri mark on Heather: `Brand/icon.svg` is the only source and
  `swift scripts/render-icons.swift` writes the light, dark and tinted icons and `BrandIcon`.
- No third-party dependencies. Keep security checks fail-closed and add a focused test for
  non-trivial logic.

## Verification

```bash
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
  bash scripts/test-ios.sh DISPOSABLE_SIMULATOR_UUID
```

Not verifiable in the simulator: APNs delivery, Secure Enclave signing, App Attest, Face ID prompts,
the camera scanner, the sign-on round trip with KyPost, the notification service extension and its
shared Keychain group. Installed on an iPhone, and plaintext APNs delivery through the real relay
observed there (2026-10-13); encrypted pushes and the extension are not yet observed on hardware.

CI (`.github/workflows/tests.yml`) runs the complete simulator test suite on Xcode 26, signed ad hoc
so the Keychain tests run; `REQUIRE_KEYCHAIN=1` (set by `scripts/test-ios.sh`) fails a run without one.
Debug and Release inherit warnings-as-errors; CI is configured to build Release
for the app and extension (test targets compile in Debug). Coverage and Release
additions await native CI evidence. The fixture runner validates app line counts
and reports absent or unexercised extension code separately; see root Verification
for artifact status and the remaining strict-warning limitation.
The fixture runner needs Go 1.26.10 and a host mapping of
`127.0.0.1 kyauth-tls-test.invalid`; it imports only generated fixture anchors
into the selected disposable simulator. See `scripts/tls-fixtures/README.md`.
TLSKeyPolicyTests requires zero application bytes on refused weak/key/trust/
protocol cases; strong peer and directly trusted-peer controls must succeed. A
delegate-free URLSession runs the same strong-curve peers, so a native
negotiation failure is told apart from the application floor and recorded in
`docs/native-tls-evidence.md` with its run; neither is skipped or excused.
`ThemeColourTests` runs ky-ui's status colour gate (`scripts/check-status-colours.mjs`) on the
compiled color sets; without Xcode, `python3 -I scripts/theme-colorsets.py --check` runs it on the
JSON and checks every color set matches the script's table.
Without Xcode, `scripts/check-push-crypto-linux.sh` (Docker) runs `PushCryptoTests` and
`TotpTests` against swift-crypto with a persistent SwiftPM dependency cache. It does not
verify Apple CryptoKit, vault/Keychain integration or SwiftUI. The encrypted mixed-legacy
vault and model-boundary tests require the simulator.

App Store screenshots: `scripts/capture-screenshots.sh [iphone|ipad|duo|all]` drives the demo
through `KyAuthUITests/ScreenshotTests` (skipped unless `KYAUTH_SCREENSHOTS=1`) into
`Distribution/Screenshots/` (iPhone 6.3", iPad 13", iPhone Duo outer and inner; light and dark).
The Duo needs the iOS 27.1 simulator runtime and boots folded; its inner display is captured only
after unfolding it by hand in DeviceHub. `swift scripts/render-header.swift` then draws the App Store
product page header (3840 x 1646) and search artwork (3840 x 2560) into `Distribution/Promo/` from
those screenshots. Listing text, one file per App Store Connect field, is in
`Distribution/AppStore/en-US/` (including the privacy policy and support URLs); keep its claims true
to the app. App Review notes are `Distribution/AppStore/review_notes.txt`, the App Privacy answers
`Distribution/AppStore/app-privacy.md`.

## Child DOX Index

No child `AGENTS.md` files exist.
