## Verification

- `.github/workflows/tests.yml` configures the complete simulator suite and a
  Release app/extension build on pushes and pull requests to `master`; CodeQL
  separately builds/scans those products (arm64 simulator slice) and inherits
  warnings-as-errors, and scans the Go TLS fixtures and workflows. Newer pushes
  cancel superseded pull-request runs, never `master` runs.
  Test targets compile in Debug during the suite. Product checks live in
  `KyAuth/AGENTS.md`. Coverage and Release additions await native CI evidence.
- Debug and Release set `SWIFT_TREAT_WARNINGS_AS_ERRORS = YES`. Fix valid
  warnings or document false positives in the source; keep target settings
  inherited. Swift 5 language mode does not enable complete concurrency
  diagnostics, so this alone does not establish OpenSSF `warnings_strict`.
- `scripts/test-ios.sh` retains validated app line counts in `coverage.json`
  beside the xcresult after successful tests, stats and coverage export.
  Usable reports from failed tests or incomplete runs have explicitly named
  coverage artifacts; invalid or failed exports are removed. Evidence-export
  failures fail the job even when native tests pass.
  The extension is reported as absent, unexercised or with its own line counts.
  Shared sources compile into both products, so their counts are not additive.
  Line counts alone do not prove branch, input or functionality coverage. Record
  dated coverage assessments with source run and commit in
  `docs/ASSURANCE-CASE.md` before using them in badge answers.
- Native TLS tests run through `scripts/test-ios.sh DISPOSABLE_SIMULATOR_UUID`:
  the standard-library fixture server, a reserved loopback hostname and generated anchors
  imported only into that simulator qualify the real HTTPClient’s native trust,
  literal all-chain key floor, protocol behavior and redirect refusal. Generated keys/results stay
  in ignored `.tls-fixtures/`; the CA private key is never stored. CI retains
  only each results directory, including its xcresult and public fixture
  counters and the xcresult summary with assertion/native-error diagnostics;
  enable hidden-file upload because the parent directory is hidden. Ordinary
  URLSession strong-curve controls distinguish platform negotiation from the
  application key policy without replacing normal trust.
- CI artifacts expire, so every TLS measurement an assurance answer relies on is
  copied into `docs/native-tls-evidence.md` with its source run link, commit and
  simulator/OS build. A platform refusal is recorded there and scoped to what was
  tested; it never becomes a general claim about Apple TLS, and the fixture and
  its host calibration stay in the suite.

- The `brand` job in `tests.yml` runs `python3 -I scripts/brand.py --check`: the
  generated `Brand/Brand.xcconfig`, `Shared/Brand.swift` and App Store `name.txt` must match
  the vendored ky-ui `Brand/brand-build.json`. `KyAuthTests/BrandTests` checks the built app's
  Info.plist names and `Brand` against the same file.

- `.github/workflows/fuzz.yml` runs `Fuzz/`, a Linux-only SwiftPM libFuzzer
  harness for `ScannedCode.parse` (QR setup and pairing codes), for 60 s on
  pushes and pull requests to `master`, in a digest-pinned `swift` image (Xcode
  ships no libFuzzer for Swift). It compiles `QrPairing.swift`,
  `PairingEndpoint.swift`, `TotpEntry.swift` and `Shared/Brand.swift` through symlinks, so those
  files must stay buildable with Foundation and CryptoKit only; on Linux the
  package's `CryptoKit` module re-exports swift-crypto, pinned in
  `Fuzz/Package.resolved`. Release configuration, so HTTPS only. Locally, in
  that image, in `Fuzz/`: `swift build -c release --product FuzzScannedCode
  -Xswiftc -sanitize=fuzzer,address -Xswiftc -parse-as-library`, then
  `.build/release/FuzzScannedCode <scratch-dir> Corpus/ScannedCode`. A crashing
  input stays in `Fuzz/Corpus/ScannedCode` as a seed with its fix.

- `.github/workflows/release.yml` uploads to App Store Connect on a `v*` tag, behind the
  `release` environment (setup and secrets in its header). It uploads the project's own
  `CURRENT_PROJECT_VERSION`, never a computed one. `scripts/verify-version.sh [tag]` fails on
  version or build-number drift between configurations and on a tag that is not
  `v<MARKETING_VERSION>`; `scripts/verify-archive.sh` (macOS) refuses an archive whose app or
  extensions carry other numbers or another signing team than `DEVELOPMENT_TEAM`, which must
  equal the `teamID` in `Distribution/ExportOptions-iOS.plist`.

- Scorecard (`.github/workflows/scorecard.yml`) publishes public supply-chain security results on default-branch pushes, weekly and after branch-protection changes. Keep publishing restricted to the default branch, action pins immutable, checkout credentials disabled and OIDC/code-scanning writes scoped to the analysis job. README’s live Scorecard badge needs a successful published run.
