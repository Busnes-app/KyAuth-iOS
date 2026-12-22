## User Preferences

- Deployment goal: an end-user stack installer guides requirements and connections to every target server, installs the selected suite software, and builds its initial configuration. The installer is `KyQuickStart`, a Go binary run from the operator workstation: bring-your-own Docker hosts over SSH with Kubernetes optional; it never installs Docker or Kubernetes (see `KyQuickStart/docs/superpowers/specs/2026-10-06-installer-architecture-design.md`). When designing suite installation, read `SINGLE_PROMPT_STACK_RESEARCH.md` for the assessed gaps and proposed sequence; recommendations there are not selected implementation contracts.

- Installer product selection: list available products with a short purpose and an explicit install/skip choice for each. Explain required dependencies and validate the selected combination before deployment; show every required component in the installation plan. Save selections for resume and configure and verify the selected products. Skipping an already installed product does not authorize uninstalling it or deleting its data.

- Installer ownership and handover: let the installation owner choose a dedicated KyIdentity administrator login and give that identity verified administrator access across every installed product. Provision a separate everyday identity for ordinary suite use. Fix inconsistent acceptance of KyIdentity administrators across products; successful SSO alone is insufficient. Provide a printable record of installed product URLs and administrator logins/credentials for the owner to save securely. Administrator access does not change product-specific content confidentiality or recovery-custody contracts. The grant mechanism remains unselected.

- Administrator separation: application administrator identities are dedicated to administration and recovery; everyday identities have no application administrator grants. Enforce this separation in identity assignments and product authorization, including API access, rather than relying on labels or operator discipline. Dedicated administrator identities cannot use ordinary mail, calendar, chat, personal drive, notes or vault workflows. Administrative management of those services remains available within the product's confidentiality contract. Existing mixed-use accounts require a migration that preserves their content and verified owner access.

- Suite components must be open source, including required editor and collaboration features; proprietary editions and required proprietary extensions are excluded.

- Document management must integrate with centralized suite user management through a single administrative interface. Evaluate account lifecycle, groups, document access and offboarding; SSO alone does not satisfy this requirement. SCIM is a possible integration mechanism, not a selected implementation contract.

- Document architecture placement: Euro-Office runs in Kubernetes; the NAS hosts the document-management/storage container and persistent document data. Connect them through authenticated HTTPS file-transfer and save endpoints.

- The installation owner must administer KyDrive through their KyIdentity account. Explicit application administrator grants are separate from directory provisioning; an undisclosed local recovery login is not sufficient owner access.

- KyDrive provides both a private personal workspace per account and group-owned shared workspaces. Put workspace destinations directly in the main sidebar. Users can create blank documents, spreadsheets and presentations in the selected workspace and open them in Euro-Office.

- The NAS service is a general drive backend for suite applications, with Euro-Office as its first integration. Shared files belong to organization workspaces and survive employee offboarding. Applications use authenticated service APIs for file access. Initial scope: upload/download, folders, group-owned workspaces, permissions, versions, trash and quotas. Support the same API/data model on NAS storage or a Kubernetes persistent volume; desktop sync, WebDAV, SMB access and advanced search are deferred.

- Internal infrastructure, including NAS and Kubernetes hosts, is x86-64. Target `linux/amd64` for the initial document-stack containers.

- For drive implementation or deployment work, read `DRIVE_IMPLEMENTATION_PLAN.md` for the agreed scope, proposed phases and acceptance gates; unresolved implementation choices remain proposals.

- KyDrive people and groups are managed in KyIdentity; group permissions belong to KyDrive. Initial development is build-and-test local: NAS target: the pilot's Unraid host / KyYard `hluswcdata01`; recovery target: the pilot's KyRecovery instance (pilot hostnames are kept out of the repositories). The user authorized the live deployment pilot on 2026-10-04. Internal HTTPS origins are the pilot's `kydrive` and `office` hosts; `office` replaces the proposed euro-office hostname. Independent bulk backups were deferred for the KyDrive pilot; the suite installer's bulk path is restic to an append-only rest-server beside KyRecovery, off the NAS; restores run on the operator workstation and nothing decrypts inside KyRecovery (`KyQuickStart` catalog spec). NAS-local backup copies must not be described as independent. Preserve existing suite services and credentials; verify each pilot gate before declaring readiness.

- Nextcloud is excluded from document management and file storage. ONLYOFFICE products are excluded for geopolitical reasons. Evaluate Euro-Office's independent governance, build and release chain rather than rejecting it solely for inherited code; it is selected for the KyDrive local integration; production release requires source/build provenance verification. CryptPad's ONLYOFFICE-derived browser editors must remain explicit in comparisons.

- KyPasswords is replaced by Vaultwarden (decided 2026-10-06). Installer password selection is Vaultwarden only (confirmed 2026-10-09); exclude the older KeePass-based KyVault from new installs and adapters. Existing KyVault installations and data stay untouched. KyAuth does not become a Bitwarden client and becomes authenticator-only (TOTP, Push MFA, KyIdentity sign-on and passkey); Android users use the official Bitwarden app against Vaultwarden for passwords and passkeys. See `kyauth-android/docs/superpowers/specs/2026-10-06-vaultwarden-replaces-kypasswords.md`.

- Third-party apps installed with the suite must pass the admission rules in `KyQuickStart/docs/superpowers/specs/2026-10-06-third-party-catalog-design.md` (approved 2026-10-06): open source with SSO in the free edition, native OIDC against KyIdentity, admin from a claim or an unattended grant, and an offboarding path. No auth-proxy gate is built. Monitoring stays with kyPulse; forms, video calls and video streaming are out of scope.

- KyNotes is retained: no off-the-shelf OneNote replacement passes the admission rules. It gains OneNote-style notebooks (notebooks, sections and pages, freeform canvas pages, ink) as its own sub-project.

- Product branding uses the Busnes.app-site Systems stamp icon masters and platform-sized local exports. Busnes Light/Dark reached web and `kypost-android`, whose default is now Busnes Light; the remaining native clients keep their existing defaults until their own pass.

- Web themes default to the Busnes.app cream/light and charcoal/dark palettes with orange accents, following the OS until a browser-local choice is saved. Preserve existing named themes and saved choices.

- KyAuth iOS (decided 2026-10-11): native iOS look (system tabs, Busnes orange accent by default; Appearance offers the six suite pairs of ky-ui 0.11.0 with System, Light or Dark (2026-10-31, replacing the 2026-10-12 Busnes-only choice), not the Android theme list), iPhone/iPad only, APNs as in KyPost-for-Mac's iOS target, no UnifiedPush, no passkey provider, AES-GCM vault instead of KDBX, the Android PIN wipe ladder kept. KyIdentity grades iOS pairings with App Attest (level `appattest`), and suite apps sign in through KyAuth by an App Group handoff instead of `AccountManager`; KyPost-for-Mac's iOS target is the first consumer. Contracts: `docs/specs/`.

- Every Krotri-branded app uses Krotri's Heather theme by default and the Krotri icon family, on every platform (owner, 2026-12-22). This replaces the Busnes orange default and the Systems stamp icons in the notes above.

- KyAuth iOS is one Krotri-branded app for Krotri Account and self-hosted servers, not separate apps as on Android (decided 2026-12-22).

When the user requests a durable behavior change, record it here or in the relevant child AGENTS.md
