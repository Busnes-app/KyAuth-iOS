## KyRecovery integration

Every product in the suite backs up to `kyrecovery-server`, a blind store: it keeps sealed
`kycap/3` containers it cannot open, pins the suite recovery public key, and hands that key
to each product at pairing. The wire contract lives in
`kyrecovery-server/zero_code_pairing_handoff_spec.md` (v2.0.0). Older copies of that file in
product repos describe a retired plaintext push; delete them, do not implement against them.
The product-side implementation is moving into `ky-primitives/recoveryclient` (decision 14,
2026-09-04): client, key pin, sealed pairing record, local copies, schedule, unified run,
drill runner, decrypt-guard test helper. It landed as ky-primitives v0.5.0; `kysignon-server/internal/backup` is the reference
adapter (payload, drill checks, store/key/config glue over the lib). Do not copy lib code. Products keep config wiring, what to seal,
handlers, UI and docs.

### Sequence

1. **Ceremony, once per suite.** A kyrecovery admin opens `/admin/ceremony`, picks k of n,
   prints the n custodian cards, and the page posts only the public key. Until this has run,
   every pairing claim is refused with 409 and the code is not consumed.
2. **Pairing code.** A kyrecovery admin runs `POST /api/pairing/generate` (dashboard) or
   `kyrecovery pair generate --service <name>` and passes the six-digit code to the product
   admin out of band. TTL 15 minutes, 60 at most, single use.
3. **Claim.** The product posts `{pairing_code, service_name, app_name}` to
   `POST /api/pairing/claim` and receives `api_token`, `recovery_public_key` (standard
   base64, 1216 bytes), `threshold` and `total_shares`. Send `service_name` explicitly. The
   value sent is what kyrecovery pins for that token and checks every deposit against;
   omitting it pins `generic` and every later deposit is refused with 403.
4. **Pin.** Persist the token, the public key and the topology write-once. A second pairing
   to a different key must fail, not overwrite. `recoverykey.ParsePublicKey` on the decoded
   key gives the value `capsule.Seal` takes. A claim response without a key is a failed
   pairing.
5. **Seal.** `capsule.Seal(serviceName, appVersion, files, deps, recipe, threshold,
   totalShares, publicKey)` from `ky-primitives/capsule`. `serviceName` must equal the
   claimed `service_name` byte for byte and match `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`. Files
   must be non-empty; per-file, expanded and container caps are the library's exported
   constants. Include every secret a restore needs, such as the database encryption key:
   only k custodians together can open the container, which is what the key is for.
6. **Deposit.** `POST /api/backup/deposit` with `Authorization: Bearer <api_token>` and
   `Content-Type: application/octet-stream`, body the container. 201 returns
   `{capsule_id, digest, size_bytes, deposited_at}`; 200 is an idempotent re-send of the same
   bytes and also success. Compare `digest` with your own SHA-256 of the container before
   treating the deposit as durable, and keep the receipt: a restore compares `capsule_id`
   and `created_at` against kyrecovery's record, which is where freshness comes from. Budget:
   60 deposits per token per 15 minutes, 4 in flight server-wide, 384 MiB per container.
   Retry 429 and 503 with backoff.
7. **Schedule it, and let the admin set it.** Backups run on a timer, not only when an
   operator clicks. The interval is an admin setting in the product's own UI (off, or at
   least 15 minutes), with the product's env var as the default; the loop polls the setting
   so a change needs no restart. Count the next run from the last attempt, successful or
   not, so a dead destination is retried once per interval, not every tick. Show the next
   run time and the last result on the screen.
7b. **Somewhere to go without kyrecovery.** A product must also accept the suite public key
   pasted by hand (the ceremony page shows it; k-of-n typed beside it), write-once like
   pairing, and must offer a local backup directory (`<PRODUCT>_BACKUP_DIR`, keep newest N)
   so an instance with no kyrecovery still has backups. One `RunBackup` seals once and
   delivers to every configured destination. A pinned key with no destination is a
   precondition failure the screen explains, not a silent no-op. `kysignon-server`
   `internal/backup` (`schedule.go`, `local.go`, `RunBackup`) is the reference.
8. **Restore is the product's.** Download the `.kycap` with a kyrecovery operator session,
   run the product's `restore` command, and type k custodian shares from their cards on
   stdin. Never accept shares in argv. Check the unverified manifest's service name before
   combining shares. `capsule.Open` proves integrity and binding to the pinned key.

### Invariants

- Unpairing is two steps by two admins. The product offers an Unpair action (step-up,
  audited) that deletes its URL and sealed token and nothing else: the key pin stays, so a
  later pairing is accepted only to the same key; receipts and the local directory stay.
  The kyrecovery admin revokes the product's token in the dashboard (`POST
  /api/pairing/revoke`); the product token cannot reach that route. Each side's UI names
  the other step.

- The product token reaches exactly one route, `/api/backup/deposit`. It cannot list,
  download or verify capsules.
- No product ever holds the recovery private key, a seed or a share. Restore drills seal to
  a throwaway key generated and discarded inside the drill.
- kyrecovery URLs must be HTTPS; the client refuses redirects and, by default, private,
  loopback and link-local targets. TLS is not for the capsule: it protects the public key
  that arrives at pairing (trust on first use), the token and the receipts. A product must
  offer an explicit opt-in (`<PRODUCT>_BACKUP_ALLOW_PRIVATE_RECOVERY`, off by default,
  recorded on the pairing audit row) for a kyrecovery on the operator's own network behind
  a TLS proxy; loopback stays refused and HTTP is never accepted. Docs must tell the
  operator to pin the key by hand or compare fingerprints, which defeats a swapped key
  regardless of the wire. Compose files expose a `<PRODUCT>_DNS` so a container can resolve
  names that exist only on the LAN.
- Audit every pairing and deposit locally, success and failure, with the key ID or capsule
  ID and digest. Never log the token.

### Per-product status

`kysignon-server` is the reference. `ky_server_base` #22 includes the recoveryclient
adapter, pin by hand, sealed local copies, UI schedule, unpair, DNS override and restore
runbook. Check each product's current code and shared handoff before porting; older status
snapshots are not implementation blockers. Products wire `ky-primitives/recoveryclient`
and retain their own identity, sealer label and collection adapters.
