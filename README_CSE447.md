# BloodCare — CSE447 Lab Project (Version 3.0.0)

A secure blood donation and emergency blood request management system built by reusing the existing Blood Management System application and extending it with the CSE447 security requirements.

## 1. CSE447 security design

### Asymmetric encryption only

The application uses two separately implemented asymmetric encryption algorithms:

- **RSA-OAEP-SHA256 (JavaScript BigInt):** user identity/profile fields such as names, email addresses, phone numbers, role and account flags.
- **ECC-ElGamal over secp256k1 (JavaScript BigInt):** blood groups, donor records, blood requests, hospital details, donation records and analytics metadata.

The RSA modular arithmetic, prime generation, OAEP encoding/decoding, ECC point arithmetic, message-to-point encoding and ElGamal operations are implemented in the `security/` directory. The implementation uses Node's SHA-256 hash primitive and cryptographically secure random bytes; it does not call a built-in encryption API.

**No symmetric encryption algorithm is used.** There are no AES, DES or ChaCha encryption operations. SHA-256, HMAC, PBKDF2 and secure random-number generation are cryptographic primitives, not symmetric encryption algorithms.

### Password protection

Passwords are salted and processed using the project's PBKDF2-HMAC-SHA256 implementation. Each password receives a random 16-byte salt and 210,000 iterations. HMAC construction is implemented in `security/integrity.js` using SHA-256 as the hash primitive. Legacy bcrypt hashes from the old project are verified and upgraded after a successful login.

### Two-step authentication

1. User submits email and password.
2. Server verifies the password hash.
3. Server creates a random, short-lived email OTP challenge.
4. The OTP is stored only as a keyed HMAC; the plaintext code is sent by email.
5. The challenge expires after five minutes and permits at most five attempts.
6. A successful OTP is atomically consumed before a session is created.

In local development only, if SMTP is not configured and `DEV_SHOW_OTP=true`, the OTP is shown on the login screen for demonstration. Production mode requires SMTP and never returns the OTP in the HTTP response.

### Key Management Module

- Generates an RSA root key and versioned operational RSA/ECC keys.
- Operational private-key bundles are wrapped using the RSA root public key.
- The RSA root private key is itself protected at rest using ECC-ElGamal encryption to a public key derived from `KEY_VAULT_PASSPHRASE` with PBKDF2.
- Private key material is kept in `.keys/`, outside MongoDB, with owner-only directory/file permissions where supported.
- Key-version, active-key and root-vault metadata are HMAC-protected.
- Every key access re-reads and verifies the on-disk MAC before using cached key material. A missing/invalid MAC, malformed key file, missing active pointer or missing root vault fails closed. The application never silently re-signs damaged key metadata.
- Rotation validates the active pointer and every retained key version before creating a new version, then re-encrypts all encrypted model records. Old versions are retained so records can still be read if a rotation is interrupted.

**Back up `.env` and `.keys/` together.** If `KEY_VAULT_PASSPHRASE` or the key vault is lost, encrypted data cannot be recovered. Do not commit either to GitHub.

### Database encryption and integrity

| Model | Encrypted fields |
|---|---|
| User | Name, email, blood group, phone, location, role, account flags, status, login timestamp and counters |
| Donor | Name, blood group, location, phone, availability, status, last donation date and coordinates |
| BloodRequest | Blood group, quantity, hospital, location, urgency, description, status and required-by date |
| DonationRecord | Donation date, units, location and notes |
| Analytics | Event metadata and IP address |

Passwords are stored as salted PBKDF2 hashes, not reversible ciphertext. Foreign-key references, event types and selected workflow metadata remain queryable but are covered by HMAC integrity protection; operational creation/update timestamps are not encrypted. Session and OTP metadata also have HMAC protection. Keyed blind indexes are used where exact-match lookup is needed (for example email, blood group and status); they do not store the original values.

Each encrypted document has a versioned HMAC-SHA256 integrity tag. Integrity format 2 signs both field values and field-presence markers, so deletion of an optional encrypted field is also detected. A missing tag, invalid tag, plaintext value in an encrypted field, unsupported algorithm or missing required encrypted field is rejected when the document is loaded. Format-1 records from Version 2 are authenticated using their old signature and can be explicitly upgraded by the migration command. The MAC is assigned in the Mongoose save hook (so it is generated before persistence); it is not marked as a pre-validation required field, but every loaded record is checked for a valid MAC. Direct query update operations are blocked for encrypted models; routes must load a document, modify it and call `save()` so encryption and HMAC hooks run.

Session and OTP challenge documents are also authenticated immediately when loaded. Their pre-validation hooks create/update their MACs only after the existing record has passed its load-time verification.

### RBAC and sessions

- Admin: manage users, approve donors, manage requests, view analytics/security events, revoke sessions and rotate keys.
- Donor: manage own donor profile, availability and donation records.
- Recipient: manage own profile, search donors and create/manage own blood requests.
- Sessions are created only after OTP verification.
- The authentication JWT is stored in an HttpOnly, SameSite=Strict cookie; it is not returned to JavaScript or stored in browser storage. The browser does not store an authentication token or user profile in `localStorage` or `sessionStorage`; authenticated requests rely on the HttpOnly cookie.
- The database stores a hash of the session identifier plus an HMAC over immutable session metadata.
- Sessions expire after two hours and can be revoked on logout, password change or admin action.
- Authentication ignores Authorization/Bearer headers and accepts only the HttpOnly cookie.

## 2. Setup (Windows / macOS / Linux)

Requirements:
- Node.js 20 or newer
- MongoDB running locally or a MongoDB connection URI
- npm

From the project root for a **new installation**:

```bash
npm run setup
npm install
```

For an **existing Version 2 installation**, do not generate new secrets: first copy the original `.env` and `.keys/` into the Version 3 project root, then run `npm install`. Skip `npm run setup` and `npm run create-admin`; keep using the existing administrator account. Follow Section 3 for the backup-first integrity migration.

`npm run setup` creates a private `.env` with independent random secrets and a long key-vault passphrase. It does not overwrite an existing `.env`.

Edit `.env`:
- Set `ADMIN_EMAIL` and `ADMIN_PASSWORD` (at least 12 characters).
- Keep `NODE_ENV=development` for local testing.
- Leave `DEV_SHOW_OTP=true` for local OTP demonstration if SMTP is not configured.
- Configure SMTP if you want real OTP emails.
- Keep `.env` out of Git.

Start MongoDB, then create the administrator:

```bash
npm run create-admin
```

Start the application:

```bash
npm start
```

Open:

```text
http://localhost:1320
```

## 3. Existing database migration

If you are using an existing Version 2 BloodCare database, back up MongoDB, `.env` and `.keys` together before migrating. This command verifies existing Version 2 HMACs and upgrades encrypted documents to integrity format 2 (including field-presence markers):

```bash
npm run migrate:encrypted -- --confirm
```

If you are migrating the original plaintext Blood Management System database, use the additional explicit flag after taking the same backups:

```bash
npm run migrate:encrypted -- --confirm --allow-legacy-plaintext
```

Do not run either command against a database without a backup. Migration mode does not repair an already-encrypted record whose HMAC is missing; such records fail closed. Plaintext compatibility is enabled only for the one-time process when the explicit legacy flag is supplied. The normal application never accepts plaintext legacy records.

If you are starting with a new empty database, skip the migration. After migration or after creating sample records, run `npm run verify:storage`; it requires integrity format 2.

## 4. Version 3 security and integration corrections

Version 3 closes the two remaining Version 2 defects and adds further regression fixes:

- Active key pointers, key-version files and the root vault require a valid HMAC on every access. Missing or invalid tags are rejected; the application does not silently regenerate integrity tags.
- Cached operational keys are used only after the corresponding on-disk key-version MAC and root-vault MAC have been verified.
- Key rotation first verifies the active pointer and every retained key version. It refuses to rotate if metadata is missing, damaged or unsigned.
- Recipient status changes are restricted to cancelling their own Pending requests.
- Administrator request transitions are explicit: Pending -> Approved or Cancelled; Approved -> Fulfilled or Cancelled; Fulfilled and Cancelled are terminal.
- Both `PATCH /:id/status` and `PUT /:id/status` use the same transition policy. The compatibility `PATCH /:id` status-only form uses that same policy; status cannot be mixed into a request-details edit.
- Request content can be edited only while Pending; request owners cannot modify another user's request.
- Session and OTP challenge HMACs are checked immediately when documents are loaded, before application code can modify/re-sign them.
- Encrypted-document integrity format 2 signs field presence as well as values, detecting deletion of optional encrypted fields. Existing Version 2 records are upgraded through the explicit backup-first migration command.
- Mongoose encrypted-document HMACs are generated in the save hook without a pre-validation `required` failure; missing HMACs are still rejected on load.
- Profile editing includes blood group, validates input lengths, synchronizes the donor record and refreshes donor coordinates if location changes.
- Donor profile partial updates preserve existing coordinates and last-donation dates when those fields are not supplied.
- Donor registration derives the availability boolean from the selected availability status.
- Recording a donation updates the donor's last donation date and marks availability as `Donated Recently` / unavailable; invalid future donation dates are rejected.
- Frontend requests use the HttpOnly cookie; no bearer token is stored in browser storage or sent in an Authorization header.
- User-controlled text in the relevant pages is escaped before rendering.

### Request status transition policy

| Actor | Current status | Allowed next status |
|---|---|---|
| Recipient who owns request | Pending | Cancelled only |
| Recipient who owns request | Approved / Fulfilled / Cancelled | No change |
| Administrator | Pending | Approved or Cancelled |
| Administrator | Approved | Fulfilled or Cancelled |
| Administrator | Fulfilled / Cancelled | No change |
| Donor / unrelated user | Any | No change |

### Strict key-file integrity

If `.keys/active.json`, a `key-v*.json` file or `.keys/root-vault.json` has a missing or invalid MAC, stop the application and restore a trusted matching `.keys` backup together with its original `.env`. Do not delete the MAC, edit the JSON manually, rerun setup, or generate replacement keys over an encrypted database. Version 3 deliberately refuses to auto-repair unsigned metadata because doing so would hide tampering.

## 5. Tests

Run:

```bash
npm test
npm run verify:storage
```

The test suite checks:
- RSA-OAEP encryption/decryption and invalid-ciphertext rejection.
- ECC-ElGamal encryption/decryption, point validation and invalid-ciphertext rejection.
- PBKDF2-HMAC-SHA256 against a Node reference test vector.
- HMAC integrity and tamper detection.
- Fail-closed encrypted-schema behavior.
- Root key encryption at rest, private-key wrapping, file permissions, wrong-passphrase rejection, vault tamper detection and key rotation.
- A source audit for symmetric encryption APIs, browser token storage, bearer authorization headers and cookie-only authentication.
- Missing/invalid MAC rejection for active-key, key-version and root-vault metadata, including checks when key material is cached.
- Request status transition policy tests for owner isolation, recipient cancellation, admin approval/fulfilment and terminal statuses.
- Session/OTP load-time integrity checks, Mongoose encrypted-document save-hook configuration, request editing, donor availability consistency, profile synchronization and donation status synchronization.

`npm run verify:storage` checks raw MongoDB documents, triggers HMAC verification on retrieval, and inspects key-vault metadata. These checks do not replace SMTP and browser end-to-end testing.

## 6. Manual end-to-end test checklist

1. Register a donor account.
2. Register a recipient account.
3. Log in with the correct password and complete OTP verification.
4. Confirm an incorrect OTP is rejected and an expired/reused OTP cannot create a session.
5. Open the profile page, update profile fields and verify the donor record is synchronized.
6. Register as a donor, then test availability changes.
7. Log in as recipient and search by blood group/location.
8. Create an emergency blood request, edit a pending request, and cancel a pending request. Recipients cannot mark requests fulfilled; the administrator marks an approved request fulfilled.
9. Log in as admin and approve a donor.
10. Create a donation record and check donation history.
11. Open the security dashboard, inspect key status and active sessions.
12. Rotate keys and confirm existing records remain readable.
13. Log out and verify protected API endpoints return 401.
14. Try cancelling an Approved or Fulfilled request as the recipient; the API must reject it.
15. Try marking a Pending request Fulfilled as administrator; the API must reject it until it is Approved.
16. Run `npm run verify:storage` and inspect MongoDB documents: configured sensitive fields should be encrypted packets, passwords should be PBKDF2 hashes (legacy bcrypt is upgraded on successful login), and integrityMac should be present.

## 7. Important limitations

This is an educational cryptography project, not a production medical-data platform. The custom RSA/ECC implementations are not independently audited, and the ECC message encoding is a lab demonstration. On Windows, Node's chmod calls are best-effort; use NTFS folder permissions to restrict `.keys` to the Windows account that runs BloodCare and the required system administrators. Do not store real patient or donor data in a public deployment. Production use would require reviewed cryptographic libraries, external KMS/HSM, distributed rate limiting, security review and privacy/legal controls.
