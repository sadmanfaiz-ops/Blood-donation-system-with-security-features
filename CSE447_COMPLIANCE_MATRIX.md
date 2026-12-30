# CSE447 Requirement-to-Code Compliance Matrix — Version 3.0.0

This matrix maps the uploaded CSE447 lab guideline to the current implementation. "Implemented in source" is not the same as "proven in a live deployment"; the manual checks below must still be run against MongoDB, SMTP and a browser.

| Guideline requirement | Implementation location | Verification |
|---|---|---|
| Login and registration | `routes/authRoutes.js`, `frontend/login.html`, `frontend/signup.html` | Registration/login flow |
| Encrypt user information before storage | `models/User.js`, `security/encryptedSchema.js`, `security/cryptoService.js` | Inspect MongoDB user documents |
| Salted password hashing | `security/password.js`, `models/User.js` | PBKDF2 reference test and login |
| Two-step authentication | `models/OtpChallenge.js`, `routes/authRoutes.js`, `utils/notifications.js` | Email OTP, expiry, replay and attempt-limit test |
| Key generation, distribution, storage and rotation | `security/keyManager.js`, `routes/securityRoutes.js` | Key-vault unit tests and admin rotation |
| Create/view/edit posts and profiles | `routes/requestRoutes.js`, `routes/authRoutes.js`, `frontend/requests.html`, `frontend/profile.html` | Browser workflow; v2 includes pending-request edit form |
| Critical database fields encrypted | User, Donor, BloodRequest, DonationRecord and Analytics models | Inspect raw MongoDB documents |
| MAC/HMAC integrity verification | `security/integrity.js`, `security/encryptedSchema.js` | Missing-tag, tamper and plaintext rejection tests |
| Asymmetric encryption only | `security/rsa.js`, `security/eccElGamal.js` | Source audit for symmetric encryption APIs |
| At least two asymmetric algorithms | RSA for user identity/account data; ECC-ElGamal for donor/request/donation data | RSA and ECC round-trip tests |
| RBAC | `middleware/auth.js`, route-level `requireRole` | Test admin/donor/recipient access separately; frontend sends only HttpOnly cookies |
| Secure session management | `middleware/auth.js`, `models/Session.js`, `routes/authRoutes.js`, cookie-based frontend | HttpOnly cookie, expiry, logout and revocation tests |
| Algorithms implemented from scratch | `security/rsa.js`, `security/eccElGamal.js`, `security/math.js` | Source review and unit tests |

## Sensitive field allocation

- RSA: user name, email, phone, location, role, account flags, account status and account counters.
- ECC-ElGamal: user blood group, donor record fields, emergency blood request content, donation details and analytics metadata.
- Password: PBKDF2-HMAC-SHA256 salted hash; it is not reversibly encrypted.
- Key material: operational private bundles wrapped by RSA; RSA root private key wrapped by ECC-ElGamal using a PBKDF2-derived vault key. Key files remain outside MongoDB.
- Query support: HMAC blind indexes are used for exact-match fields such as email, blood group and status. These indexes reveal equality but not the original value.
- Integrity: HMAC covers encrypted packets, blind indexes and important relational/workflow metadata.

## Explicit verification boundary

Unit/source tests do not prove SMTP delivery, MongoDB raw-storage behavior, frontend compatibility, or every RBAC path. Complete the manual end-to-end checklist in `README_CSE447.md` before submitting.

## Regression corrections carried forward in Version 3

- `frontend/requests.html` now provides Edit and Cancel actions for Pending recipient requests; request text is escaped before rendering.
- `routes/requestRoutes.js` restricts recipient edits/cancellations to their own Pending requests. Recipient actions cannot set Fulfilled.
- `frontend/donors.html` sends `Donated Recently`, matching the API enum.
- `routes/donorRoutes.js` keeps the availability boolean synchronized with the status value.
- `frontend/admin.html` rejects donors with the `Rejected` status and lets administrators mark approved requests as Fulfilled.
- Protected frontend pages no longer use browser-stored tokens or Bearer Authorization headers; requests use the HttpOnly cookie.
- `frontend/test.html` is now a cookie-based API diagnostic page.
- `tests/source-audit.test.js` includes regression assertions for these corrections.

## Verification boundary

`npm test` and JavaScript syntax checks pass in the packaging environment. A live MongoDB/SMTP/browser end-to-end test must still be performed on the user's computer before submission.


## Version 3.0.0 verification additions

- Key metadata is fail-closed: active pointer, key-version and root-vault files must have valid HMACs. No automatic re-signing is performed.
- The operational-key cache is consulted only after the corresponding key-version and root-vault files are re-read and authenticated.
- Key rotation validates all retained key versions before generating a new active key.
- Request status changes use `security/requestPolicy.js`; both HTTP status routes and the compatibility PATCH route share the same rules.
- Request statuses follow a terminal transition model: Pending -> Approved/Cancelled; Approved -> Fulfilled/Cancelled; Fulfilled and Cancelled cannot transition.
- Session and OTP challenge records are HMAC-verified by Mongoose post-init hooks as soon as they are loaded.
- Encrypted-model integrity MAC is assigned by the save hook and checked on every document load.
- Profile blood group is editable; donor profile and donor coordinates synchronize with user profile updates.
- Donor availability and donation-history updates are consistent.

## Data-storage interpretation

The guideline's listed sensitive content fields are encrypted with RSA or ECC-ElGamal. Opaque relationship identifiers, timestamps, event types and selected query metadata remain available for database relationships/analytics and are covered by HMAC where specified. Searchable equality values use keyed HMAC blind indexes. Passwords are salted PBKDF2 hashes rather than reversible ciphertext. If the course instructor interprets "all critical data" as requiring encryption of relationship IDs/timestamps as well, that would require a separate database/query architecture change and instructor clarification; this implementation does not claim those operational metadata fields are ciphertext.

## Version 3 test boundary

The automated security tests and source checks run without MongoDB. The packaging environment did not have the project npm dependencies cached, so Mongoose-backed live integration, MongoDB persistence, SMTP delivery and full browser workflows still require execution on the user's Windows machine. Do not treat source-level checks as a live deployment certification.

- Encrypted-document integrity format 2 signs field-presence markers as well as values, detecting deletion of optional encrypted fields.
- The storage verifier requires integrity format 2; existing Version 2 records must be upgraded through the explicit backup-first migration command.

- Setup refuses to generate replacement `.env` secrets if partial/orphaned key material is detected.
- Plaintext legacy migration requires the explicit `--allow-legacy-plaintext` flag; Version 2 encrypted data is upgraded without enabling plaintext compatibility.
- Donation creation/editing synchronizes the donor's latest recorded donation date, availability status and donation count.
