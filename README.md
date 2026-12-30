# BloodCare — Blood Donation & Emergency Blood Request Management System (CSE447 Version 3.0.0)

A web-based application connecting donors, recipients and administrators. It supports donor registration and approval, donor discovery, emergency blood requests, donation history, notifications, analytics and a security dashboard.

This version reuses the original Blood Management System codebase and extends it for the CSE447 lab requirements.

## Technology

- Node.js and Express
- MongoDB and Mongoose
- HTML, CSS and vanilla JavaScript
- Leaflet and OpenStreetMap
- Custom educational RSA-OAEP and ECC-ElGamal implementations
- PBKDF2-HMAC-SHA256, HMAC integrity checks and email OTP
- HttpOnly cookie sessions and role-based access control

## Quick start — new installation

From the project root (the folder containing `package.json`):

```bash
npm run setup
npm install
```

Edit `.env` to set `ADMIN_NAME`, `ADMIN_EMAIL` and a strong `ADMIN_PASSWORD`. Start MongoDB, then create the administrator once:

```bash
npm run create-admin
```

Start the application:

```bash
npm start
```

Open `http://localhost:1320`.

## Upgrade from Version 2

1. Stop the old application.
2. Back up MongoDB, `.env` and `.keys` together.
3. Extract Version 3 into a separate folder.
4. Copy the matching `.env` and `.keys` from Version 2 into the Version 3 project root.
5. Do **not** run `npm run setup` or `npm run create-admin` for an existing database/account.
6. Run `npm install`.
7. Start MongoDB.
8. Upgrade the existing Version 2 integrity format:

```bash
npm run migrate:encrypted -- --confirm
```

9. Verify storage:

```bash
npm run verify:storage
```

10. Start BloodCare with `npm start` and open `http://localhost:1320`.

The migration verifies valid Version 2 HMACs and upgrades encrypted records to integrity format 2. It does not repair encrypted records with missing/invalid MACs.

## Migrate the original plaintext Blood Management System database

Only use this path if your database still contains records from the original unencrypted application. Back up MongoDB, `.env` and `.keys` together first, then run:

```bash
npm run migrate:encrypted -- --confirm --allow-legacy-plaintext
```

The plaintext compatibility flag is enabled only for this one-time migration process. The normal application never accepts plaintext legacy records. Do not use this flag to repair encrypted records with missing/invalid HMACs.

## Automated checks

```bash
npm test
npm run verify:storage
```

See [README_CSE447.md](README_CSE447.md) for the security design, full setup, migration, testing and manual verification instructions. See [CSE447_COMPLIANCE_MATRIX.md](CSE447_COMPLIANCE_MATRIX.md) for the requirement-to-code mapping and [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for common errors.

## Security note

This is an academic demonstration. The custom cryptographic implementations are not independently audited and must not be used to protect real medical information.
