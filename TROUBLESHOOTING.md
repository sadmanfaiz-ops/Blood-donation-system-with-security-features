# BloodCare troubleshooting guide

## `npm install` fails

- Run the command from the folder containing `package.json`.
- Check `node --version` (Node.js 18+ is required) and `npm --version`.
- If the network is unavailable, npm cannot download dependencies. Retry when internet access is available.

## `MongoServerSelectionError` or database connection error

- Confirm MongoDB is installed and its service is running.
- Check `MONGODB_URI` in `.env`.
- Default local URI: `mongodb://127.0.0.1:27017/blood_donation_db`.
- Do not use `npm run migrate:encrypted` until MongoDB is reachable and you have a database backup.

## Startup says a secret is missing or too short

Run:

```bash
npm run setup
```

The setup command adds missing security secrets only for a fresh project with no key material. If any `.keys` key files exist but the encrypted root vault or matching `.env` is missing, setup refuses to generate replacement secrets. Restore the original `.env` and `.keys` backup together. Do not generate replacement secrets.

## `Incorrect KEY_VAULT_PASSPHRASE` or root key vault integrity error

- Stop the application.
- Restore the original `KEY_VAULT_PASSPHRASE` and `INTEGRITY_SECRET` from the same backup as `.keys`.
- Do not delete `.keys`, run setup with replacement values, or generate a new root key over an existing database.
- If the passphrase and key vault are both lost, encrypted data cannot be recovered.

## Email OTP is not delivered

For local development, keep `NODE_ENV=development` and `DEV_SHOW_OTP=true`; the login screen displays a development OTP when SMTP is unavailable.

For real email delivery, configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS` and `EMAIL_FROM`.

Production mode requires SMTP and never displays the OTP in the browser.

## `Missing HMAC integrity tag` or `stored as plaintext`

Possible causes include legacy plaintext records, Version 2 records that still use integrity format 1, or records modified outside the application.

- For valid Version 2 encrypted records, stop the app, back up MongoDB plus `.env` and `.keys`, confirm the key material matches, then run `npm run migrate:encrypted -- --confirm`. This upgrades valid Version 1 HMAC records to integrity format 2.
- For the original plaintext legacy database only, add the explicit `--allow-legacy-plaintext` flag: `npm run migrate:encrypted -- --confirm --allow-legacy-plaintext`.
- If an already-encrypted record has a missing or invalid HMAC, do NOT use migration to repair it. Restore a trusted database backup. Version 3 deliberately refuses to re-sign encrypted records with missing MACs.
- After migration, start the app and run `npm run verify:storage`.

Never enable `BLOODCARE_ALLOW_LEGACY_PLAINTEXT` in the normal server environment. The migration script sets it only for its own process.

## `Key version ... is unavailable`

Restore the complete `.keys` directory from the same backup as `.env`. Do not create a replacement key vault for a database encrypted with earlier keys.

## Port 1320 is already in use

Change `PORT` in `.env`, for example to `1321`, then open `http://localhost:1321`. Keep `APP_ORIGIN` consistent with the chosen port.

## Tests pass but the site still fails

`npm test` runs cryptographic unit tests and a source audit; it does not connect to MongoDB or send SMTP email.

Run `npm run verify:storage` after MongoDB is connected, then follow the manual browser checklist in `README_CSE447.md`. If an error remains, copy the full terminal error and the browser's Network response (remove passwords, OTPs, cookies and secret values before sharing).


## `verify:storage` reports integrityVersion is not 2

This indicates the database still contains authenticated Version 2 integrity-format records. After a full backup of MongoDB, `.env` and `.keys`, run:

```bash
npm run migrate:encrypted -- --confirm
```

Then run `npm run verify:storage` again. Do not run migration against encrypted records with missing/invalid HMACs; restore a trusted backup instead.
