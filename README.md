# Booking Sync Audit

A locally runnable website and audit backend. The frontend uses HTML, CSS and JavaScript. The server uses Python 3.10+ and SQLite, with no installation of project dependencies.

1. Extract the ZIP into a folder.
2. Open a terminal in the folder and run `python server.py` (or `py server.py` on Windows).
3. Open http://127.0.0.1:8765. The Home page links to the CSV audit and audit request form.
4. To enable the operator inbox, create your local account, then run `python server.py --grant-operator YOUR_EMAIL` in the same folder. Sign in with that account, enable two-factor authentication at http://127.0.0.1:8765/security, then open http://127.0.0.1:8765/operator.

The request form writes to data/requests.sqlite3 and the operator dashboard shows the latest 50 requests. It does not send email. Uploaded audit CSVs are compared in the browser. Only the request form is transmitted to the local server.

## Live test

Set the read-only CALENDLY_TOKEN and HUBSPOT_TOKEN in the process environment. Set HUBSPOT_EVENT_PROPERTY to the exact internal HubSpot meetings property populated with the matching Calendly event ID or URI. Run `python audit.py --output data/latest-audit.json`, then refresh /operator. For repeat testing while the process runs, add `--interval 60`. Use the browser audit for CSV exports when live credentials are unavailable. Confirm the shared ID using known records and use an isolated test account before piloting a live customer workflow.

## Public hosting

The server is deliberately bound to localhost. For public use, deploy behind a production server with HTTPS, configure secure session cookies, production-grade shared rate limits, persistent storage, and encrypted backups. Live API credentials and the actual HubSpot mapping have not been verified.

## Accounts

The local preview includes email/password signup, sign-in and sign-out. Email addresses are not verified in this preview. Google sign-in needs a configured OAuth client, redirect URL and callback before it can be enabled. The local operator inbox is for the machine owner; keep the server on loopback.


## Two-factor authentication

Open /security from the signed-in account page. Add the setup key to a time-based authenticator, then confirm with your password and a current code. Save the eight single-use recovery codes. Operator access requires both a local role grant and enrolled 2FA. Do not put the SQLite file on public storage. This local version stores authenticator seeds in SQLite; encrypt and restrict the production storage and backups before deployment.

Swami Solutions is a working brand name, pending trademark and domain clearance.

## Railway staging configuration

Deploy the project with the included Dockerfile and railway.toml. Mount a volume at /data, set BOOKING_AUDIT_DATA=/data, set BOOKING_AUDIT_ORIGIN to the exact HTTPS staging origin, and configure BOOKING_AUDIT_MFA_KEY as a secret service variable. Generate that key with Fernet.generate_key(), store it securely and keep a recoverable copy separate from the database. The service uses Railway's PORT and /health. Use one replica with SQLite. New authenticator seeds are encrypted in hosted mode and existing seeds are migrated if they are imported into staging. Use fresh staging data for tests. Importing an existing plaintext database cannot erase copies retained by older backups.

Before accepting customer data, check actual hosted HTTPS, cookie flags, supported browsers, backup restoration, access restrictions, and the authorized Calendly/HubSpot connection. Do not put staging tokens or databases in source control.
