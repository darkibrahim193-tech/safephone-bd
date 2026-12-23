# SafePhone BD — Privacy Policy

**Developer:** DARK IBRAHIM (Telegram: @Hunter_1B4H14)
**App:** SafePhone BD, version 2.0.0 (`com.darkibrahim.safephone`)

## What the app accesses

- The list of installed apps on your phone, the permissions each app has been
  granted, and special-access state (accessibility, device admin,
  notification access, display over other apps, install unknown apps, usage
  access). This is why the app declares the `QUERY_ALL_PACKAGES` permission:
  auditing installed apps is its core function.
- A small set of security settings that Android exposes to normal apps, such
  as whether a screen lock is set, developer options / USB debugging state,
  the security patch date, and whether app verification is enabled.
- Text you paste into the link/message checker, only while you check it.

## What happens to that data

- **Almost everything is processed on your phone.** The app contains no
  analytics or advertising SDK. Since Phase 06.5 it declares the
  **INTERNET permission for one feature only**: the live network check
  described below, which runs only when you tap its button.
- Pasted text is never stored or sent anywhere. Link analysis runs in a
  Rust native library inside the app (with a Kotlin fallback); the plain
  language explanations are generated on the phone from fixed rules.
  The app contains **no LLM/AI model**, no API key and no cloud service.
- Scan history stored on the phone contains only the time, score and counts
  of each scan — no app names, no package names, no pasted text. You can
  delete it any time with the "Clear history" button on the Dashboard.
- Language and theme choices are stored on the phone.
- Android backup is disabled for this app (`allowBackup=false`), so its data
  is excluded from cloud backup and device transfer.

## Deleting your data

Clear the scan history inside the app, or uninstall the app / clear its
storage in Android Settings. Stored data is kept only on this phone; the
only thing that ever leaves it is the domain you explicitly submit to the
live network check (below) and anything you share yourself.

## Phase 4 additions

- Files you pick for the SHA-256 check are read on the phone only,
  streamed in chunks; file contents and hashes are not stored or sent.
- Your allow/block lists and any threat-data file you import are stored
  only on this phone (app-private storage) and can be removed in-app
  (lists) or by clearing app data (imported threat data).
- Signing-certificate metadata of installed apps is read on-device for
  display in the app audit; it is not stored in scan history.

## Phase 5 additions

- PDF reports are generated on the phone from the latest scan and stored
  only in the app's cache folder. A report leaves the phone only if you
  share it yourself through the Android Sharesheet.
- Theme and language preferences are stored locally. Scan history still
  contains only time, score and counts — no app names or packages.

## Phase 05.5 additions

- Files you pick are also structure-inspected on the phone by a C++
  native library that reads only bounded windows (the first 256 KiB and
  last 64 KiB). File contents, signatures and inspection results are
  not stored or sent anywhere.

## Phase 6 additions — privacy & data protection

- Scan history, your allow/block lists and any threat data you import are
  now **encrypted at rest with AES-256-GCM**; the key is held in the
  Android Keystore and never leaves it. Data stored by older versions in
  plaintext is migrated to encrypted storage on first load and the
  plaintext copy is removed.
- If encrypted data can no longer be read (for example the Keystore key
  was invalidated), that data is discarded and the app tells you in
  Settings instead of crashing or silently keeping plaintext.
- **Your data controls (Settings → My data & privacy):** delete scan
  history, delete your lists, delete imported threat data, or delete
  everything (including generated PDF reports and preferences; the
  encryption key is rotated). Each delete asks for confirmation first.
- Copying a pasted link/message or a file hash marks the clipboard entry
  as sensitive on Android 13+, so the system hides it from clipboard
  previews.
- PDF reports: only the newest generated report is kept in the app cache
  (older ones are deleted automatically). The Reports screen states
  exactly what a PDF contains (score, scan time, findings, related app
  package names) and what it never contains (pasted links/messages, file
  hashes, scan history) before you export or share it.
- Optional screenshot protection (Settings, off by default): when on,
  screenshots/screen recording of the app are blocked and the
  recent-apps preview is hidden.
- At Phase 6 the app declared no INTERNET permission and made no network
  requests (superseded by Phase 06.5 below). It still contains no
  analytics, tracking or advertising SDK and writes no logs with user
  data. Backup and device-transfer extraction remain fully excluded
  (`allowBackup=false`, data-extraction rules).

## Phase 06.5 additions — Go network engine & INTERNET permission

- The app now declares the **INTERNET permission** (developer decision,
  2026-12-22). It is used **only** for the live network check in the
  URL tab, and only when you tap "Run check" yourself. There are no
  background, automatic, scheduled or analytics network requests.
- When you run a live check, the domain you entered is sent to your
  DNS resolver, and the app connects to that domain's server to inspect
  its TLS certificate and HTTP security headers — the same connection
  a browser would make. The screen warns you before you tap. No other
  data (scan results, app list, pasted text, history) is sent anywhere.
- Live-check results are shown on screen only; the checked domain is
  **not** stored in scan history or anywhere else.
- The offline paste analyses (certificate, headers, SPF/DMARC/DKIM
  record text) run entirely on the phone and send nothing.
- Private/local addresses are refused, redirects and response size are
  capped, and every step has a timeout.


## Web/PWA stored data inventory (Phase 22)

The web app stores only the following in the browser's
localStorage, all on-device: `sp-lang` (language), `sp-history`
(check time, tool name, finding count — never the checked input),
`sp-intel` (imported threat-intelligence dataset), `sp-forensics`
(evidence hashes/metadata/custody — never evidence file bytes),
`sp-plugins` and `sp-plugin-data:*` (installed plugins and their
own storage), `sp-risk` / `sp-risk-role` (risk register and local
role). Web data is not encrypted at rest. The privacy card's
"Delete all SafePhone data stored in this browser" button removes
every `sp-*` key. No analytics, no tracking, no automatic upload;
the only network path is the user-triggered live DNS lookup to the
provider the user chooses.
