# BellTeam Direct Entry (Android) — canonical design

Standalone OSS AutofillService receiver. External client of BellTeam F26 direct entry, the Android sibling of `bellteam-direct-entry-apple` (3facda7). It is **not** part of the public BellTeam Android app and shares no code, package or entitlement with it. Wire contract owner: BellTeam auth-mediation F26 (`src/auth-mediation/direct-entry.mjs`, docs/architecture/modules/auth-mediation/README.md "Direct entry"). This file is the one canonical diagram + port contract for this tool; change it before changing code.

## 1. Function diagram

```
 Android OS autofill framework
   | onFillRequest(AssistStructure, FillCallback)            ^ FillResponse(2 datasets) / null
   v                                                          |
 [DirectEntryService : AutofillService]  --origin,fields--> [PageReader]   pure: AssistStructure -> {services[], userId?, passwordId}
   |  owns: pending Slot (0..1)                              
   |  1 request = 1 WSS session, no reconnect/retry/replay
   v
 [DirectEntrySession]  --frames--> [DirectEntryClient]  pure protocol + crypto (hello/proof/open/seal)
   |  OkHttp WebSocket (wss only, bare request: no cookies/headers/query)
   v
 BellTeam private ingress  wss://<host>/api/auth-mediation/provider  ->  F26 claim port

 [AuthActivity] (translucent, no UI, launched by dataset PendingIntent)  -- select|human --> Slot.session
   returns EXTRA_AUTHENTICATION_RESULT = Dataset{user,password} | RESULT_CANCELED

 [EnrollmentActivity] (launcher) -> [Enrollment] -> device key + Record
```

Modules and owners (one owner per row; all code in this repo):

| Module | Owns | Provides | Uses |
|---|---|---|---|
| PageReader | nothing (pure) | `read(AssistStructure) -> Page?` | Android structure API |
| DirectEntryClient | per-session crypto state (ephemeral X25519, HKDF keys, counters) | `hello(frame)->proof`, `open(frame)->Map`, `seal(Map)->frame`, `publicKeyPem(key)` | JCA (X25519, AES-GCM, device-key Ed25519 sign), BouncyCastle lightweight API (server-pin Ed25519 verify only) |
| EnrollmentStore | Record (app-private prefs) + Ed25519 device key (Android Keystore, non-exportable) | `load()`, `save(Record)`, `deviceKey()` | Android Keystore, app-private storage |
| DirectEntrySession | the WebSocket and its lifetime | `list()->label`, `select()->Credential`, `human()`, `close()` | DirectEntryClient, Enrollment, OkHttp |
| Slot | the one pending session (process memory, never persisted) | `put`, `take`, `clear` | none |
| DirectEntryService | request/response with the OS | autofill service | PageReader, Session, Slot |
| AuthActivity | the user's selection | returns result to OS | Slot |
| HoldService | foreground state while a session waits (shortService, <=125 s) | none (started by the service, stopped by AuthActivity or its timer) | none |
| EnrollmentActivity | operator input, shows device public key PEM | UI | Enrollment |

## 2. Data flow (one fill)

| # | From -> To | Data | Secret? |
|---|---|---|---|
| 1 | OS -> Service | AssistStructure: per node `webScheme`, `webDomain`, `autofillHints`, `inputType`, `htmlInfo`, `autofillId` | no |
| 2 | Service -> PageReader | structure | no |
| 3 | PageReader -> Service | `services[]` = `{type:"url",identifier:"https://host[:port]"}` for each node with scheme+domain (else `{type:"domain",identifier:domain}`); `passwordId`, optional `userId` | no |
| 4 | Service -> Session | `Record` (deviceID, serverPin, providerURL), `services[]` | no |
| 5 | F26 -> Session | `hello {t,eph,nonce,sig}` (server Ed25519 over `["bt-f26-v1","server",eph,nonce]`) | no |
| 6 | Session -> F26 | `proof {t,eph,device,services,sig}` (device Ed25519 over `["bt-f26-v1",serverEph,clientEph,nonce,device,origin|null]`) | no |
| 7 | F26 -> Session | sealed `list {label,challenge}` | label nonsecret |
| 8 | Service -> OS | FillResponse: dataset A "label" (auth -> AuthActivity select), dataset B "自分で入力する" (auth -> AuthActivity human) | no |
| 9 | OS -> AuthActivity | user picked a dataset | no |
| 10 | AuthActivity -> Session -> F26 | sealed `select {challenge}` or `human {}` | no |
| 11 | F26 -> Session | sealed `credential {user,password}` (only after the one-use grant is spent) | **yes** |
| 12 | AuthActivity -> OS | `Dataset` with `AutofillValue.forText` for `userId`,`passwordId` via `EXTRA_AUTHENTICATION_RESULT` | **yes** |

Origin rule (same as Apple/F26): exactly one distinct exact HTTPS origin from step 3, canonical host lowercase, default port 443 dropped, non-ASCII host skipped, <=16 services, identifier <=2048 bytes; otherwise `origin=null` in the proof and F26 answers `unavailable` (no list frame, no dataset). Native-app package names are never origin evidence.

Crypto (byte-identical to `createProviderClient`): Ed25519 sign/verify, X25519 agreement, HKDF-SHA256(salt=nonce bytes, info="bt-f26-v1", 64 bytes) split c2s|s2c, AES-256-GCM, IV = 4 zero bytes + 8-byte big-endian counter per direction, AAD "c2s"/"s2c", frame = ciphertext||tag(16), 17..16384 bytes, JSON without spaces or escaped slashes. Device key published as SPKI PEM (`302a300506032b6570032100` + raw 32).

No secret is stored, logged, put in an Intent extra, notification or clipboard; the only carrier is the in-memory Dataset handed to the OS (step 12). `allowBackup=false`, `usesCleartextTraffic=false`, no `Log` call touches frames or values.

## 3. State transitions

Session (one per FillRequest, F26 side states in brackets):

```
Idle --onFillRequest--> Reading --no password field / origin unreadable--> Done(null response)
Reading --not enrolled--> Done(null response; EnrollmentActivity is the only prompt)
Reading --> Connecting --WSS open--> Hello --server pin ok--> Proving [F26 hello]
Hello --bad pin / frame--> Failed(close, null response)
Proving --list frame--> Listed [F26 pending, challenge bound]  (Slot filled, FillResponse sent)
Proving --socket closed (unavailable|target_mismatch|denied)--> Failed(null response)
Listed --dataset A picked--> Selecting --credential frame--> Delivered(Dataset to OS, close)
Listed --dataset B picked--> Human(send human, close, RESULT_CANCELED)
Listed --Slot replaced by newer request / 120s expiry / socket closed / OS cancel--> Closed
Selecting --socket error after select sent--> Closed(RESULT_CANCELED)   // F26 answers indeterminate; spent grant is never restored
```

Exits: a cached process is frozen about 10 s after the fill response and its socket dies (measured on API 36), so DirectEntryService starts HoldService (a `shortService` foreground service) while a session is listed; every state ends by `close()`; Slot holds at most one session, a new request closes the previous one; the Service starts a 125 s timer (F26 expiry 120 s + margin) that closes a Listed session nobody picked; process death closes the socket. Failures are visible as an empty autofill response, never a silent alternative path (no retry, no cached credential, no second route).

## 4. Port contracts

| Port | Entry | In | Out | State owner | Failure |
|---|---|---|---|---|---|
| P1 Android autofill (provided) | `DirectEntryService.onFillRequest` | FillRequest | FillResponse or null | Slot | onFailure not used; null response |
| P2 Auth result (provided) | `AuthActivity` via `FillResponse` dataset auth | Slot token (random 128-bit id in the PendingIntent, no secret) | RESULT_OK+Dataset or RESULT_CANCELED | Slot | CANCELED, session closed |
| P3 F26 ingress (used) | `wss://<host>/api/auth-mediation/provider` | client frames above | server frames above | F26 | typed `DirectEntryError.{frame,serverPin,transport}`, caught only at Service/AuthActivity to produce null/CANCELED |
| P4 Enrollment (provided) | `EnrollmentActivity` | deviceID `^[a-z0-9._-]{1,64}$`, serverPin base64 of raw 32 bytes, providerURL `wss` without query/userinfo | saved Record; PEM shown | Enrollment | invalid input -> message, nothing saved |
| P5 Protocol vector check (dev) | `scripts/interop/run.sh` | BELLTEAM_ROOT checkout | Node F26 server drives the Kotlin client: select+release, wrong origin, domain only, wrong pin | none | build/test failure |

Enrollment contract: the device key is generated once inside the Android Keystore (Ed25519, non-exportable, kept on re-enrollment so a registered `device_key` stays valid); Record is nonsecret. `EnrollmentActivity` is the only exported component with an intent filter (launcher); optional extras `device`, `pin`, `url` only **prefill** the fields, saving needs a tap. Android 13+ (minSdk 33): X25519 and device-key signing come from the platform. Measured on an API 36 image: no software Ed25519 provider exists (KeyFactory Ed25519 only builds Keystore keys), so verifying the pinned server key uses BouncyCastle's lightweight `Ed25519Signer` for that one call; nothing is registered as a JCA provider.

## 5. Dataset decisions

- Presentation: RemoteViews with the label text only; datasets carry `setAuthentication` and no values, so the OS holds no credential before selection.
- Dataset A is the operator's explicit selection (an ordinary tap, which an authenticated operator seat may perform with no secret input). No extra confirm screen: AuthActivity is translucent (a NoDisplay activity must finish before onResume, which the network call cannot) and answers as soon as F26 replies.
- Field role: the registered field is the password role. A page without a password field yields no response (the grant is not touched). A username field in the same structure is filled with F26's `user`.

## 6. Verification plan (de02)

1. Unit (JVM): client vectors against the Node F26 interop (P5; `BELLTEAM_ROOT=<checkout> ./gradlew :app:testDebugUnitTest`), PageReader origin cases, enrollment validation. Instrumented (`connectedDebugAndroidTest`): Keystore device key, SPKI PEM form, X25519 agreement on a real image.
2. Build debug APK; install on emulator; enable as autofill service; Sakura registers the device (`entry-register` with the shown PEM, origin of the test page); grant one use; seat taps the dataset in Chrome on the registered origin; credential lands, grant spent, `auth_direct_entry` answers entered/indeterminate per F26 rules; confirm password appears in no log, no file.

## 7. Out of scope (named, not built)

Digital Asset Links / native app origin proof, multi-account lists (F26 sends one label per request), inline suggestions, saving credentials (`onSaveRequest` is not implemented), pre-33 devices, Play Store distribution.
