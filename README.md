# BellTeam Direct Entry (Android)

Standalone AutofillService receiver for Android 13+. It is an external client of BellTeam's F26 direct-entry protocol (sibling of [bellteam-direct-entry-apple](https://github.com/kitepon/bellteam-direct-entry-apple)) and is **not** part of the public BellTeam app.

It connects to one private WSS ingress (`wss://<host>/api/auth-mediation/provider`, no query, no cookies), pins F26's Ed25519 public key, proves an enrolled device key, and speaks the end-to-end records of the BellTeam auth-mediation module. The operator picks the offered nonsecret account label in the system autofill list; one use is authorized only by a one-use grant held in BellTeam. A person can take over with 自分で入力する / "Enter it myself" (no credential released). Design, diagrams and port contracts: [docs/DESIGN.md](docs/DESIGN.md).

## Build and test
```sh
./gradlew :app:assembleDebug
BELLTEAM_ROOT=/path/to/BellTeam ./gradlew :app:testDebugUnitTest      # drives the Kotlin client against the real F26 server module (needs node)
ANDROID_SERIAL=<emulator> ./gradlew :app:connectedDebugAndroidTest   # Keystore and platform crypto on a real image
```

## Enroll
Open the app: it shows the device public key (SPKI PEM). Register that as `device_key` through BellTeam's entry program (`grant entry-register ... --device-key-file`), then enter the device id, the F26 public key (`auth-admin entry-pubkey`, raw base64) and the ingress URL, tap Save, and choose the app under "Use as autofill service". Extras `device`, `pin`, `url` on the launch intent prefill the fields; saving always needs a tap.

## Chrome
Chrome only hands pages to a third-party autofill service after `chrome://flags/#enable-autofill-virtual-view-structure` is set to Enabled (Chrome 133: "Enabled without any compatibility check"), Chrome is relaunched, and Settings > Autofill services > "Autofill using another service" is chosen. Origin evidence then comes from Chrome (verified live against https://appleid.apple.com).

Chrome 133 does not open a fill session on every focus change (observed on API 36). If no list appears, switch tabs and back, then focus the field again. Verified live: list, select, credential received and the field filled three times; a held-for-20-s selection was not exercised live (the foreground-service hold is covered by the measured freeze and its fix, not by a live slow tap).

## Safety
No secret is stored, logged or shown; the only carrier is the in-memory autofill Dataset handed to the OS. The device key never leaves the Android Keystore. Native-app package names are never origin evidence: a page needs an exact HTTPS origin (Chrome supplies it). MIT licensed.
