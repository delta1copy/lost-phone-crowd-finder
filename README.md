# 📱 Lost Phone Crowd Finder

A crowdsourced lost-phone finder inspired by Apple Find My — built as a
**cybersecurity / privacy demo**. A lost phone broadcasts a Bluetooth-style
ID that **rotates every 15 minutes**. Nearby "helper" phones that hear it
report anonymous sightings, and only the owner can see the timeline.

Pure Python standard library. No pip installs, no database, no accounts.

![status](https://img.shields.io/badge/tests-20%20passing-brightgreen)
![python](https://img.shields.io/badge/python-3.10%2B%20stdlib%20only-blue)

## Run the demo

```bash
python3 app.py            # then open http://127.0.0.1:8765
PORT=9000 python3 app.py  # custom port
```

In the browser you play all three roles in order:

1. **Register the phone** — you get an owner key + device secret, shown once.
2. **Try a helper sighting before Lost Mode** — it is rejected (anti-stalking).
3. **Turn Lost Mode ON** (owner key required), then click the simulation
   map / "Simulate random helper" to report sightings.
4. **Load the owner timeline** — fuzzed locations appear on the map.

## Run the tests

```bash
python3 -m unittest discover -s tests -v
# Ran 20 tests ... OK
```

## How it works

```
 LOST PHONE                     SERVER                        HELPER PHONES
 ──────────                     ──────                        ─────────────
 secret (never leaves phone)
        │
 rotating ID = HMAC-SHA256(     stores only HASHES of the
   secret, "epoch:<n>")[:16B]   next 24 h of rotating IDs
        │  broadcasts,                ▲
        │  changes every 15 min       │  reports: rotating ID heard
        └─────────────────────────────┘  + coarse location
                                        + anonymous helper token
 OWNER ── owner key ──►  timeline (fuzzed sightings, auto-expire 7 days)
```

| Piece | File | What it does |
|---|---|---|
| Core logic | `finder.py` | Registration, rotating IDs, sightings, privacy rules |
| Web server + API | `app.py` | `http.server`, JSON API, serves the demo page |
| Demo UI | `index.html` | Single file; simulates owner + lost phone + helpers on a Hyderabad grid map; computes the rotating ID in-browser with WebCrypto HMAC |
| Tests | `tests/test_finder.py` | 20 unit + end-to-end HTTP tests |

### API

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/devices` `{name}` | — | Register; returns `device_id`, `owner_key`, `device_secret` **once** |
| `POST /api/devices/<id>/lost` `{lost}` | `X-Owner-Key` | Toggle Lost Mode |
| `POST /api/sightings` `{rotating_id, lat, lon, helper_token}` | anonymous | Helper reports a sighting |
| `GET /api/devices/<id>/timeline` | `X-Owner-Key` | Owner-only sighting timeline |
| `GET /api/health` | — | Liveness check |

## Privacy design (the point of the project)

1. **Rotating, unlinkable IDs.** The broadcast ID is
   `HMAC-SHA256(secret, "epoch:<n>")` truncated to 16 bytes, rotating every
   15 minutes. A stranger who records it cannot link it to the phone, the
   owner, or the previous epoch's ID.
2. **The server never learns the secret.** At registration the phone
   uploads only *hashes* of its next 24 h of rotating IDs (96 epochs).
   The server matches sightings by hash and cannot compute future IDs —
   so even a server breach does not let anyone track the phone later.
   (In this demo the server generates the secret for convenience and
   immediately forgets it; a test proves it is not stored.)
3. **Helper anonymity.** Helpers send an anonymous per-install token used
   only for rate limiting. The server stores a salted hash of it, with the
   salt rotating daily — the raw token and any helper identity are never
   stored, and the same helper cannot be correlated across days.
4. **Coarse location only.** Sightings are snapped to a ~111 m grid cell
   before storage. The owner gets an area small enough to search; nobody's
   precise position is recorded.
5. **Lost-Mode-only collection (anti-stalking).** Outside Lost Mode the
   server rejects and stores *nothing*. This is the key difference from a
   tracking tool: it cannot be used to quietly follow a phone that its
   owner has not reported lost.
6. **Owner-only reads.** The owner key is stored as a salted PBKDF2 hash
   and compared in constant time. Repeated wrong guesses lock the device
   timeline temporarily (brute-force protection).
7. **Expiry + abuse controls.** Sightings auto-expire after 7 days.
   Per-helper rate limiting (30/hour) and duplicate suppression stop
   sighting spam / fake-location flooding from one helper. Unknown and
   expired rotating IDs return the same error, so strangers cannot probe
   which IDs are registered.

## Honest limits — read before claiming more

- **This is a simulation.** There is no real Bluetooth here; the browser
  page plays the lost phone and the helpers. The cryptography, privacy
  rules, and API are real and tested.
- **Android:** a real version is plausible — Android apps can advertise
  and scan BLE beacons (with user permission and background limits), so an
  Android helper network could be built on this design.
- **iPhone:** third-party apps do **not** get system-level background BLE
  broadcast/scan access like Apple's own Find My. An iOS app cannot
  silently act as a Find My–style beacon or helper the way Apple can.
  Anyone claiming a third-party "Find My for iPhone" clone is overselling.
- **Lost-Mode trade-off:** real Find My accepts encrypted reports all the
  time (only the owner can decrypt), because a lost, offline phone cannot
  know Lost Mode was switched on. This demo instead stores nothing until
  Lost Mode is on — simpler and more private, but a real deployment would
  need the encrypted-report design (or the phone must check in when it
  briefly gets connectivity).
- **24-hour ID window:** the pre-registered ID hashes cover 24 h. A real
  app refreshes the window whenever the phone is online.
- **Demo storage is in-memory** — restarting the server forgets devices.
  Production would use a database with the same rule: no secrets, no
  helper identity, no precise locations persisted.
- **Fake sightings:** rate limits slow abuse, but a determined attacker
  with many helper identities could still plant false locations. Real
  systems mitigate with helper reputation / plausibility checks; that is
  future work, not solved here.
- The owner key is a bearer secret: whoever holds it sees the timeline.
  A real product would wrap it in account auth + device key storage.

## Viva / demo talking points

- *"Why rotate the ID?"* — A fixed Bluetooth ID lets anyone with a scanner
  track the phone forever. HMAC rotation every 15 minutes makes each
  broadcast unlinkable to the last.
- *"What if your server is hacked?"* — It holds only ID hashes, fuzzed
  locations, and hashed helper tokens. No secret to clone the phone's
  broadcasts, no helper identities, no precise locations.
- *"How is this not a stalking tool?"* — Nothing is collected until the
  owner turns on Lost Mode with their key, and only the owner can read
  the timeline. Compare that with tracker apps that collect continuously.
- *"Why fuzz the location?"* — The helper's exact position is also private
  data. A ~111 m cell is enough to find a phone, not enough to pinpoint a
  person.
- *"What would production need?"* — Encrypted sighting reports (owner-only
  decryption, like Find My), a database, helper reputation against fake
  sightings, BLE implementation on Android, and honest iOS limits.
- *"Show me it works"* — Run the demo: sighting before Lost Mode is
  rejected, after Lost Mode it lands on the timeline fuzzed; wrong owner
  key gets 403; `python3 -m unittest discover -s tests -v` → 20 passing.

## Project structure

```
lost-phone-crowd-finder/
├── app.py                  # stdlib HTTP server + JSON API
├── finder.py               # core logic + privacy rules
├── index.html              # single-file simulation UI
├── tests/test_finder.py    # 20 tests (unit + HTTP end-to-end)
└── README.md
```

Designed by Charan.
