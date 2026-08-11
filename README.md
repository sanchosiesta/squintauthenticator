# Squint Authenticator

A TOTP authenticator web app built with [Squint](https://github.com/squint-cljs/squint) ClojureScript — a standalone single-page app that generates time-based one-time passwords compatible with Google Authenticator, Microsoft Authenticator, and any service that supports TOTP (RFC 6238).

Open `index.html` in any browser. No build step, no server, no dependencies — everything runs client-side.

## Features

- **TOTP generation** — 6-digit codes refreshing every 30 seconds (RFC 6238)
- **RFC 4226 HOTP** — verified against official test vectors
- **RFC 4648 base32 decoding** — accepts standard base32-encoded secret keys (A-Z, 2-7, with optional padding)
- **Multi-account support** — add as many accounts as you need
- **SVG countdown ring** — visual 30-second timer per account
- **Click-to-copy** — tap any code to copy it to the clipboard
- **Persistent storage** — accounts saved to IndexedDB via Dexie, survive page reloads
- **Dark theme** — clean, modern UI
- **Zero dependencies at runtime** — all algorithms (HMAC-SHA1 via Web Crypto API, base32, HOTP, TOTP) implemented from scratch in Squint

## Quick start

```bash
# Just open the HTML file in your browser
open index.html
```

Click the **+** button, enter an account name and a base32 secret key, then tap **Add**.

### Example secret keys

| Service | Sample secret (for testing) |
|---------|---------------------------|
| Generic | `JBSWY3DPEHPK3PXP` |

> **Note:** These are test secrets — use your own secrets from the services you're setting up.

## How it works

### Algorithm chain

```
base32 secret → base32-decode → raw bytes
                                     │
unix timestamp → counter = floor(T/30) → counter->bytes (8-byte big-endian)
                                     │
              ┌──────────────────────┘
              ▼
     HMAC-SHA1(key, counter)  [Web Crypto API SubtleCrypto]
              │
              ▼
     Dynamic truncation → 31-bit integer → mod 10^6 → 6-digit code
```

### RFC compliance

| Function | Standard | Test vectors pass |
|----------|----------|-------------------|
| `base32-decode` | RFC 4648 | ✅ |
| `hmac-sha1` | FIPS 198-1 (via SubtleCrypto) | ✅ |
| `hotp` | RFC 4226 | ✅ counters 0–2 |
| `totp` | RFC 6238 | ✅ |

## Tech stack

- **[Squint](https://github.com/squint-cljs/squint)** — ClojureScript compiler targeting modern JS
- **[Reagami](https://github.com/squint-cljs/reagami)** — minimal Hiccup-style DOM rendering
- **[Dexie.js](https://dexie.org)** — IndexedDB wrapper for persistence
- **[Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto)** — native browser HMAC-SHA1

All dependencies are loaded from CDN at runtime — the exported `index.html` is fully self-contained.

## Development

This app was built by the [cljsquintbrowser](https://github.com/earendil/llm-squint-browser) autonomous AI agent using Squint ClojureScript evaluated form-by-form in a live browser REPL.

### Source structure

```
squintauthenticator/
├── index.html          # Standalone exported app (open this)
├── app.cljs            # Squint ClojureScript source
└── README.md           # This file
```

### Rebuilding

To modify the source and re-export:

```bash
# Clone the agent
git clone <cljsquintbrowser-repo>
cd cljsquintbrowser

# Start the bridge + playground
clj -M:run serve --open

# In another terminal, run the agent to rebuild
clj -M:run dev "Your updated prompt..." \
  -m deepseek-v4-pro \
  -w /Users/bsan0009/tmp/squintauthenticator \
  -r 15
```

## License

Apache 2.0
