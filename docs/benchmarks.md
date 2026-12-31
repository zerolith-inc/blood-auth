# Benchmarks & Footprint

All numbers below are real measurements taken on compiled release builds with no mocks.

## Environment

- **CPU**: 12th Gen Intel Core i5-12400 (6C/12T, x86-64)
- **OS**: Linux x86-64 (NixOS)
- **Blood**: `0.0.26` (`#9278c48e`, LLVM release codegen)
- **OpenSSL**: `3.5.9` (`libcrypto`)
- **TypeScript**: `7.1.2`

---

## 1. Binary & Bundle Size

| Artifact | Unstripped | Stripped | Contents |
|---|---:|---:|---|
| `examples/quickstart` (Blood release) | 6,444,432 B (**6.15 MiB**) | 6,444,296 B (**6.15 MiB**) | Standalone native HTTP/1.1+2 server + SQLite + OpenSSL 3.2+ Argon2id + `email-password`, `two-factor`, `passkey`, `/api/me` |
| `pkg/cli` (`blood-auth` release) | 12,341,848 B (**11.77 MiB**) | 12,341,712 B (**11.77 MiB**) | Full 14-plugin server + CLI + PostgreSQL 18 + SQLite + SAML 2.0 XML + WebAuthn CBOR + OAuth 7 presets |
| `blood-auth` npm SDK (`dist/*.js`) | **6,423 B** raw | **2,101 B** gzipped | **0 runtime dependencies** (`index.js` 3.65 KB, `store.js` 1.84 KB, `react.js` 0.62 KB, `solid.js` 0.32 KB) |

---

## 2. Cold Start & Memory Footprint

Measured on the compiled `examples/quickstart` release binary (process launch → SQLite schema migration → first HTTP response):

| Metric | Measured Value |
|---|---:|
| **Cold start to first HTTP response** (median of 3 runs) | **11.24 ms** (runs: 23.92 ms, 11.24 ms, 9.54 ms) |
| **Idle RSS** (after startup + SQLite migration) | **13.45 MiB** |
| **Post-benchmark RSS** (after 10,000+ live HTTP requests) | **13.88 MiB** (+0.43 MiB) |

---

## 3. Live HTTP Auth Latency & Throughput

Measured against the compiled `examples/quickstart` release binary over loopback TCP HTTP/1.1 keep-alive (including Python `http.client` client overhead, 50-request warmup, 1,000 timed requests):

| Endpoint & Auth Path | DB Queries | Throughput (1 client) | p50 | p95 | p99 |
|---|---:|---:|---:|---:|---:|
| `GET /api/auth/session` (token-bound AES-256-GCM cookie cache hit) | **0** | **16,449 req/s** | **0.057 ms** (57 µs) | 0.077 ms | 0.124 ms |
| `GET /api/me` (`require_signed_in_db`, SQLite + SHA-256 token digest) | **1** | **15,122 req/s** | **0.062 ms** (62 µs) | 0.087 ms | 0.107 ms |

Single-request password hashing reference:

- `POST /api/auth/email-password/sign-up` (single run, RFC 9106 Argon2id `m=65536 KiB, t=3, p=4` via OpenSSL `EVP_KDF`): **119.96 ms** (intentionally dominated by the password-hashing work factor).

---

## Reproducing Locally

### Binary & TypeScript SDK Sizes

```sh
blood build --release examples/quickstart -o ./target/quickstart
blood build --release pkg/cli -o ./target/blood-auth
strip ./target/quickstart ./target/blood-auth
ls -lh ./target/quickstart ./target/blood-auth

(cd ts/client && pnpm run build && ls -la dist/*.js && tar -czf - dist/*.js | wc -c)
```

### Cold Start, RSS, and Live HTTP Benchmark

```sh
BLOOD_AUTH_SECRET="$(openssl rand -hex 32)" \
BLOOD_AUTH_SQLITE_PATH=/tmp/bench.sqlite \
./target/quickstart &
SRV_PID=$!
trap 'kill "$SRV_PID" 2>/dev/null || true; rm -f /tmp/bench.sqlite' EXIT

python3 - <<'PY'
import http.client, json, time

# Wait for server
for _ in range(500):
    try:
        c = http.client.HTTPConnection("127.0.0.1", 3000, timeout=1)
        c.request("GET", "/api/me")
        c.getresponse().read()
        break
    except Exception:
        time.sleep(0.005)

# Sign up and capture session cookies + bearer token
c = http.client.HTTPConnection("127.0.0.1", 3000, timeout=5)
body = json.dumps({"email": "bench@example.com", "password": "CorrectHorseBatteryStaple1!", "name": "Bench"})
c.request("POST", "/api/auth/email-password/sign-up", body=body, headers={"Content-Type": "application/json", "Origin": "http://localhost:3000"})
r = c.getresponse()
token = json.loads(r.read())["token"]
cookie = "; ".join(v.split(";", 1)[0] for k, v in r.getheaders() if k.lower() == "set-cookie")

for label, path, hdrs in [
    ("cookie_cache", "/api/auth/session", {"Cookie": cookie}),
    ("db_lookup", "/api/me", {"Authorization": f"Bearer {token}"}),
]:
    for _ in range(50):
        c.request("GET", path, headers=hdrs); c.getresponse().read()
    lats = []
    t0 = time.perf_counter()
    for _ in range(1000):
        t1 = time.perf_counter()
        c.request("GET", path, headers=hdrs)
        resp = c.getresponse()
        resp.read()
        assert resp.status == 200
        lats.append((time.perf_counter() - t1) * 1000.0)
    elapsed = time.perf_counter() - t0
    lats.sort()
    print(f"{label}: {1000/elapsed:.0f} req/s, p50={lats[500]:.3f}ms, p95={lats[950]:.3f}ms, p99={lats[990]:.3f}ms")
PY
```
