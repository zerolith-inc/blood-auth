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

Measured against the compiled `examples/quickstart` release binary over loopback TCP HTTP/1.1 keep-alive (including Python `http.client` client overhead, 50-request warmup per endpoint; 1,000 timed requests for single-client latency, followed by 10,000+ total requests for post-benchmark RSS):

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
BENCH_DIR="$(mktemp -d)"
trap 'rm -rf "$BENCH_DIR"' EXIT

python3 - ./target/quickstart "$BENCH_DIR/bench.sqlite" <<'PY'
import http.client, json, os, socket, subprocess, sys, time

bin_path, db_path = sys.argv[1], sys.argv[2]
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
    if probe.connect_ex(("127.0.0.1", 3000)) == 0:
        sys.exit("port 3000 is already in use; stop the existing server before running the benchmark")

env = os.environ.copy()
env["BLOOD_AUTH_SECRET"] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
env["BLOOD_AUTH_SQLITE_PATH"] = db_path

t_boot = time.perf_counter()
proc = subprocess.Popen([bin_path], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    ready = False
    for _ in range(500):
        if proc.poll() is not None:
            sys.exit(f"quickstart exited early with code {proc.returncode}")
        try:
            c = http.client.HTTPConnection("127.0.0.1", 3000, timeout=1)
            c.request("GET", "/api/me")
            c.getresponse().read()
            c.close()
            ready = True
            break
        except Exception:
            time.sleep(0.002)
    if not ready:
        sys.exit("timed out waiting for quickstart on 127.0.0.1:3000")
    print(f"cold_start_ms: {(time.perf_counter() - t_boot) * 1000.0:.2f}")

    def rss_mb(pid: int) -> float:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
        return 0.0

    print(f"idle_rss_mb: {rss_mb(proc.pid):.2f}")

    c = http.client.HTTPConnection("127.0.0.1", 3000, timeout=5)
    body = json.dumps({"email": "bench@example.com", "password": "CorrectHorseBatteryStaple1!", "name": "Bench"})
    t_su = time.perf_counter()
    c.request("POST", "/api/auth/email-password/sign-up", body=body, headers={"Content-Type": "application/json", "Origin": "http://localhost:3000"})
    r = c.getresponse()
    token = json.loads(r.read())["token"]
    print(f"signup_argon2id_ms: {(time.perf_counter() - t_su) * 1000.0:.2f}")
    cookie = "; ".join(v.split(";", 1)[0] for k, v in r.getheaders() if k.lower() == "set-cookie")

    for label, path, hdrs in [
        ("cookie_cache", "/api/auth/session", {"Cookie": cookie}),
        ("db_lookup", "/api/me", {"Authorization": f"Bearer {token}"}),
    ]:
        for _ in range(50):
            c.request("GET", path, headers=hdrs); c.getresponse().read()
        n = 5000
        lats = []
        t0 = time.perf_counter()
        for _ in range(n):
            t1 = time.perf_counter()
            c.request("GET", path, headers=hdrs)
            resp = c.getresponse()
            resp.read()
            assert resp.status == 200
            lats.append((time.perf_counter() - t1) * 1000.0)
        elapsed = time.perf_counter() - t0
        lats.sort()
        print(f"{label}: {n/elapsed:.0f} req/s, p50={lats[int(n*0.50)]:.3f}ms, p95={lats[int(n*0.95)]:.3f}ms, p99={lats[int(n*0.99)]:.3f}ms")
    print(f"post_bench_rss_mb: {rss_mb(proc.pid):.2f}")
finally:
    proc.terminate()
    proc.wait(timeout=5)
PY
```
