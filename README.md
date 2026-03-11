# Torrust — Zero-Trust Tor SOCKS5 & DNS Proxy (Arti)

Torrust is a **minimal, zero-trust Tor proxy** written in Rust using **Arti (Tor in Rust)**.  
It provides:

- SOCKS5 proxy over Tor
- DNS-over-Tor (TCP)
- Optional low-volume chaff traffic
- Memory-only, ephemeral operation
- Hardened container-first deployment

Torrust is designed to be **boring, conservative, and auditable**, prioritizing **anonymity set size and fingerprint resistance** over cleverness.

---

## ✨ Features

- 🔐 **Embedded Tor (Arti)** — no external `tor` daemon
- 🧠 **Zero-trust design**
  - Non-root execution
  - Read-only root filesystem
  - No persistent state
- 🧪 **Memory-only operation**
  - Tor state & cache on `tmpfs`
  - No disk writes
- 🌐 **SOCKS5 proxy**
  - TCP only
  - No UDP leaks
- 🔎 **DNS over Tor**
  - Onion resolver preferred
  - Single clearnet fallback
  - TCP only (RFC 7766)
- 🎭 **Optional chaff traffic**
  - Low-volume
  - Non-deterministic timing
  - Designed to avoid fingerprinting
- 🐳 **Container-ready**
  - Docker & docker-compose friendly
  - AppArmor / seccomp compatible

---

## ❗ Non-Goals (Important)

Torrust **does NOT**:

- Hide browser fingerprints
- Defeat a global passive adversary
- Imitate real user browsing
- Add heavy fake traffic
- Guarantee anonymity on its own

Anonymity depends on **how you use it**.

---

## 🧠 Threat Model (High-Level)

Torrust assumes:

- The host kernel is trusted
- Tor entry guards are not globally compromised
- Exit nodes may be hostile
- Network observers may attempt timing correlation

Defenses focus on:

- Minimizing distinguishability
- Avoiding unique behavior
- Avoiding persistent identifiers
- Keeping behavior common and boring

---

## 🔒 Security & Privacy Design

### Filesystem & Memory
- Root filesystem is **read-only**
- Tor state and cache live on **`tmpfs`**
- No persistent identifiers
- All memory wiped on container exit

### DNS
- DNS queries are forwarded **over Tor**
- Primary: `.onion` DNS resolvers
- Fallback: single clearnet resolver (`1.1.1.1`)
- Resolver chosen **once per boot**
- TCP only (no UDP leaks)
- No DoH (to avoid protocol fingerprinting)

### Chaff (Optional)
- Disabled by default
- Low-volume background HTTPS requests
- Small pool of boring, static domains
- Wide timing jitter
- No attempt to mimic real browsing
- Designed to reduce timing confidence, not hide destinations

---

## 📦 Configuration

Configuration is done via environment variables.

### Network
```env
COMMON_SOCKS_PROXY_PORT=9150
COMMON_DNS_PROXY_PORT=5353
```

## 🔐 Security

```env
SECMEM_STRICT=1          # Enforce strict zero-trust checks
TORGO_ENABLE_CHAFF=0     # Enable background chaff (optional)
```

## 🪵 Logging
RUST_LOG=info
# For debugging only:
# RUST_LOG=debug,arti=debug


⚠️ Do not use debug logging in production.

 ## 🚀 Running with Docker

Example docker-compose snippet:

```
services:
  torrust:
    image: ghcr.io/myhme/torrust:latest
    user: "10001"
    read_only: true
    cap_drop:
      - ALL
    cap_add:
      - IPC_LOCK
    tmpfs:
      - /var/lib/tor/state:size=64m,uid=10001,gid=10001,mode=0700
      - /tmp:size=16m,uid=10001,gid=10001,mode=1777
    environment:
      - COMMON_SOCKS_PROXY_PORT=9150
      - COMMON_DNS_PROXY_PORT=5353
      - SECMEM_STRICT=1
      - TORGO_ENABLE_CHAFF=0
    security_opt:
      - no-new-privileges:true
```
🧪 Health Check

Torrust supports a minimal self-check:

/torrust --selfcheck


This verifies Tor bootstrap without starting proxy services.

 ## 🧰 Building from Source
cargo build --release

# Context Context: Project "TorRust Paranoia"
I am building a highly hardened, Zero-Trust Tor SOCKS5 proxy in Rust using the `arti-client` crate. It runs inside a locked-down Alpine Linux Docker container on a VPS. My local Windows machine connects to it using `stunnel` over a WireGuard tunnel. 

The architecture operates under a strict "Paranoia Tier" threat model, assuming the VPS host is hostile.

### Core Security Architecture:
* **mTLS (Mutual TLS) with Ephemeral Keys:** The SOCKS proxy requires strictly verified client certificates using `tokio-rustls` and `WebPkiClientVerifier`. Certificates are rotated every 72 hours. Unauthorized probes are instantly dropped.
* **Process & Memory Hardening (Kernel Level):** Uses `libc` and `rlimit` to enforce `mlockall` (preventing physical RAM from paging to VPS swap), disables core dumps, blocks `ptrace` via `PR_SET_DUMPABLE=0`, and enforces `PR_SET_NO_NEW_PRIVS`. 
* **Heap Anti-Forensics:** Uses the Microsoft `mimalloc` secure global allocator. The `zeroize` crate is aggressively applied to all SOCKS headers, domain strings, auth credentials, and data buffers immediately after use to scrub memory fragments.
* **Domain-Based Auto-Isolation:** If the client does not provide SOCKS authentication, the proxy hashes the target domain and generates a unique Tor `IsolationToken` per domain. This forces different websites onto different Tor circuits automatically. Toggleable via `AUTO_ISOLATE_DOMAINS` environment variable.
* **Mechanized Cover Traffic (Chaff):** An optional background task that sends exactly 1024 bytes of traffic to a static onion address every 60 seconds. Designed to be mathematically boring and avoid unique "human" statistical fingerprinting.
* **Ephemeral State:** All Tor state, cache, and mTLS certificates are stored exclusively on a `tmpfs` RAM disk on the VPS. 
* **Zero-Disk Logging:** Uses `tracing_subscriber` with `EnvFilter`. In production (`RUST_LOG=warn`), domain routing logs are suppressed so nothing is written to the Docker daemon logs.
* **Automation:** A Windows `.bat` script automates the 3-day OpenSSL key rotation, pushes the keys to the VPS RAM disk via `scp`, enforces strict Linux permissions (`chown 10001:10001`, `chmod 400/444`) via `ssh`, and restarts the Docker container.

Please adopt a highly secure, zero-trust mindset for all future code suggestions in this chat. Avoid any implementations that could leak metadata to the host disk or bypass memory scrubbing.

Static builds (musl)
RUSTFLAGS="-C target-feature=+crt-static" \
cargo build --release --target aarch64-unknown-linux-musl

## ⚠️ Operational Guidance

For best anonymity:

Use a hardened browser (e.g. Tor Browser)

Avoid logging into identifying accounts

Do not install extensions

Avoid long-lived sessions

Do not increase chaff volume

Keep behavior boring

## 🧾 Auditing Notes

Torrust intentionally avoids:

complex heuristics

adaptive behavior

dynamic configuration

protocol diversity

This makes the system easier to audit and reason about.

## 📜 License

Licensed under the MIT License.

## Production Hardening (2026-03)

### 1) Pin image by digest

Do not deploy `:latest`. Use a pinned digest in `.env`:

```env
TORRUST_IMAGE=ghcr.io/myhme/torrust@sha256:d9dcac503a220b6135ed889372e21f06a716ea7400027fc5005a5a1b8eee2873
```

Then run:

```sh
docker compose --env-file .env up -d
```

### 2) Enforce cert RAM-disk permissions

Before starting containers:

```sh
sudo ./scripts/enforce_ramdisk_certs.sh /mnt/ramdisk_certs 10001 10001
```

Required permissions:

- `/mnt/ramdisk_certs` -> `0700`
- `/mnt/ramdisk_certs/tls.key` -> `0400`
- `/mnt/ramdisk_certs/tls.crt` -> `0444`
- `/mnt/ramdisk_certs/ca.crt` -> `0444`

In strict mode the process validates these and exits on mismatch.

### 3) Canary rollout

Start canary first:

```sh
docker compose --env-file .env --profile canary up -d torrust-canary
docker logs --tail=200 torrust-canary
```

If healthy, deploy primary:

```sh
docker compose --env-file .env up -d torrust
```

### 4) Continuous supply-chain checks

The workflow `.github/workflows/supply-chain-security.yml` adds:

- scheduled Trivy HIGH/CRITICAL scans
- cosign verification of pinned digest
