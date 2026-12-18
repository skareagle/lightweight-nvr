# Local NVR

A barebones, security-focused local Network Video Recorder (NVR) for continuously recording RTSP camera streams, encrypting footage at rest, verifying tamper-evident integrity, and browsing or exporting clips locally.

## Features

- **24/7 Zero-Transcode RTSP Capture**: Connects over RTSP (`tcp` or `udp`) in-process via PyAV (`av`) and remuxes packets directly into fragmented MP4 (`frag_keyframe+empty_moov+default_base_moof`), rotating cleanly on video keyframes with automatic exponential-backoff reconnects (`1s`–`30s`).
- **Streaming AEAD Encryption at Rest (`NVRENC01`)**: Plaintext video never touches disk during recording; each segment is encrypted in-memory chunk by chunk before writing.
- **Tamper-Evident Hash Chains**: Every segment appends to a per-camera HMAC-SHA256 chain in SQLite (`WAL`, `synchronous=FULL`), retaining pruned tombstones so chain continuity remains verifiable from `GENESIS`.
- **Rolling Retention & Clip Pinning**: Automatic pruning by per-camera age, per-camera storage cap, global storage cap, and filesystem free-space floor—while pinned clips are never deleted.
- **Keyframe Motion Tagging & Filtering**: Lightweight in-process keyframe motion detector (`80×45` area-averaged grayscale background model) tags 24/7 clips with motion badges and peak scores for one-click `Motion only` filtering (`--motion` in CLI).
- **On-Demand Live View**: Authenticated multi-camera live dashboard stream (`/api/cameras/{id}/live.mjpeg`) tapping packets from the existing RTSP recorder connection—no duplicate camera RTSP sessions and zero decoder CPU when no viewer tab is active.
- **In-Browser Camera Onboarding & Hot-Start**: Add or remove RTSP cameras directly from the Web UI (`+ Add Camera`) with built-in TP-Link Tapo (`/stream1` & `/stream2`, AAC audio) and Custom RTSP presets, one-click live stream probing, automatic `SecretsVault` (`secrets.enc`) encryption of credentials, and live hot-start/hot-stop recording without restarting the NVR.
- **Authenticated Local Web UI + CLI**: Local HTTPS dashboard (`127.0.0.1:8443` by default) with HTTP `206` Range playback directly from encrypted segments, plus a full Typer CLI.
- **Fast Scrubbing & Continuous Playback UX**: Browse clips in local timezone (with UTC hover tooltips), filter by `From`/`To` date-time ranges with paginated segment tables, jump directly to intra-clip motion events via `M:SS` timestamp chips, scrub at `1x`/`2x`/`4x` speed, and continuously auto-advance across chronological camera clips.

## Requirements

- **Python** `>= 3.12`
- **`uv`** package manager
- No external `ffmpeg` binary is required on the host—PyAV bundles the FFmpeg libraries in-process.

## Quickstart

1. Install dependencies:

```bash
uv sync
```

2. Initialize storage, master key, self-signed TLS certificate, database, and admin login:

```bash
uv run nvr init --data-dir ./nvr-data
```

This creates `./nvr-data` (`0700`) containing `config.toml`, `master.key`, `cert.pem`, `key.pem`, and `nvr.db` (all `0600`), plus `recordings/` (`0700`).

3. Start the NVR and onboard cameras directly in the Web UI (`+ Add Camera` on `https://127.0.0.1:8443` supports IP/preset URL building, stream probing, vault encryption, and live hot-start), or configure via the CLI (never put passwords inside `rtsp_url` in `config.toml`):

```bash
uv run nvr --config ./nvr-data/config.toml secret set front_door --username camuser
uv run nvr --config ./nvr-data/config.toml camera add \
  --id front_door \
  --name "Front Door" \
  --url "rtsp://192.168.1.50:554/stream1" \
  --secret-ref front_door \
  --segment-seconds 300
```

4. Probe RTSP connectivity and detected codecs:

```bash
uv run nvr --config ./nvr-data/config.toml camera test front_door
```

5. Start the recorder daemon and local HTTPS dashboard (`https://127.0.0.1:8443`):

```bash
uv run nvr --config ./nvr-data/config.toml run
```

## Security Model & On-Disk Layout

- **No Subprocess Credential Exposure**: RTSP connections run in-process via PyAV rather than spawning an `ffmpeg` subprocess, keeping RTSP credentials out of `/proc/<pid>/cmdline` and `ps`.
- **Chunked AES-256-GCM Segments (`NVRENC01`)**:
  - Each segment generates a random 32-byte salt and 8-byte nonce prefix, deriving a per-segment 256-bit key via HKDF-SHA256 (`nvr-seg-v1|<camera_id>|<segment_id>`) from `master.key`.
  - Plaintext fMP4 bytes are encrypted in 64 KiB chunks (`chunk_size = 65536` default) with unique chunk nonces (`nonce_prefix || chunk_idx`) and AAD binding the header, chunk index, and `is_final` flag (detecting truncation or chunk substitution).
  - Decryption supports O(1) random-access chunk seeking for browser HTTP `206 Partial Content` Range streaming.
- **Tamper-Evident Metadata Chains**:
  - `nvr.db` derives an integrity key via HKDF-SHA256 (`nvr-chain-v1`) and computes an HMAC-SHA256 link across camera ID, sequence number, segment ID, timestamps, sizes, ciphertext/plaintext SHA-256 digests, and `prev_chain_hash`.
  - When rolling retention or manual deletion removes a segment file, its row transitions to `status='pruned'` so chain verification from `GENESIS` remains unbroken.
- **Credential & Secret Hygiene**:
  - `CameraConfig` rejects embedded `user:pass@` credentials in `rtsp_url`. Credentials come from `secrets.enc` (`NVRSEC01`, encrypted with HKDF-derived `nvr-secrets-v1` key) or environment variables.
  - `SecretScrubFilter` redacts `rtsp://user:pass@` patterns and registered secret values across log messages and tracebacks.
  - Key, secret, config, DB, and recording files enforce `0600` permissions; NVR data directories enforce `0700`.
- **Hardened Local Web UI**:
  - Binds to `127.0.0.1:8443` with auto-generated ECDSA P-256 self-signed TLS (`--no-tls` optional).
  - Uses `scrypt` (`n=32768, r=8, p=1`) password hashing, sliding-window per-IP login rate limiting (`429`), SHA-256-hashed server sessions, `HttpOnly; SameSite=Strict; Secure` cookies, `X-NVR-CSRF` validation on all mutations, strict Content-Security-Policy (`default-src 'self'`), `Cache-Control: no-store` on `/api/*`, and zero external CDN assets.

> [!IMPORTANT]
> **Back up `master.key` offline.** Without `master.key`, encrypted `.nvr.enc` recordings and `secrets.enc` cannot be decrypted or verified.

### Data Directory Layout

```text
nvr-data/                  (0700)
├── config.toml            (0600) NVR configuration (credential-free RTSP URLs)
├── master.key             (0600) 256-bit master key (hex)
├── secrets.enc            (0600) AEAD-encrypted camera credentials vault
├── cert.pem / key.pem     (0600) Self-signed TLS cert and ECDSA private key
├── nvr.db                 (0600) SQLite WAL database (segments, chains, camera state, sessions)
└── recordings/            (0700)
    └── <camera_id>/YYYY/MM/DD/<segment_id>.nvr.enc  (0600)
```

## Configuration & Environment Variables

See [`config.example.toml`](config.example.toml) for all TOML options (`storage`, `security`, `web`, and `[[cameras]]`).

Supported environment variables:

- `NVR_CONFIG`: Default config file path when `--config` / `-c` is not passed (defaults to `./config.toml`).
- `NVR_MASTER_KEY`: 32-byte master key as 64 hex characters or URL-safe base64 (overrides key file).
- `NVR_MASTER_KEY_FILE`: Path to a `0600` master key file.
- `NVR_CAM_<UPPER_ID>_USER` / `NVR_CAM_<UPPER_ID>_PASS`: Per-camera RTSP credential overrides in memory (non-alphanumeric characters in camera ID map to `_`).

## Operations

### Rolling Retention & Clip Pinning

Retention runs periodically (`retention_interval_sec = 60` default) and on demand via `nvr prune`:

1. Prunes unpinned clips older than camera `max_age_days` (or `default_max_age_days`).
2. Enforces per-camera `max_storage_gb` (or `default_max_camera_gb`).
3. Enforces global `max_total_gb`.
4. Enforces filesystem `min_free_gb`. If free space drops below `min_free_gb` and only pinned clips remain, pinned footage is **never** deleted—recording pauses (`paused_disk`) until space is freed.

Pin or unpin important clips via the Web UI or CLI:

```bash
uv run nvr --config ./nvr-data/config.toml pin <segment_id> --note "package delivery"
uv run nvr --config ./nvr-data/config.toml unpin <segment_id>
```

### Integrity Verification

Verify per-camera HMAC-SHA256 chains, file presence, SHA-256 digests, and check for untracked orphan files:

```bash
uv run nvr --config ./nvr-data/config.toml verify
```

Add `--deep` to also decrypt and verify every AEAD chunk and plaintext SHA-256 of all active segments:

```bash
uv run nvr --config ./nvr-data/config.toml verify --deep
```

### Exporting & Crash Salvage

Decrypt a segment to a standard MP4 file (`--faststart` relocates the `moov` atom to the front for broad player compatibility):

```bash
uv run nvr --config ./nvr-data/config.toml export <segment_id> -o clip.mp4 --faststart
```

On startup after an unclean shutdown, leftover `.part` files are automatically registered with `status='incomplete'`. Use `--salvage` to recover all intact AEAD chunks written before the crash:

```bash
uv run nvr --config ./nvr-data/config.toml export <segment_id> -o salvaged.mp4 --salvage
```

## CLI Reference

Global option: `--config, -c PATH`

- `nvr init [--data-dir PATH] [--no-tls] [--admin-user admin] [--admin-password-env VAR]`
- `nvr run [--no-web] [--no-recorder]`
- `nvr camera add --id ID --name NAME --url URL [--secret-ref REF] [--transport tcp|udp] [--segment-seconds N] [--audio-mode copy|aac|none] [--max-age-days D] [--max-storage-gb G] [--disabled]`
- `nvr camera list`
- `nvr camera remove <camera_id>`
- `nvr camera test <camera_id>`
- `nvr secret set <ref> [--username USER] [--password-env VAR]`
- `nvr secret list`
- `nvr secret delete <ref>`
- `nvr user passwd [--username admin] [--password-env VAR]`
- `nvr status`
- `nvr list [--camera ID] [--pinned] [--motion] [--include-pruned] [--limit N]`
- `nvr pin <segment_id> [--note TEXT]`
- `nvr unpin <segment_id>`
- `nvr export <segment_id> -o <out.mp4> [--faststart] [--salvage]`
- `nvr verify [--camera ID] [--deep]`
- `nvr prune [--dry-run]`
- `nvr systemd-unit [--user USER] [--config-path PATH]`

## Running as a Systemd Service

Generate a hardened systemd unit (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `UMask=0077`):

```bash
uv run nvr systemd-unit --user nvr --config-path /etc/nvr/config.toml
```

Update `ReadWritePaths` in the generated unit if your `data_dir` or `recordings_dir` lives outside `/etc/nvr`.

## Running Tests

The test suite includes unit tests and an in-process RFC 2326 RTSP-over-TCP test server exercising Digest auth, encrypted recording, reconnects, crash salvage, retention, Web UI range streaming, and integrity verification:

```bash
uv run pytest -v
```
