"""AEAD chunked segment encryption, key derivation, secrets vault, and password hashing."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from nvr.config import atomic_write_bytes, check_file_permissions, ensure_secure_dir

SEGMENT_MAGIC = b"NVRENC01"
SEGMENT_VERSION = 1
HEADER_FIXED_STRUCT = struct.Struct(">8sBI32s8sH")
CHUNK_AAD_STRUCT = struct.Struct(">IB")
GCM_TAG_SIZE = 16

SECRETS_MAGIC = b"NVRSEC01"
SECRETS_NONCE_SIZE = 12

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


class IntegrityError(Exception):
    """Raised when cryptographic authentication or integrity verification fails."""


class CorruptSegmentError(IntegrityError):
    """Raised when an encrypted segment container is malformed or truncated."""


def generate_master_key() -> bytes:
    """Return a fresh 256-bit random master key."""
    return os.urandom(32)


def _decode_master_key_bytes(raw: bytes) -> bytes:
    if len(raw) == 32:
        return raw
    text = raw.decode("ascii").strip()
    if len(text) == 64:
        key = bytes.fromhex(text)
        if len(key) == 32:
            return key
    try:
        decoded = base64.urlsafe_b64decode(text.encode("ascii"))
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    raise ValueError("Invalid master key material: expected 32 raw bytes, 64 hex chars, or base64")


def save_master_key(path: Path, key: bytes) -> None:
    """Persist a 32-byte master key with strict 0600 permissions."""
    if len(key) != 32:
        raise ValueError("Master key must be exactly 32 bytes")
    atomic_write_bytes(path, (key.hex() + "\n").encode("ascii"), mode=0o600)


def load_master_key(path: Path | None = None) -> bytes:
    """Load the 32-byte master key from env var or 0600 key file."""
    env_key = os.environ.get("NVR_MASTER_KEY")
    if env_key:
        return _decode_master_key_bytes(env_key.encode("ascii"))

    env_file = os.environ.get("NVR_MASTER_KEY_FILE")
    key_path = Path(env_file) if env_file else path
    if key_path is None:
        raise FileNotFoundError("No master key path provided and NVR_MASTER_KEY is unset")
    if not key_path.exists():
        raise FileNotFoundError(f"Master key file does not exist: {key_path}")
    check_file_permissions(key_path)
    return _decode_master_key_bytes(key_path.read_bytes())


def _hkdf_derive(master_key: bytes, salt: bytes | None, info: bytes, length: int = 32) -> bytes:
    if len(master_key) != 32:
        raise ValueError("Master key must be 32 bytes")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
    ).derive(master_key)


def derive_segment_key(master_key: bytes, salt: bytes, camera_id: str, segment_id: str) -> bytes:
    """Derive a per-segment 256-bit AES key."""
    info = f"nvr-seg-v1|{camera_id}|{segment_id}".encode("utf-8")
    return _hkdf_derive(master_key, salt=salt, info=info, length=32)


def derive_integrity_key(master_key: bytes) -> bytes:
    """Derive the HMAC key used for the tamper-evident segment chain."""
    return _hkdf_derive(master_key, salt=b"nvr-integrity-salt-v1", info=b"nvr-chain-v1", length=32)


def derive_secrets_key(master_key: bytes) -> bytes:
    """Derive the AES key used for the local camera secrets vault."""
    return _hkdf_derive(master_key, salt=b"nvr-secrets-salt-v1", info=b"nvr-secrets-v1", length=32)


@dataclass(frozen=True)
class SegmentHeader:
    """Parsed header of an NVRENC01 encrypted segment file."""

    version: int
    chunk_size: int
    salt: bytes
    nonce_prefix: bytes
    meta: dict[str, Any]

    def to_bytes(self) -> bytes:
        meta_bytes = json.dumps(self.meta, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if len(meta_bytes) > 65535:
            raise ValueError("Segment metadata exceeds 65535 bytes")
        fixed = HEADER_FIXED_STRUCT.pack(
            SEGMENT_MAGIC,
            self.version,
            self.chunk_size,
            self.salt,
            self.nonce_prefix,
            len(meta_bytes),
        )
        return fixed + meta_bytes


def parse_header(fp: BinaryIO) -> tuple[SegmentHeader, bytes]:
    """Read and validate an NVRENC01 header from the current position of fp."""
    fixed = fp.read(HEADER_FIXED_STRUCT.size)
    if len(fixed) != HEADER_FIXED_STRUCT.size:
        raise CorruptSegmentError("Truncated segment header")
    magic, version, chunk_size, salt, nonce_prefix, meta_len = HEADER_FIXED_STRUCT.unpack(fixed)
    if magic != SEGMENT_MAGIC:
        raise CorruptSegmentError(f"Invalid segment magic: {magic!r}")
    if version != SEGMENT_VERSION:
        raise CorruptSegmentError(f"Unsupported segment version: {version}")
    if chunk_size < 4096 or chunk_size > 16 * 1024 * 1024:
        raise CorruptSegmentError(f"Invalid segment chunk_size: {chunk_size}")
    meta_bytes = fp.read(meta_len)
    if len(meta_bytes) != meta_len:
        raise CorruptSegmentError("Truncated segment metadata")
    try:
        meta = json.loads(meta_bytes.decode("utf-8"))
    except Exception as exc:
        raise CorruptSegmentError("Invalid segment JSON metadata") from exc
    if not isinstance(meta, dict) or "camera_id" not in meta or "segment_id" not in meta:
        raise CorruptSegmentError("Segment metadata missing camera_id or segment_id")
    header = SegmentHeader(
        version=version,
        chunk_size=chunk_size,
        salt=salt,
        nonce_prefix=nonce_prefix,
        meta=meta,
    )
    return header, fixed + meta_bytes


def _chunk_nonce(nonce_prefix: bytes, index: int) -> bytes:
    return nonce_prefix + struct.pack(">I", index)


def _chunk_aad(raw_header: bytes, index: int, is_final: int) -> bytes:
    return raw_header + CHUNK_AAD_STRUCT.pack(index, is_final)


@dataclass(frozen=True)
class SegmentWriteResult:
    """Cryptographic digests and byte counts produced when sealing a segment."""

    ciphertext_size: int
    plaintext_size: int
    ciphertext_sha256: str
    plaintext_sha256: str
    chunk_count: int


class SegmentCryptoWriter:
    """Non-seekable streaming AEAD writer for encrypted .nvr.enc segment files.

    Intentionally omits `seek()` and does not inherit from `io.IOBase`, forcing
    FFmpeg/PyAV into sequential fragmented MP4 output.
    """

    def __init__(
        self,
        path: Path,
        master_key: bytes,
        camera_id: str,
        segment_id: str,
        chunk_size: int = 65536,
        extra_meta: dict[str, Any] | None = None,
    ) -> None:
        self.path = path
        self.chunk_size = chunk_size
        self.camera_id = camera_id
        self.segment_id = segment_id

        salt = os.urandom(32)
        nonce_prefix = os.urandom(8)
        meta: dict[str, Any] = {"camera_id": camera_id, "segment_id": segment_id}
        if extra_meta:
            meta.update(extra_meta)

        self.header = SegmentHeader(
            version=SEGMENT_VERSION,
            chunk_size=chunk_size,
            salt=salt,
            nonce_prefix=nonce_prefix,
            meta=meta,
        )
        self._raw_header = self.header.to_bytes()
        dek = derive_segment_key(master_key, salt, camera_id, segment_id)
        self._aesgcm = AESGCM(dek)

        ensure_secure_dir(path.parent)
        self._fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        if os.name == "posix":
            os.fchmod(self._fd, 0o600)

        self._pt_hasher = hashlib.sha256()
        self._ct_hasher = hashlib.sha256()
        self._plaintext_size = 0
        self._ciphertext_size = 0
        self._chunk_idx = 0
        self._buf = bytearray()
        self._closed = False

        try:
            self._write_raw_ciphertext(self._raw_header)
        except Exception:
            self.abort()
            raise

    def _write_raw_ciphertext(self, data: bytes) -> None:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(self._fd, view[written:])
        self._ct_hasher.update(data)
        self._ciphertext_size += len(data)

    def _encrypt_and_write_chunk(self, pt_chunk: bytes, is_final: int) -> None:
        nonce = _chunk_nonce(self.header.nonce_prefix, self._chunk_idx)
        aad = _chunk_aad(self._raw_header, self._chunk_idx, is_final)
        ct_chunk = self._aesgcm.encrypt(nonce, pt_chunk, aad)
        self._write_raw_ciphertext(ct_chunk)
        self._chunk_idx += 1

    def write(self, data: bytes | bytearray | memoryview) -> int:
        """Buffer plaintext and encrypt complete chunks sequentially."""
        if self._closed:
            raise ValueError("Cannot write to closed SegmentCryptoWriter")
        raw = bytes(data) if not isinstance(data, bytes) else data
        if not raw:
            return 0
        self._pt_hasher.update(raw)
        self._plaintext_size += len(raw)
        self._buf.extend(raw)

        # Keep at least 1 byte buffered until finalize() when total > 0 so the final
        # chunk always gets authenticated with is_final=1.
        while len(self._buf) > self.chunk_size:
            pt_chunk = bytes(self._buf[: self.chunk_size])
            del self._buf[: self.chunk_size]
            self._encrypt_and_write_chunk(pt_chunk, is_final=0)
        return len(raw)

    def finalize(self) -> SegmentWriteResult:
        """Encrypt the final chunk (with is_final=1 AAD), fsync, and close."""
        if self._closed:
            raise ValueError("SegmentCryptoWriter already closed")
        try:
            final_pt = bytes(self._buf)
            self._buf.clear()
            self._encrypt_and_write_chunk(final_pt, is_final=1)
            os.fsync(self._fd)
        finally:
            self._closed = True
            os.close(self._fd)
        return SegmentWriteResult(
            ciphertext_size=self._ciphertext_size,
            plaintext_size=self._plaintext_size,
            ciphertext_sha256=self._ct_hasher.hexdigest(),
            plaintext_sha256=self._pt_hasher.hexdigest(),
            chunk_count=self._chunk_idx,
        )

    def abort(self) -> None:
        """Close underlying file descriptor without finalizing."""
        if not self._closed:
            self._closed = True
            try:
                os.close(self._fd)
            except OSError:
                pass


class PlaintextHashWriter:
    """Non-seekable streaming writer for optional unencrypted recording mode."""

    def __init__(self, path: Path) -> None:
        self.path = path
        ensure_secure_dir(path.parent)
        self._fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        if os.name == "posix":
            os.fchmod(self._fd, 0o600)
        self._hasher = hashlib.sha256()
        self._size = 0
        self._closed = False

    def write(self, data: bytes | bytearray | memoryview) -> int:
        if self._closed:
            raise ValueError("Cannot write to closed PlaintextHashWriter")
        raw = bytes(data) if not isinstance(data, bytes) else data
        if not raw:
            return 0
        view = memoryview(raw)
        written = 0
        while written < len(view):
            written += os.write(self._fd, view[written:])
        self._hasher.update(raw)
        self._size += len(raw)
        return len(raw)

    def finalize(self) -> SegmentWriteResult:
        if self._closed:
            raise ValueError("PlaintextHashWriter already closed")
        try:
            os.fsync(self._fd)
        finally:
            self._closed = True
            os.close(self._fd)
        digest = self._hasher.hexdigest()
        return SegmentWriteResult(
            ciphertext_size=self._size,
            plaintext_size=self._size,
            ciphertext_sha256=digest,
            plaintext_sha256=digest,
            chunk_count=1 if self._size > 0 else 0,
        )

    def abort(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                os.close(self._fd)
            except OSError:
                pass


class SegmentCryptoReader:
    """Random-access and streaming AEAD decryptor for .nvr.enc segment files."""

    def __init__(self, path: Path, master_key: bytes, salvage: bool = False) -> None:
        self.path = path
        self.salvage = salvage
        self._fp = path.open("rb")
        try:
            self.header, self._raw_header = parse_header(self._fp)
            self._header_len = len(self._raw_header)
            self.file_size = os.fstat(self._fp.fileno()).st_size
            payload_len = self.file_size - self._header_len
            self._enc_full_chunk_size = self.header.chunk_size + GCM_TAG_SIZE

            if payload_len < GCM_TAG_SIZE:
                if salvage:
                    self.total_chunks = 0
                    self.plaintext_size = 0
                    self._last_chunk_enc_len = 0
                else:
                    raise CorruptSegmentError("Encrypted segment payload is empty or truncated")
            else:
                full_chunks, rem_enc = divmod(payload_len, self._enc_full_chunk_size)
                if rem_enc == 0:
                    self.total_chunks = full_chunks
                    self._last_chunk_enc_len = self._enc_full_chunk_size
                    self.plaintext_size = full_chunks * self.header.chunk_size
                elif rem_enc < GCM_TAG_SIZE:
                    if salvage:
                        self.total_chunks = full_chunks
                        self._last_chunk_enc_len = self._enc_full_chunk_size if full_chunks > 0 else 0
                        self.plaintext_size = full_chunks * self.header.chunk_size
                    else:
                        raise CorruptSegmentError("Trailing encrypted chunk is truncated")
                else:
                    self.total_chunks = full_chunks + 1
                    self._last_chunk_enc_len = rem_enc
                    self.plaintext_size = (
                        full_chunks * self.header.chunk_size + (rem_enc - GCM_TAG_SIZE)
                    )

            dek = derive_segment_key(
                master_key,
                self.header.salt,
                str(self.header.meta["camera_id"]),
                str(self.header.meta["segment_id"]),
            )
            self._aesgcm = AESGCM(dek)
        except Exception:
            self._fp.close()
            raise

    def __enter__(self) -> SegmentCryptoReader:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        if not self._fp.closed:
            self._fp.close()

    def read_chunk(self, index: int, salvage: bool | None = None) -> bytes:
        """Read and authenticate a single plaintext chunk by zero-based index."""
        if index < 0 or index >= self.total_chunks:
            raise IndexError(f"Chunk index {index} out of range [0, {self.total_chunks})")
        use_salvage = self.salvage if salvage is None else salvage
        offset = self._header_len + index * self._enc_full_chunk_size
        length = (
            self._last_chunk_enc_len
            if index == self.total_chunks - 1
            else self._enc_full_chunk_size
        )
        self._fp.seek(offset)
        ct_chunk = self._fp.read(length)
        if len(ct_chunk) != length:
            raise CorruptSegmentError(f"Short read on chunk {index}")

        nonce = _chunk_nonce(self.header.nonce_prefix, index)
        is_last = index == self.total_chunks - 1
        aad = _chunk_aad(self._raw_header, index, 1 if is_last else 0)
        try:
            return self._aesgcm.decrypt(nonce, ct_chunk, aad)
        except InvalidTag as exc:
            if is_last and use_salvage:
                try:
                    fallback_aad = _chunk_aad(self._raw_header, index, 0)
                    return self._aesgcm.decrypt(nonce, ct_chunk, fallback_aad)
                except InvalidTag:
                    pass
            raise IntegrityError(f"AEAD authentication failed at chunk {index}") from exc

    def iter_all(self, salvage: bool | None = None) -> Iterator[bytes]:
        """Yield decrypted chunks sequentially from start to end."""
        for idx in range(self.total_chunks):
            yield self.read_chunk(idx, salvage=salvage)

    def iter_range(self, start: int, end: int) -> Iterator[bytes]:
        """Yield decrypted plaintext covering inclusive byte range [start, end]."""
        if self.plaintext_size == 0:
            return
        if start < 0 or end < start or end >= self.plaintext_size:
            raise ValueError(
                f"Invalid byte range [{start}, {end}] for plaintext_size={self.plaintext_size}"
            )
        chunk_size = self.header.chunk_size
        first_chunk = start // chunk_size
        last_chunk = end // chunk_size
        for idx in range(first_chunk, last_chunk + 1):
            pt = self.read_chunk(idx)
            chunk_start = start - idx * chunk_size if idx == first_chunk else 0
            chunk_end = (end - idx * chunk_size) + 1 if idx == last_chunk else len(pt)
            yield pt[chunk_start:chunk_end]


class SecretsVault:
    """AEAD-encrypted local JSON vault storing camera credentials at rest."""

    def __init__(self, path: Path, master_key: bytes) -> None:
        self.path = path
        self._aesgcm = AESGCM(derive_secrets_key(master_key))

    def _load_data(self) -> dict[str, dict[str, str]]:
        if not self.path.exists():
            return {}
        check_file_permissions(self.path)
        raw = self.path.read_bytes()
        if len(raw) < len(SECRETS_MAGIC) + SECRETS_NONCE_SIZE + GCM_TAG_SIZE:
            raise IntegrityError("Secrets vault file is truncated")
        if raw[: len(SECRETS_MAGIC)] != SECRETS_MAGIC:
            raise IntegrityError("Invalid secrets vault header")
        nonce_start = len(SECRETS_MAGIC)
        nonce = raw[nonce_start : nonce_start + SECRETS_NONCE_SIZE]
        ciphertext = raw[nonce_start + SECRETS_NONCE_SIZE :]
        try:
            plaintext = self._aesgcm.decrypt(nonce, ciphertext, SECRETS_MAGIC)
        except InvalidTag as exc:
            raise IntegrityError("Secrets vault decryption failed") from exc
        data = json.loads(plaintext.decode("utf-8"))
        if not isinstance(data, dict):
            raise IntegrityError("Corrupt secrets vault structure")
        return data

    def _save_data(self, data: dict[str, dict[str, str]]) -> None:
        plaintext = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
        nonce = os.urandom(SECRETS_NONCE_SIZE)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, SECRETS_MAGIC)
        atomic_write_bytes(self.path, SECRETS_MAGIC + nonce + ciphertext, mode=0o600)

    def get(self, ref: str) -> tuple[str, str] | None:
        """Return (username, password) for ref, or None if not present."""
        data = self._load_data()
        entry = data.get(ref)
        if not entry:
            return None
        return str(entry.get("username", "")), str(entry.get("password", ""))

    def set(self, ref: str, username: str, password: str) -> None:
        """Create or update credentials under ref."""
        data = self._load_data()
        data[ref] = {"username": username, "password": password}
        self._save_data(data)

    def delete(self, ref: str) -> bool:
        """Delete ref from vault; returns True if it existed."""
        data = self._load_data()
        if ref not in data:
            return False
        del data[ref]
        self._save_data(data)
        return True

    def list_refs(self) -> list[str]:
        """Return sorted list of stored secret reference names."""
        return sorted(self._load_data().keys())


def hash_password(password: str) -> str:
    """Hash a password with scrypt and a random 16-byte salt."""
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=64 * 1024 * 1024,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    try:
        scheme, n_str, r_str, p_str, salt_hex, digest_hex = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        n_val = int(n_str)
        r_val = int(r_str)
        p_val = int(p_str)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
    except Exception:
        return False

    actual = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n_val,
        r=r_val,
        p=p_val,
        maxmem=64 * 1024 * 1024,
        dklen=len(expected),
    )
    return hmac.compare_digest(actual, expected)
