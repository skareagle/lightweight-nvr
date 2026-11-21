"""Tests for chunked AEAD encryption, random-access reads, salvage, SecretsVault, and scrypt."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from nvr.config import check_file_permissions
from nvr.crypto import (
    CorruptSegmentError,
    IntegrityError,
    SecretsVault,
    SegmentCryptoReader,
    SegmentCryptoWriter,
    generate_master_key,
    hash_password,
    load_master_key,
    save_master_key,
    verify_password,
)


@pytest.mark.parametrize(
    "payload_len",
    [0, 1, 4095, 4096, 4097, 4096 * 3 + 123],
)
def test_segment_crypto_roundtrip_and_ranges(tmp_path: Path, payload_len: int) -> None:
    key = generate_master_key()
    chunk_size = 4096
    plaintext = os.urandom(payload_len)
    seg_path = tmp_path / "seg.nvr.enc"

    writer = SegmentCryptoWriter(
        seg_path,
        key,
        camera_id="cam1",
        segment_id="seg1",
        chunk_size=chunk_size,
    )
    assert not hasattr(writer, "seek")

    # Write in irregular pieces
    pos = 0
    step = 777
    while pos < len(plaintext):
        writer.write(plaintext[pos : pos + step])
        pos += step
    res = writer.finalize()

    assert res.plaintext_size == payload_len
    assert os.stat(seg_path).st_mode & 0o777 == 0o600

    with SegmentCryptoReader(seg_path, key) as reader:
        assert reader.plaintext_size == payload_len
        recovered = b"".join(reader.iter_all())
        assert recovered == plaintext

        if payload_len > 0:
            # Arbitrary range reads
            cases = [
                (0, 0),
                (payload_len - 1, payload_len - 1),
                (0, payload_len - 1),
            ]
            if payload_len > 5000:
                cases.append((3500, 4500))
                cases.append((chunk_size - 1, chunk_size + 5))
            for start, end in cases:
                got = b"".join(reader.iter_range(start, end))
                assert got == plaintext[start : end + 1]


def test_tamper_and_truncation_detection(tmp_path: Path) -> None:
    key = generate_master_key()
    seg_path = tmp_path / "tamper.nvr.enc"
    payload = os.urandom(4096 * 2 + 500)

    writer = SegmentCryptoWriter(seg_path, key, "cam1", "seg1", chunk_size=4096)
    writer.write(payload)
    writer.finalize()

    # Wrong master key fails AEAD authentication
    wrong_key = generate_master_key()
    with SegmentCryptoReader(seg_path, wrong_key) as r_bad:
        with pytest.raises(IntegrityError):
            list(r_bad.iter_all())

    # Flip 1 byte near end of ciphertext
    raw = bytearray(seg_path.read_bytes())
    raw[-10] ^= 0x01
    tampered_path = tmp_path / "flipped.nvr.enc"
    tampered_path.write_bytes(raw)
    with SegmentCryptoReader(tampered_path, key) as r_flip:
        with pytest.raises(IntegrityError):
            list(r_flip.iter_all())

    # Truncate final chunk so chunk 1 becomes the last chunk (with is_final=0 AAD -> mismatch!)
    raw_orig = seg_path.read_bytes()
    with SegmentCryptoReader(seg_path, key) as r_info:
        hdr_len = len(r_info._raw_header)
    enc_chunk_len = 4096 + 16
    truncated_path = tmp_path / "truncated_boundary.nvr.enc"
    truncated_path.write_bytes(raw_orig[: hdr_len + enc_chunk_len * 2])
    with SegmentCryptoReader(truncated_path, key) as r_trunc:
        with pytest.raises(IntegrityError):
            list(r_trunc.iter_all(salvage=False))

    # Truncate 5 bytes off last chunk -> tag mismatch (IntegrityError on read)
    mid_path = tmp_path / "truncated_mid.nvr.enc"
    mid_path.write_bytes(raw_orig[:-5])
    with SegmentCryptoReader(mid_path, key, salvage=False) as r_mid:
        with pytest.raises(IntegrityError):
            list(r_mid.iter_all(salvage=False))

    # Truncate leaving < 16 bytes in trailing chunk -> CorruptSegmentError on open
    short_path = tmp_path / "truncated_short.nvr.enc"
    short_path.write_bytes(raw_orig[:-505])
    with pytest.raises(CorruptSegmentError):
        SegmentCryptoReader(short_path, key, salvage=False)


def test_salvage_unclosed_part_file(tmp_path: Path) -> None:
    key = generate_master_key()
    part_path = tmp_path / "crash.nvr.enc.part"
    payload = os.urandom(4096 * 2 + 300)

    writer = SegmentCryptoWriter(part_path, key, "cam1", "seg_crash", chunk_size=4096)
    writer.write(payload)
    # Simulate sudden crash without calling finalize()
    writer.abort()

    # Normal reader rejects unsealed last chunk (is_final=0 instead of 1)
    with SegmentCryptoReader(part_path, key, salvage=False) as reader_strict:
        with pytest.raises(IntegrityError):
            list(reader_strict.iter_all())

    # Salvage reader recovers the 2 complete 4096-byte chunks
    with SegmentCryptoReader(part_path, key, salvage=True) as reader_salvage:
        recovered = b"".join(reader_salvage.iter_all(salvage=True))
    assert recovered == payload[: 4096 * 2]


def test_master_key_permissions_and_vault(tmp_path: Path) -> None:
    key_path = tmp_path / "master.key"
    key = generate_master_key()
    save_master_key(key_path, key)
    assert load_master_key(key_path) == key

    # Insecure permissions rejected
    os.chmod(key_path, 0o644)
    with pytest.raises(PermissionError):
        check_file_permissions(key_path)
    os.chmod(key_path, 0o600)

    vault_path = tmp_path / "secrets.enc"
    vault = SecretsVault(vault_path, key)
    assert vault.list_refs() == []
    vault.set("front_door", "cam_admin", "s3cr3t!Pass")
    assert os.stat(vault_path).st_mode & 0o777 == 0o600
    assert vault.list_refs() == ["front_door"]
    assert vault.get("front_door") == ("cam_admin", "s3cr3t!Pass")
    assert vault.delete("front_door") is True
    assert vault.get("front_door") is None

    # Wrong key fails vault decryption
    vault.set("back_door", "u", "p")
    bad_vault = SecretsVault(vault_path, generate_master_key())
    with pytest.raises(IntegrityError):
        bad_vault.get("back_door")


def test_scrypt_password_hashing() -> None:
    hashed = hash_password("correct horse battery staple")
    assert hashed.startswith("scrypt$")
    assert verify_password("correct horse battery staple", hashed) is True
    assert verify_password("wrong password", hashed) is False
    assert verify_password("x", "invalid-format") is False
