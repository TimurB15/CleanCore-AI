import hashlib

from cleancore.inspection.hashing import hash_bytes, hash_file


def test_hash_bytes_known_vectors():
    h = hash_bytes(b"abc")
    assert h["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert h["sha1"] == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert h["sha512"].startswith("ddaf35a193617aba")
    assert set(h) == {"sha256", "sha512", "sha1"}


def test_hash_empty():
    assert hash_bytes(b"")["sha256"] == hashlib.sha256(b"").hexdigest()


def test_hash_file_streams_large_file(tmp_path):
    data = bytes(range(256)) * 9000  # > 2 MiB, crosses chunk boundaries
    p = tmp_path / "big.bin"
    p.write_bytes(data)
    assert hash_file(p) == hash_bytes(data)
    assert hash_file(str(p)) == hash_bytes(data)
