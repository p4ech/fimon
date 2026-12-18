"""File hashing."""
import hashlib

CHUNK_SIZE = 1024 * 1024


def sha256_file(path):
    """Return the SHA-256 of a file, read in chunks so large files do not fill the memory."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()
