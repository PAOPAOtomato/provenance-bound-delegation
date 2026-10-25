"""Signing keys for delegation tokens.

The delegator's guard signs tokens with the private key; delegatees verify them with
the public key, so a delegatee can check a token but never mint one. The key pair is
generated locally on first use and must never be committed.
"""

from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# Relative paths in extension options are resolved against the repository root, so
# they do not depend on the directory an agent was started from.
REPO_ROOT = Path(__file__).resolve().parents[2]
PRIVATE_KEY_FILE = "delegation_private.pem"
PUBLIC_KEY_FILE = "delegation_public.pem"


def resolve_path(path: str | Path) -> Path:
    path = Path(path)
    return path if path.is_absolute() else REPO_ROOT / path


def ensure_keys(key_dir: Path) -> None:
    """Create the signing key pair once; later calls reuse it."""
    private_path = key_dir / PRIVATE_KEY_FILE
    public_path = key_dir / PUBLIC_KEY_FILE
    if private_path.exists() and public_path.exists():
        return
    key_dir.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


# Callers should load a key once and keep it: parsing an RSA private key checks it,
# which takes tens of milliseconds.
def load_private_key(key_dir: Path) -> rsa.RSAPrivateKey:
    ensure_keys(key_dir)
    key = serialization.load_pem_private_key((key_dir / PRIVATE_KEY_FILE).read_bytes(), None)
    assert isinstance(key, rsa.RSAPrivateKey)
    return key


def load_public_key(key_dir: Path) -> rsa.RSAPublicKey:
    path = key_dir / PUBLIC_KEY_FILE
    if not path.exists():
        raise FileNotFoundError(
            "Delegation key not found. Start the delegating agent with the "
            "delegation guard enabled first."
        )
    key = serialization.load_pem_public_key(path.read_bytes())
    assert isinstance(key, rsa.RSAPublicKey)
    return key
