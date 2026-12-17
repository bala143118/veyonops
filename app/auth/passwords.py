"""
VEYON OPS - Password Security
Implements Argon2id hashing with memory-hard parameters (argon2-cffi).
"""

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

# Standard OWASP recommended Argon2id parameters
_ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MB
    parallelism=4,
    hash_len=32,
    salt_len=16,
)


def hash_password(password: str) -> str:
    """Hash password using Argon2id with unique random salt."""
    return _ph.hash(password)


def verify_password(hash_str: str, candidate_password: str) -> bool:
    """Verify password hash against candidate in constant time."""
    try:
        return _ph.verify(hash_str, candidate_password)
    except (VerifyMismatchError, Exception):
        return False
