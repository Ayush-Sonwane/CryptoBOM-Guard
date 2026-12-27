"""LAB ONLY: labeled weak crypto sample for a code scanner."""
import hashlib

def legacy_password_digest(password: str) -> str:
    # EXPECTED FINDING: MD5 used for a password digest (do not use in production).
    return hashlib.md5(password.encode()).hexdigest()
