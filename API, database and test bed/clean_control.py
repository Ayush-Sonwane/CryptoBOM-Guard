"""Clean control: no cryptographic primitive is intentionally used here."""

def normalize_username(username: str) -> str:
    return username.strip().lower()
