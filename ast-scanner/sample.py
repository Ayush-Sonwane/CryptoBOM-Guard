import hashlib

# hashlib.md5("ignored comment")
def make_hashes(data):
    h1 = hashlib.sha256(data.encode()).hexdigest()
    h2 = hashlib.sha256(data.encode()).hexdigest()
    h3 = hashlib.sha256(data.encode()).hexdigest()
    return h1, h2, h3
