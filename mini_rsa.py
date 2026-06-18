"""
mini_rsa.py — Simplified RSA with small primes
===============================================
This is an educational implementation.  Real RSA uses primes with
hundreds of digits.  Here we keep primes small so every step is
visible and easy to verify by hand.

Key concepts demonstrated:
  • Key generation  : choose p, q → n, φ(n), e, d
  • Encryption      : c = m^e mod n
  • Decryption      : m = c^d mod n
  • Signing         : s = hash^d mod n
  • Verification    : hash == s^e mod n
"""

import math
import random


# ── Primality helpers ─────────────────────────────────────────────────────────

def is_prime(n: int) -> bool:
    """Trial-division primality test (fine for small numbers)."""
    if n < 2:
        return False
    if n == 2:
        return True
    if n % 2 == 0:
        return False
    for i in range(3, int(n**0.5) + 1, 2):
        if n % i == 0:
            return False
    return True

def small_primes(min_val: int = 5, max_val: int = 100) -> list[int]:
    """Return all primes in [min_val, max_val]."""
    return [x for x in range(min_val, max_val + 1) if is_prime(x)]

def pick_two_primes(min_val: int = 5, max_val: int = 50) -> tuple[int, int]:
    """Pick two distinct primes at random from the pool."""
    pool = small_primes(min_val, max_val)
    p = random.choice(pool)
    pool.remove(p)
    q = random.choice(pool)
    return p, q


# ── Extended Euclidean / modular inverse ─────────────────────────────────────

def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Return (gcd, x, y) such that a*x + b*y = gcd."""
    if b == 0:
        return a, 1, 0
    g, x1, y1 = extended_gcd(b, a % b)
    return g, y1, x1 - (a // b) * y1

def mod_inverse(e: int, phi: int) -> int:
    """Return d such that e*d ≡ 1 (mod phi), or raise ValueError."""
    g, x, _ = extended_gcd(e, phi)
    if g != 1:
        raise ValueError(f"No modular inverse: gcd({e}, {phi}) = {g}")
    return x % phi


# ── Key generation ────────────────────────────────────────────────────────────

def generate_keypair(p: int = None, q: int = None) -> dict:
    """
    Generate a Mini-RSA key pair.

    Returns a dict with keys:
      public_key  : (e, n)
      private_key : (d, n)
      p, q, phi_n, e, d, n  (for transparency)
    """
    if p is None or q is None:
        p, q = pick_two_primes()
    assert is_prime(p) and is_prime(q), "p and q must be prime"
    assert p != q, "p and q must be distinct"

    n   = p * q
    phi = (p - 1) * (q - 1)

    # Choose e: 1 < e < phi, gcd(e, phi) == 1
    # Common choices: 3, 17, 65537 — pick the smallest that works
    e = 3
    while e < phi:
        if math.gcd(e, phi) == 1:
            break
        e += 2   # keep e odd

    d = mod_inverse(e, phi)

    return {
        "p": p, "q": q, "n": n, "phi_n": phi,
        "e": e, "d": d,
        "public_key":  (e, n),
        "private_key": (d, n),
    }


# ── Encrypt / Decrypt ─────────────────────────────────────────────────────────

def encrypt_int(m: int, public_key: tuple[int, int]) -> int:
    """Encrypt integer m with (e, n).  Requires 0 ≤ m < n."""
    e, n = public_key
    if not (0 <= m < n):
        raise ValueError(f"Message {m} out of range [0, {n-1}]")
    return pow(m, e, n)   # Python's pow() uses fast modular exponentiation

def decrypt_int(c: int, private_key: tuple[int, int]) -> int:
    """Decrypt ciphertext integer c with (d, n)."""
    d, n = private_key
    return pow(c, d, n)


# ── Sign / Verify ─────────────────────────────────────────────────────────────

def sign(hash_value: int, private_key: tuple[int, int]) -> int:
    """Sign hash_value with private key: s = hash^d mod n."""
    d, n = private_key
    return pow(hash_value, d, n)

def verify(signature: int, hash_value: int, public_key: tuple[int, int]) -> bool:
    """Verify: check that s^e mod n == hash_value."""
    e, n = public_key
    return pow(signature, e, n) == hash_value


# ── String helpers ────────────────────────────────────────────────────────────

def encrypt_string(message: str, public_key: tuple[int, int]) -> list[int]:
    """
    Encrypt each byte of a UTF-8 string separately.
    Works as long as each byte value < n  (guaranteed for our small-prime keys
    when n > 255, so choose p,q appropriately, e.g. p=17, q=19 → n=323).
    """
    e, n = public_key
    if n <= 255:
        raise ValueError(
            f"n={n} is too small to encrypt bytes (need n > 255). "
            "Choose larger primes, e.g. p=17, q=19."
        )
    return [encrypt_int(b, public_key) for b in message.encode()]

def decrypt_string(ciphertext_blocks: list[int], private_key: tuple[int, int]) -> str:
    """Decrypt a list of ciphertext ints back to a UTF-8 string."""
    plain_bytes = bytes([decrypt_int(c, private_key) for c in ciphertext_blocks])
    return plain_bytes.decode()


# ── Demo ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 50)
    print("         Mini-RSA Demo")
    print("=" * 50)

    # Fixed primes for reproducibility in the demo
    keys = generate_keypair(p=17, q=19)
    print(f"p={keys['p']}, q={keys['q']}, n={keys['n']}, φ(n)={keys['phi_n']}")
    print(f"Public key  (e, n) = {keys['public_key']}")
    print(f"Private key (d, n) = {keys['private_key']}\n")

    # Integer encrypt/decrypt
    m = 65   # ASCII 'A'
    c = encrypt_int(m, keys["public_key"])
    d = decrypt_int(c, keys["private_key"])
    print(f"Plaintext  : {m}")
    print(f"Ciphertext : {c}")
    print(f"Decrypted  : {d}")
    print(f"Round-trip OK: {m == d}\n")

    # String encrypt/decrypt
    msg = "Hi"
    enc = encrypt_string(msg, keys["public_key"])
    dec = decrypt_string(enc, keys["private_key"])
    print(f"Original  : {msg}")
    print(f"Encrypted : {enc}")
    print(f"Decrypted : {dec}")
    print(f"Round-trip OK: {msg == dec}\n")

    # Sign / Verify
    h = 42   # pretend hash value
    sig = sign(h, keys["private_key"])
    ok  = verify(sig, h, keys["public_key"])
    print(f"Hash value  : {h}")
    print(f"Signature   : {sig}")
    print(f"Verified    : {ok}")
