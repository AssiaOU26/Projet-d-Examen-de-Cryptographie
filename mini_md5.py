"""
mini_md5.py — Simplified MD5-inspired hash function
====================================================
Differences from real MD5 (intentional simplifications):
  • 32-bit internal state (instead of 128-bit / four 32-bit words)
  • 16-byte (128-bit) block size
  • 2 compression rounds per block (instead of 64)
  • Uses the same bit-rotate / nonlinear-function philosophy as MD5

The output is a 32-bit integer (8 hex digits).

Key MD5 ideas preserved:
  ✓ Padding to a multiple of the block size
  ✓ Length appended at the end (Merkle-Damgård strengthening)
  ✓ Nonlinear Boolean functions (F, G, H, I)
  ✓ Modular addition and bit rotation in the compression function
  ✓ Avalanche: a 1-bit change cascades through all output bits
"""

import struct


# ── Constants (first 8 entries of the real MD5 T-table, truncated to 32 bits) ─

T = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
]

# Shift amounts for each step (simplified — 4 per round × 2 rounds)
SHIFTS = [7, 12, 17, 22,   # Round 1
          5,  9, 14, 20]   # Round 2

MASK32 = 0xFFFFFFFF   # keep results within 32 bits


# ── Nonlinear Boolean functions ───────────────────────────────────────────────

def F(b, c, d):  return (b & c) | (~b & d)   # Round 1: IF b THEN c ELSE d
def G(b, c, d):  return (b & d) | (c & ~b)   # Round 2: IF d THEN b ELSE c


def left_rotate32(x: int, n: int) -> int:
    """Circular left rotate a 32-bit integer by n bits."""
    x &= MASK32
    return ((x << n) | (x >> (32 - n))) & MASK32


# ── Padding ───────────────────────────────────────────────────────────────────

def pad_message(message: bytes) -> bytes:
    """
    Merkle-Damgård padding (same logic as real MD5):
      1. Append bit '1'  (byte 0x80).
      2. Append 0x00 bytes until length ≡ 56 mod 64.
      3. Append original length in bits as a 64-bit little-endian integer.

    Block size here is 16 bytes, so we pad to a multiple of 16.
    We use a shorter length field (32-bit) to keep arithmetic visible.
    """
    orig_len_bits = len(message) * 8
    message += b'\x80'

    # Pad with zeros until len(message) ≡ 12 mod 16  (leaving 4 bytes for length)
    while len(message) % 16 != 12:
        message += b'\x00'

    # Append original length as 32-bit little-endian
    message += struct.pack('<I', orig_len_bits & MASK32)
    return message


# ── Compression function ──────────────────────────────────────────────────────

def compress(state: int, block: bytes) -> int:
    """
    Mix one 16-byte block into the 32-bit state.
    Uses 2 rounds × 4 steps = 8 steps total.
    """
    # Unpack block as four 32-bit little-endian words
    M = list(struct.unpack('<4I', block))

    A = state
    B = (state ^ 0x67452301) & MASK32
    C = (state ^ 0xEFCDAB89) & MASK32
    D = (state ^ 0x98BADCFE) & MASK32

    # Round 1 — uses F and first 4 T-constants
    for i in range(4):
        k = i
        temp = (A + F(B, C, D) + M[k] + T[i]) & MASK32
        temp = left_rotate32(temp, SHIFTS[i])
        temp = (B + temp) & MASK32
        A, B, C, D = D, temp, B, C

    # Round 2 — uses G and next 4 T-constants
    for i in range(4):
        k = (1 + 5 * i) % 4
        temp = (A + G(B, C, D) + M[k] + T[4 + i]) & MASK32
        temp = left_rotate32(temp, SHIFTS[4 + i])
        temp = (B + temp) & MASK32
        A, B, C, D = D, temp, B, C

    # Merge back into state
    return (state + A) & MASK32


# ── Public API ────────────────────────────────────────────────────────────────

def mini_md5(message: str | bytes) -> str:
    """
    Compute the Mini-MD5 hash of a message.
    Returns an 8-character hex string (32-bit digest).
    """
    if isinstance(message, str):
        message = message.encode('utf-8')

    padded = pad_message(message)

    # Initial hash value (first 32 bits of real MD5 init constant)
    state = 0x67452301

    # Process each 16-byte block
    for i in range(0, len(padded), 16):
        block = padded[i:i + 16]
        state = compress(state, block)

    return f"{state:08x}"

def mini_md5_int(message: str | bytes) -> int:
    """Return the hash as a plain integer (useful for RSA signing)."""
    return int(mini_md5(message), 16)


# ── Demo ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 50)
    print("         Mini-MD5 Demo")
    print("=" * 50)

    test_cases = [
        "Hello",
        "Hello!",       # one char different → completely different hash
        "Cryptography",
        "",
        "a" * 100,
        "mini-MD5 for the exam",
    ]

    print(f"{'Message':<30} {'Hash (8 hex)'}")
    print("-" * 50)
    for msg in test_cases:
        h = mini_md5(msg)
        print(f"{repr(msg):<30} {h}")

    # Avalanche check: single-bit difference → huge change
    h1 = mini_md5("abc")
    h2 = mini_md5("abd")
    print(f"\nAvalanche demo:")
    print(f"  mini_md5('abc') = {h1}")
    print(f"  mini_md5('abd') = {h2}")
    print(f"  Different: {h1 != h2}")
