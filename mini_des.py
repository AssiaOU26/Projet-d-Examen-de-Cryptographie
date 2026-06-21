"""
mini_des.py — Simplified DES (Feistel structure, 8-bit blocks, 2 rounds)
========================================================================
Block size : 8 bits  (split into two 4-bit halves: L and R)
Key size   : 10 bits (produces two 8-bit round sub-keys)
Rounds     : 2

Structure follows the classic Feistel network so the same code
works for both encryption and decryption (just reverse the sub-keys).
"""

# ── Permutation tables (indices are 1-based) ──────────────────────────────────

# Initial Permutation (IP) — 8-bit block
IP  = [2, 6, 3, 1, 4, 8, 5, 7]
# Final Permutation (IP-inverse)
IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]

# Expansion / Permutation for the 4-bit half → 8 bits inside F()
EP = [4, 1, 2, 3, 2, 3, 4, 1]

# P4 permutation applied after S-boxes inside F()
P4 = [2, 4, 3, 1]

# Key permutation tables
P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
P8  = [6, 3, 7, 4, 8, 5, 10, 9]

# S-boxes (each: 2 rows × 4 columns, input is 3-bit: row=outer bits, col=inner 2 bits)
S0 = [[1, 0, 3, 2],
      [3, 2, 1, 0],
      [0, 2, 1, 3],
      [3, 1, 3, 2]]

S1 = [[0, 1, 2, 3],
      [2, 0, 1, 3],
      [3, 0, 1, 0],
      [2, 1, 0, 3]]


# ── Bit-manipulation helpers ──────────────────────────────────────────────────

def int_to_bits(value: int, n: int) -> list[int]:
    """Convert integer to a list of n bits (MSB first)."""
    return [(value >> (n - 1 - i)) & 1 for i in range(n)]

def bits_to_int(bits: list[int]) -> int:
    """Convert a list of bits (MSB first) to an integer."""
    result = 0
    for b in bits:
        result = (result << 1) | b
    return result

def permute(bits: list[int], table: list[int]) -> list[int]:
    """Apply a permutation table (1-based) to a bit list."""
    return [bits[t - 1] for t in table]

def left_shift(bits: list[int], n: int) -> list[int]:
    """Circular left shift of a bit list by n positions."""
    return bits[n:] + bits[:n]

def xor_bits(a: list[int], b: list[int]) -> list[int]:
    """XOR two equal-length bit lists."""
    return [x ^ y for x, y in zip(a, b)]


# ── Key Schedule ──────────────────────────────────────────────────────────────

def generate_subkeys(key_int: int) -> tuple[list[int], list[int]]:
    """
    Generate two 8-bit sub-keys (K1, K2) from a 10-bit master key.

    Steps:
      1. Apply P10 to the 10-bit key.
      2. Split into two 5-bit halves; left-shift each by 1 → K1 via P8.
      3. Left-shift each half by 2 more positions → K2 via P8.
    """
    key_bits = int_to_bits(key_int, 10)
    key_p10  = permute(key_bits, P10)

    left, right = key_p10[:5], key_p10[5:]

    # Round 1 sub-key
    ls1_left  = left_shift(left,  1)
    ls1_right = left_shift(right, 1)
    K1 = permute(ls1_left + ls1_right, P8)

    # Round 2 sub-key
    ls2_left  = left_shift(ls1_left,  2)
    ls2_right = left_shift(ls1_right, 2)
    K2 = permute(ls2_left + ls2_right, P8)

    return K1, K2


# ── Feistel Function F ────────────────────────────────────────────────────────

def sbox_lookup(bits4: list[int], sbox: list[list[int]]) -> list[int]:
    """
    Look up a 4-bit input in a 4×4 S-box.
    Row  = bits[0] * 2 + bits[3]   (outer bits)
    Col  = bits[1] * 2 + bits[2]   (inner bits)
    Returns 2-bit output.
    """
    row = bits4[0] * 2 + bits4[3]
    col = bits4[1] * 2 + bits4[2]
    val = sbox[row][col]
    return int_to_bits(val, 2)

def feistel_F(right4: list[int], subkey8: list[int]) -> list[int]:
    """
    Feistel function F(R, K):
      1. Expand R from 4 bits → 8 bits with EP.
      2. XOR with 8-bit sub-key.
      3. Split into two 4-bit halves; apply S0 and S1 (output: 2+2 = 4 bits).
      4. Apply P4 permutation.
    """
    expanded = permute(right4, EP)          # 4 → 8 bits
    xored    = xor_bits(expanded, subkey8)  # XOR with sub-key

    left4_xored  = xored[:4]
    right4_xored = xored[4:]

    s0_out = sbox_lookup(left4_xored,  S0)  # 2 bits
    s1_out = sbox_lookup(right4_xored, S1)  # 2 bits

    combined = s0_out + s1_out              # 4 bits
    return permute(combined, P4)            # P4 permutation


# ── Core encrypt / decrypt for a single 8-bit block ──────────────────────────

def _process_block(plaintext8: list[int], K1: list[int], K2: list[int]) -> list[int]:
    """
    One Mini-DES block cipher pass.
    For encryption  : call with (K1, K2).
    For decryption  : call with (K2, K1) — Feistel symmetry.
    """
    # Initial permutation
    perm = permute(plaintext8, IP)
    L, R = perm[:4], perm[4:]

    # Round 1
    F1   = feistel_F(R, K1)
    new_L = xor_bits(L, F1)
    # Swap
    L, R = R, new_L

    # Round 2
    F2   = feistel_F(R, K2)
    new_L = xor_bits(L, F2)
    # No swap after last round
    L = new_L

    # Final permutation
    return permute(L + R, IP_INV)


def encrypt_block(plaintext: int, key: int) -> int:
    """Encrypt a single 8-bit plaintext block with a 10-bit key."""
    K1, K2 = generate_subkeys(key)
    pt_bits = int_to_bits(plaintext, 8)
    ct_bits = _process_block(pt_bits, K1, K2)
    return bits_to_int(ct_bits)

def decrypt_block(ciphertext: int, key: int) -> int:
    """Decrypt a single 8-bit ciphertext block with a 10-bit key."""
    K1, K2 = generate_subkeys(key)
    ct_bits = int_to_bits(ciphertext, 8)
    pt_bits = _process_block(ct_bits, K2, K1)   # reversed sub-keys
    return bits_to_int(pt_bits)


# ── String-level helpers (pad to 8-bit blocks) ───────────────────────────────

def encrypt_string(message: str, key: int) -> list[int]:
    """Encrypt a UTF-8 string, byte by byte. Returns list of ciphertext ints."""
    return [encrypt_block(b, key) for b in message.encode()]

def decrypt_string(ciphertext_blocks: list[int], key: int) -> str:
    """Decrypt a list of ciphertext ints back to a UTF-8 string."""
    plain_bytes = bytes([decrypt_block(c, key) for c in ciphertext_blocks])
    return plain_bytes.decode('utf-8', errors='replace')


# ── Demo ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    KEY = 0b1010000010   # 10-bit key: 642 decimal

    print("=" * 50)
    print("         Mini-DES Demo")
    print("=" * 50)

    # Single block
    pt = 0b01101111   # 111 decimal = 'o' in ASCII
    ct = encrypt_block(pt, KEY)
    dt = decrypt_block(ct, KEY)
    print(f"Plaintext  : {pt:08b} ({pt})")
    print(f"Ciphertext : {ct:08b} ({ct})")
    print(f"Decrypted  : {dt:08b} ({dt})")
    print(f"Round-trip OK: {pt == dt}\n")

    # String
    msg = "Hello"
    enc = encrypt_string(msg, KEY)
    dec = decrypt_string(enc, KEY)
    print(f"Original  : {msg}")
    print(f"Encrypted : {enc}")
    print(f"Decrypted : {dec}")
    print(f"Round-trip OK: {msg == dec}")
