"""
secure_messenger.py — Secure Messaging Application
===================================================
Context:  Alice wants to send a signed, encrypted message to Bob.

This application integrates:
  1. Mini-MD5   → compute message digest (integrity check)
  2. Mini-RSA   → sign the digest with Alice's private key
                → encrypt the Mini-DES session key with Bob's public key
  3. Mini-DES   → encrypt the message content (symmetric, fast)

Full end-to-end scenario:
─────────────────────────
  SENDER (Alice):
    1. Hash the plaintext with mini-MD5 → digest
    2. Sign the digest with Alice's RSA private key → signature
    3. Generate a random Mini-DES session key
    4. Encrypt the message with Mini-DES(session_key) → ciphertext
    5. Encrypt the session key with Bob's RSA public key → encrypted_key

  PACKAGE SENT:  { ciphertext, encrypted_key, signature }

  RECEIVER (Bob):
    1. Decrypt encrypted_key with Bob's RSA private key → session_key
    2. Decrypt ciphertext with Mini-DES(session_key) → plaintext
    3. Hash the recovered plaintext with mini-MD5 → digest'
    4. Verify signature against digest' using Alice's RSA public key
    5. Accept message if and only if digest == digest'
"""

import random
from mini_des import encrypt_string as des_enc, decrypt_string as des_dec
from mini_rsa import generate_keypair, encrypt_int, decrypt_int, sign, verify
from mini_md5 import mini_md5, mini_md5_int


# ═══════════════════════════════════════════════════════════════════════════════
#  Secure Messenger class
# ═══════════════════════════════════════════════════════════════════════════════

class SecureMessenger:
    """Simulate the two-party secure messaging protocol."""

    def __init__(self):
        print("🔑  Generating RSA key pairs …")
        # Alice's key pair (for signing)
        self.alice_keys = generate_keypair(p=17, q=19)
        # Bob's key pair (for encrypting the session key)
        self.bob_keys   = generate_keypair(p=23, q=29)

        print(f"    Alice — public (e,n)={self.alice_keys['public_key']}  "
              f"private (d,n)={self.alice_keys['private_key']}")
        print(f"    Bob   — public (e,n)={self.bob_keys['public_key']}  "
              f"private (d,n)={self.bob_keys['private_key']}\n")

    # ── SEND ─────────────────────────────────────────────────────────────────

    def send(self, message: str) -> dict:
        """
        Alice sends a message to Bob.
        Returns the transmission bundle.
        """
        print("=" * 60)
        print("  ALICE → SENDING")
        print("=" * 60)
        print(f"  Plaintext : '{message}'\n")

        # Step 1: Hash
        digest_hex = mini_md5(message)
        digest_int = int(digest_hex, 16)
        print(f"  [1] Mini-MD5 digest   : {digest_hex}  (int={digest_int})")

        # Step 2: Sign digest with Alice's private key
        # Reduce digest to fit inside RSA modulus n
        n_alice = self.alice_keys["n"]
        digest_mod = digest_int % n_alice
        signature  = sign(digest_mod, self.alice_keys["private_key"])
        print(f"  [2] RSA Signature     : {signature}  (digest mod n={digest_mod})")

        # Step 3: Random Mini-DES session key (10-bit: 0–1023)
        session_key = random.randint(0, 1023)
        print(f"  [3] Session key (DES) : {session_key}  ({session_key:010b} binary)")

        # Step 4: Encrypt message with Mini-DES
        ciphertext = des_enc(message, session_key)
        print(f"  [4] DES ciphertext    : {ciphertext}")

        # Step 5: Encrypt session key with Bob's public key
        encrypted_key = encrypt_int(session_key, self.bob_keys["public_key"])
        print(f"  [5] RSA-encrypted key : {encrypted_key}\n")

        bundle = {
            "ciphertext":    ciphertext,
            "encrypted_key": encrypted_key,
            "signature":     signature,
        }
        print(f"  📦 Bundle sent: {bundle}\n")
        return bundle

    # ── RECEIVE ───────────────────────────────────────────────────────────────

    def receive(self, bundle: dict) -> tuple[str | None, bool]:
        """
        Bob receives and processes the bundle.
        Returns (recovered_message, signature_valid).
        """
        print("=" * 60)
        print("  BOB ← RECEIVING")
        print("=" * 60)

        ciphertext    = bundle["ciphertext"]
        encrypted_key = bundle["encrypted_key"]
        signature     = bundle["signature"]

        # Step 1: Decrypt session key with Bob's private key
        session_key = decrypt_int(encrypted_key, self.bob_keys["private_key"])
        print(f"  [1] Recovered session key : {session_key}")

        # Step 2: Decrypt ciphertext with Mini-DES
        plaintext = des_dec(ciphertext, session_key)
        print(f"  [2] Decrypted plaintext   : '{plaintext}'")

        # Step 3: Hash recovered plaintext
        digest_hex = mini_md5(plaintext)
        digest_int = int(digest_hex, 16)
        n_alice    = self.alice_keys["n"]
        digest_mod = digest_int % n_alice
        print(f"  [3] Mini-MD5 digest       : {digest_hex}  (mod n={digest_mod})")

        # Step 4: Verify signature using Alice's public key
        valid = verify(signature, digest_mod, self.alice_keys["public_key"])
        print(f"  [4] Signature valid       : {valid}\n")

        if valid:
            print(f"  ✅  Message accepted: '{plaintext}'")
        else:
            print("  ❌  Signature mismatch — message rejected!")
            return None, False

        return plaintext, valid

    # ── TAMPER DEMO ───────────────────────────────────────────────────────────

    def tamper_demo(self, bundle: dict) -> None:
        """Show that modifying the ciphertext breaks verification."""
        print("\n" + "=" * 60)
        print("  ⚠️   TAMPER DEMO")
        print("=" * 60)

        # Flip one byte in the ciphertext
        tampered = dict(bundle)
        ct = list(bundle["ciphertext"])
        ct[0] = (ct[0] + 1) % 256   # change first ciphertext byte
        tampered["ciphertext"] = ct

        print(f"  Original ciphertext[0] : {bundle['ciphertext'][0]}")
        print(f"  Tampered ciphertext[0] : {tampered['ciphertext'][0]}")
        print()

        plaintext, valid = self.receive(tampered)
        if not valid:
            print("  ✅  Tampering correctly detected by signature verification.\n")


# ═══════════════════════════════════════════════════════════════════════════════
#  Unit tests for each module
# ═══════════════════════════════════════════════════════════════════════════════

def run_unit_tests():
    print("\n" + "=" * 60)
    print("  UNIT TESTS")
    print("=" * 60)

    # ── Mini-DES ──────────────────────────────────────────────────────────────
    from mini_des import encrypt_block, decrypt_block
    print("\n  ── Mini-DES ──")
    key = 0b1010000010
    tests = [0b00000000, 0b11111111, 0b01001010, 0b10110101]
    all_ok = True
    for pt in tests:
        ct = encrypt_block(pt, key)
        dt = decrypt_block(ct, key)
        ok = pt == dt
        all_ok &= ok
        print(f"    pt={pt:08b}  ct={ct:08b}  rt={dt:08b}  {'✓' if ok else '✗'}")
    print(f"  Mini-DES round-trip: {'PASS' if all_ok else 'FAIL'}")

    # ── Mini-RSA ──────────────────────────────────────────────────────────────
    from mini_rsa import generate_keypair, encrypt_int, decrypt_int
    print("\n  ── Mini-RSA ──")
    kp   = generate_keypair(p=17, q=19)
    msgs = [0, 1, 100, 200, 322]
    all_ok = True
    for m in msgs:
        c  = encrypt_int(m, kp["public_key"])
        d  = decrypt_int(c, kp["private_key"])
        ok = m == d
        all_ok &= ok
        print(f"    m={m}  c={c}  d={d}  {'✓' if ok else '✗'}")
    print(f"  Mini-RSA round-trip: {'PASS' if all_ok else 'FAIL'}")

    # ── Mini-MD5 ──────────────────────────────────────────────────────────────
    from mini_md5 import mini_md5
    print("\n  ── Mini-MD5 ──")
    # Determinism
    h1 = mini_md5("test")
    h2 = mini_md5("test")
    print(f"    Deterministic: {h1 == h2} ({h1})")
    # Avalanche
    ha = mini_md5("abc")
    hb = mini_md5("abd")
    print(f"    Avalanche 'abc'→'abd': {ha} → {hb}  different={ha != hb}")
    # Empty string
    he = mini_md5("")
    print(f"    Empty string: {he}")
    print(f"  Mini-MD5: {'PASS' if h1 == h2 and ha != hb else 'FAIL'}")


# ═══════════════════════════════════════════════════════════════════════════════
#  Entry point
# ═══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("\n" + "█" * 60)
    print("  SECURE MESSENGER — Applied Cryptography Exam Project")
    print("  Algorithms: Mini-DES · Mini-RSA · Mini-MD5")
    print("█" * 60 + "\n")

    # ── Full end-to-end demo ─────────────────────────────────────────────────
    messenger = SecureMessenger()

    message = "Exam passed!"
    bundle  = messenger.send(message)

    recovered, ok = messenger.receive(bundle)

    # ── Tamper demo ──────────────────────────────────────────────────────────
    messenger.tamper_demo(bundle)

    # ── Unit tests ────────────────────────────────────────────────────────────
    run_unit_tests()

    print("\n" + "█" * 60)
    print("  All demos complete.")
    print("█" * 60 + "\n")
