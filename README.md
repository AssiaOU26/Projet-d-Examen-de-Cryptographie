# Secure Messenger — Applied Cryptography Exam Project

## Overview

A **Secure Messaging Application** that integrates three cryptographic primitives:

| Algorithm | Role in the app |
|-----------|----------------|
| **Mini-DES** | Symmetric encryption of message content |
| **Mini-RSA** | Asymmetric encryption of session key + digital signature |
| **Mini-MD5** | Message digest for integrity / tamper detection |

## Project Structure

```
crypto_app/
├── mini_des.py          # Mini-DES implementation (Feistel, 8-bit blocks, 2 rounds)
├── mini_rsa.py          # Mini-RSA implementation (small primes)
├── mini_md5.py          # Mini-MD5 implementation (32-bit digest)
├── secure_messenger.py  # Main application + unit tests
└── README.md
```

## How to Run

### Requirements
- Python 3.10+  (uses `list[int]` type hints — no third-party packages)

### Run the full demo
```bash
python secure_messenger.py
```

### Run individual module demos
```bash
python mini_des.py
python mini_rsa.py
python mini_md5.py
```

## End-to-End Protocol

```
Alice (sender)                         Bob (receiver)
──────────────                         ──────────────
1. digest  = mini_md5(message)
2. sig     = RSA_sign(digest, Alice.priv)
3. key     = random DES session key
4. ct      = mini_DES_enc(message, key)
5. enc_key = RSA_enc(key, Bob.pub)

   ──── { ct, enc_key, sig } ────────────>

                                       1. key  = RSA_dec(enc_key, Bob.priv)
                                       2. msg  = mini_DES_dec(ct, key)
                                       3. d'   = mini_md5(msg)
                                       4. ok   = RSA_verify(sig, d', Alice.pub)
                                       5. Accept iff ok == True
```

## Algorithm Parameters

| | Mini-DES | Mini-RSA | Mini-MD5 |
|--|--|--|--|
| Block/key size | 8-bit blocks, 10-bit key | n = p×q (small primes) | 16-byte blocks |
| Rounds | 2 Feistel rounds | — | 2 compression rounds |
| Output | 8-bit ciphertext | integer mod n | 32-bit / 8 hex chars |
