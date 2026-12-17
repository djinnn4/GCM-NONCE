#!/usr/bin/env python3
"""Mini PoC (lokal, data sintetis): kebocoran akibat nonce reuse vs nonce unik pada AES-256-GCM.
Hanya mengukur kebocoran keystream & penolakan modifikasi naif. Tidak ada eksploitasi forgery."""
import os, sys, json, platform
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import cryptography

N = 10000          # jumlah percobaan per skenario
L = 48             # panjang plaintext (byte)
AAD = b"hdr-v1"

def xor(a, b): return bytes(x ^ y for x, y in zip(a, b))

def run(mode):
    keystream_cancel = 0     # C1^C2 == P1^P2 ?
    recovered_bytes = 0      # byte P2 pulih dari C1^C2^P1 (P1 diketahui)
    naive_tamper_rejected = 0
    for _ in range(N):
        key = AESGCM.generate_key(bit_length=256)
        g = AESGCM(key)
        p1 = os.urandom(L); p2 = os.urandom(L)
        n1 = os.urandom(12)
        n2 = n1 if mode == "reuse" else os.urandom(12)
        c1 = g.encrypt(n1, p1, AAD); c2 = g.encrypt(n2, p2, AAD)
        b1, b2 = c1[:-16], c2[:-16]                  # ciphertext tanpa tag
        d = xor(b1, b2)
        if d == xor(p1, p2): keystream_cancel += 1
        guess = xor(d, p1)                            # tebakan P2 dari P1 yang diketahui
        recovered_bytes += sum(1 for a, b in zip(guess, p2) if a == b)
        # modifikasi naif: balik 1 bit ciphertext tanpa tahu kunci autentikasi
        t = bytearray(c1); t[0] ^= 1
        try: g.decrypt(n1, bytes(t), AAD)
        except Exception: naive_tamper_rejected += 1
    return {"mode": mode, "trials": N,
            "keystream_cancel_pct": 100*keystream_cancel/N,
            "plaintext_byte_recovery_pct": 100*recovered_bytes/(N*L),
            "naive_tamper_rejected_pct": 100*naive_tamper_rejected/N}

if __name__ == "__main__":
    env = {"python": platform.python_version(), "os": platform.platform(), "cryptography": cryptography.__version__}
    res = [run("unique"), run("reuse")]
    print(json.dumps({"env": env, "results": res}, indent=2))
