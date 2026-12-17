# GCM Nonce Lab

PoC edukasi lokal untuk mendemonstrasikan bahaya **nonce reuse** pada AES-256-GCM,
menggunakan data sintetis acak. Skrip ini hanya mengukur kebocoran keystream dan
penolakan modifikasi naif. Tidak ada eksploitasi forgery.

## Apa yang diuji

Skrip menjalankan 10.000 percobaan untuk dua skenario:

| Skenario | Keterangan |
|----------|------------|
| `unique` | Setiap pesan memakai nonce acak yang berbeda (cara yang benar) |
| `reuse`  | Dua pesan dienkripsi dengan key dan nonce yang sama (cara yang salah) |

Metrik yang diukur:

- **keystream_cancel_pct**: persentase percobaan di mana `C1 ⊕ C2 == P1 ⊕ P2`.
  Pada nonce reuse keystream saling menghilang, sehingga hasilnya 100%.
- **plaintext_byte_recovery_pct**: persentase byte plaintext kedua (P2) yang pulih
  jika plaintext pertama (P1) diketahui. Pada nonce reuse hasilnya ~100%,
  pada nonce unik hanya kebetulan (~0,39%, yaitu 1/256).
- **naive_tamper_rejected_pct**: persentase modifikasi ciphertext (membalik 1 bit)
  yang ditolak saat dekripsi. Tag autentikasi GCM menolak semuanya (100%).

## Cara menjalankan

```bash
pip install cryptography
python gcm_nonce_lab.py
```

Output berupa JSON berisi info lingkungan (versi Python, OS, library) dan hasil
tiap skenario.

## Kesimpulan

Nonce yang dipakai ulang dengan key yang sama membocorkan hubungan antar-plaintext
dan merusak jaminan kerahasiaan GCM. Selalu gunakan nonce unik untuk setiap
enkripsi dengan key yang sama.

## Catatan

Hanya untuk tujuan belajar. Semua data dibuat acak secara lokal.
