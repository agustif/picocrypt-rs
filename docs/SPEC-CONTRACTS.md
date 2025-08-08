### Contracts (CompatV1 profile)
- Header layout, offsets, RS encoding per field (comments unauthenticated)
- Crypto pipeline: Argon2id -> HKDF-SHA3 subkeys -> cipher cascade (XChaCha20; or Serpent-CTR then XChaCha20 in paranoid) -> MAC over ciphertext (BLAKE2b-512 or HMAC-SHA3-512)
- Rekey at 60 GiB: new nonce and Serpent IV (HKDF) in main pipeline; SHA3(nonce)[:24] in deniable wrapper
- Keyfiles: unordered XOR of SHA3-256 hashes; ordered SHA3-256 over concatenation; zero-vector duplicate detection
- Reed-Solomon: 128->136 per block within 1 MiB; PKCS#7 pad final partial; fast-decode then slow-repair on MAC fail
- Deniability: wrapper = [16B Argon2 salt][24B XChaCha20 nonce][encrypted stream]
- Split/Combine: `*.pcv.N` numbering; recombine before decrypt
- Temp discipline: no plaintext temp; if temp zip used, encrypt-at-rest
- Errors/cleanup: delete incomplete outputs on failure; prompt cancellation with cleanup

### Header (PCV1) byte layout (current impl)
- 0..4: magic ASCII `PCV1`
- 4..9: flags[5] (bit 0: paranoid, bit 1: RS, bit 2: deniable, bit 3: keyfile_ordered)
- 9..13: u32 BE, length of comments (C)
- 13..13+C: UTF-8 comment bytes
- 13+C .. +16: Argon2 salt (16)
- next 32: HKDF salt (32)
- next 16: Serpent IV (16)
- next 24: XChaCha20 nonce (24)
- next 64: SHA3-512(master key) (64)
- next 32: SHA3-256(keyfiles) ordered or XOR of per-file hashes (32)
- Stream payload: framed or raw ciphertext (RS on/off)
- Trailing 64 bytes: HMAC-SHA3-512 over stream payload bytes
### Public API invariants
- Streaming-first (`encrypt/decrypt`) with progress hook and cancellation
- File helpers for paths, split/combine, guarded unzip
- Inspect header without password; deniable detection
- `Profile::CompatV1` default for write; Enhanced optional
