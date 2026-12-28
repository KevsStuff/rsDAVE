# Test fixtures

All keys and identities here are public test data.

- `crypto.json` contains AES-GCM, P-256, fingerprint and scrypt vectors. The original libdave reference was `6396c90aedbb9a6ee117ea9ce1ce9832af6a3375`.
- `hpke_libdave.json` contains native base and PSK cases. Regeneration uses fresh ephemeral keys.
- `wasm-raw-ratchets.json` uses the libdave 1.3.0 OpenSSL build and MLS suites 1–7.
- `userinfo-vc.jwt` comes from the pinned MLS++ `lib/hpke/test/userinfo_vc.cpp` fixture at revision `1cc50a124a3bc4e143a787ec934280dc70c1034d`.
- DER certificates and Ed448 fixtures exercise encoding, signature and chain handling. The certificates contain no private keys.

To regenerate the crypto vectors after building the reference bridge, run from the repository root.

```powershell
cargo xtask vectors --bridge target/libdave-1.3-bridge/Release/rsdave_reference_bridge.exe --reference dependencies/libdave
```
