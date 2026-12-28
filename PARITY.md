# Compatibility with libdave 1.3.0

The reference is Discord libdave `b5463c443df74db75a713c775b09a847621e6d62` with MLS++ `1cc50a124a3bc4e143a787ec934280dc70c1034d`. See [test instructions](tests/README.md).

| Platform | Validation |
| --- | --- |
| Windows x64 MSVC | 372 workspace tests, native C/C++ consumers, Chromium WASM, RTX and FEC |
| Linux x64 and ARM64 | 375 tests per architecture under QEMU with OpenSSL 3.0.20 |
| macOS x64 and ARM64 | Cross-compilation only. Keychain use requires an entitled application. |

## Integration limits

- MLS uses P-256, AES-128-GCM and SHA-256. Members use Basic credentials. External senders can also use X.509, UserInfoVC or MultiCredential. Parsing draft credentials alone gives no issuer assurance.
- Incoming Basic IDs shorter than eight bytes are decoded as big-endian integers. Longer IDs map to zero. Private JWK import derives the public key from the scalar. Validate identity and membership at the gateway.
- The receiver rejects clear ranges extending into the trailer. The sender rejects a return to a retired key domain. Use fresh keys for independent senders or backend changes.
- The default transition grace is 10 seconds. Reinitialization revokes shared media handles. Use `Receiver::with_locked` when log callbacks can access the same receiver.
- Stock WebRTC can alter AV1 framing. Preserve the DAVE Appendix A trailer and strip discarded trailing OBUs before encryption.
- Certificate acceptance can differ for unusual encodings or curves. Pure-torsion Ed448 issuer keys are rejected.
- The raw WASM ratchet supports MLS suites 1–7. DAVE sessions use suite 2.
- Linux persisted identities require a single filename component and a filesystem supporting hard links. Provision each identity with one backend before sharing it with libdave.
