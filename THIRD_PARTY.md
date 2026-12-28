# Third-party credits

Original rsDAVE work and the Rust BoringSSL wrappers use MIT. The project license retains Discord's copyright notice. The dependency inventory lists the original license texts and revisions.

| Source | Use | License |
| --- | --- | --- |
| [Discord libdave 1.3.0](https://github.com/discord/libdave/tree/b5463c443df74db75a713c775b09a847621e6d62) | Adapted media framing, session policy, identity and verification. Reference tests use the official implementation. | MIT |
| [Cisco MLS++](https://github.com/cisco/mlspp/tree/1cc50a124a3bc4e143a787ec934280dc70c1034d) | Adapted ratchet and key schedule in `src/ratchet.rs`, signing encodings and reference fixtures. | BSD-2-Clause |
| [mls-rs 0.58.2](https://github.com/awslabs/mls-rs/tree/c39018ba6053ab18660ebe49820dcdd6b243d487) | Local fork with DAVE leaf reuse, key package generation and external sender validation. | Apache-2.0 OR MIT |
| [mls-rs-crypto-hpke 0.22.1](https://github.com/awslabs/mls-rs/tree/fda695b426f38aadc9ab9926440c443215908f5a) | Adapted P-256 HPKE in `src/hpke` with intermediate secret wiping. | Apache-2.0 OR MIT |
| [BoringSSL](https://github.com/google/boringssl/tree/f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3) | Upstream crypto library and headers. The companion crate retains the full upstream license and notices. | Apache-2.0 and bundled notices |
| [ed448-goldilocks](https://docs.rs/ed448-goldilocks/0.14.0-pre.15/ed448_goldilocks/) | Ed448 certificate signatures. | Apache-2.0 OR MIT |
| [@noble/hashes](https://github.com/paulmillr/noble-hashes) and [base64-js](https://github.com/beatgammit/base64-js) | JavaScript verification helpers. | MIT |

## Test tools

The optional media harness uses [WebRTC](https://webrtc.googlesource.com/src/+/67c03390d234d0b6cdff0fdb88ce0d5cc8b31425/) (BSD and PATENTS), [Abseil](https://chromium.googlesource.com/chromium/src/third_party/+/0b013747b8328dca3a0dbdf2d5c6a5fe2f684bee/abseil-cpp/) (Apache-2.0), and the Gyan FFmpeg 9.1 full build (GPL). Browser tests use Playwright and Chromium. These tools are separate downloads with their own notices. The AV1 test adapter applies the DAVE Appendix A transport change to a generated copy.
