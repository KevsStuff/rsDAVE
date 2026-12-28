# rsdave-mls-rs

Local fork of [mls-rs 0.58.2](https://github.com/awslabs/mls-rs/tree/c39018ba6053ab18660ebe49820dcdd6b243d487). The DAVE feature reuses a signed leaf per session, generates a fresh init key for each KeyPackage and supports X.509 external senders with Basic-only members.

rsDAVE uses `dave` and `tree_index` with default features disabled. See [DAVE extensions](src/dave.rs).

[Apache-2.0](LICENSE-apache) or [MIT](LICENSE-mit).
