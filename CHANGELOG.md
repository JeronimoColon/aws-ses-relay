# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.9] - 2026-12-09

### Security

- Fixed RUSTSEC-2026-0650 (parsing a `serde_json::Value` from untrusted input
  can overflow the stack), RUSTSEC-2026-0649 (a `RawValue` read from a map
  skips JSON validation), and RUSTSEC-2026-0659 (a `bool` map key can produce
  a non-UTF-8 error message) by updating serde_json to 1.0.157. The function
  parses the SES event straight into typed structs, never uses `RawValue`,
  and parses a `Value` only from its own `FORWARD_MAPPING` setting, so this
  update is a precaution that keeps the dependency audit clean.
- Moved off versions that were withdrawn from crates.io: serde, serde_core,
  and serde_derive 1.0.229 (now 1.0.230) and pin-project-lite 0.2.17 (now
  0.2.19, whose macro no longer accepts code that breaks the pinning drop
  guarantee).

### Changed

- AWS SDK: aws-config 1.14.0, aws-sdk-s3 1.164.0, and aws-sdk-sesv2 1.151.0
  (now also the minimum versions in Cargo.toml), plus the AWS smithy runtime
  crates that move with them (aws-smithy-runtime 1.17.0, aws-smithy-types
  1.10.0, aws-sigv4 1.7.0). The AWS crates no longer use http 0.2, so it is
  gone from the build.
- serde 1.0.230 and serde_json 1.0.157 are now the minimum versions in
  Cargo.toml.
- http 1.6.0.
- Built with Rust 1.100.1.
- Refreshed the pinned taiki-e/install-action to 2.90.12.

## [0.1.8] - 2026-11-26

### Security

- Fixed RUSTSEC-2026-0592 (a stack overflow in `Url::origin()` on nested
  `blob:` URLs) by updating url to 2.5.9. The AWS SDK uses url, but neither
  the SDK nor the function calls `Url::origin()`, so this update is a
  precaution that keeps the dependency audit clean.

### Changed

- AWS SDK: aws-config 1.13.4, aws-sdk-s3 1.162.0, and aws-sdk-sesv2 1.150.0
  (now also the minimum versions in Cargo.toml), plus the AWS smithy runtime
  crates that move with them (aws-smithy-runtime 1.16.4, aws-smithy-types
  1.9.5, aws-sigv4 1.6.6).
- Removed AWS SDK features the function never uses: SigV4a signing, which only
  S3 multi-region access points need, and the SSO and credential-process
  sign-in methods, which are for developer machines (on Lambda, credentials
  come from the execution role). The ARM64 binary drops from 9.67 MB to
  8.89 MB.
- Built with Rust 1.100.0. The toolchain is now pinned in
  `rust-toolchain.toml`, so local, CI, and release builds use the same
  compiler, and Dependabot proposes each new Rust release as a pull request.
- CI now fails the ARM64 build on any compiler or linker warning, builds with
  `--locked`, bans the AWS SDK's old TLS crates in cargo-deny, and checks that
  the AWS crate feature lists in Cargo.toml still match the crates' defaults.
- Refreshed the pinned taiki-e/install-action to 2.90.6.

## [0.1.7] - 2026-10-28

### Security

- Fixed RUSTSEC-2026-0382 (rustls-webpki could accept certificate chains
  through distrusted emSign intermediates) in the TLS stack the function uses
  at runtime, by updating rustls-webpki to 0.103.16.
- Fixed RUSTSEC-2026-0385 (ctutils) by updating to 0.4.6, and
  RUSTSEC-2026-0387 (crypto-bigint timing) by moving the AWS crates to current
  releases, which brings crypto-bigint 0.7.10.

### Changed

- AWS SDK: aws-config 1.13.0, aws-sdk-s3 1.156.0, and aws-sdk-sesv2 1.144.0,
  plus the AWS smithy runtime crates that move with them (aws-smithy-runtime
  1.16.2, aws-smithy-types 1.9.1). aws-sdk-s3 and aws-sdk-sesv2 no longer
  enable the `rustls` feature, which removes the SDK's unused legacy TLS stack
  (rustls 0.21, hyper 0.14) from the build; no advisories are ignored any more.
- lambda_runtime 1.5.0.
- tokio 1.54.1.
- Silenced a harmless linker notice from Zig in ARM64 release builds.
- Refreshed pinned CI actions (Swatinem/rust-cache 2.9.3,
  taiki-e/install-action 2.87.31).

## [0.1.6] - 2026-10-18

### Changed

- Updated the AWS SDK crates together to current releases: aws-config 1.12.0,
  aws-sdk-s3 1.152.0, and aws-sdk-sesv2 1.140.1, plus the AWS smithy runtime
  crates that move with them (aws-smithy-runtime 1.16.0, aws-smithy-types
  1.8.1).
- The newer aws-sdk-s3 moves its cache dependency, lru, to 0.18.5, fixing
  RUSTSEC-2026-0253 (a possible use-after-free in LruCache::pop when a cached
  key's destructor panics).

## [0.1.5] - 2026-10-18

### Changed

- Updated dependencies to current releases: lambda_runtime 1.4.0, tokio
  1.53.3, serde_json 1.0.154, and thiserror 2.0.21, plus the AWS smithy
  runtime crates that move with them (aws-smithy-runtime 1.14.0,
  aws-smithy-types 1.6.3).
- Updated the transitive rustls 0.23 line to 0.23.46, fixing RUSTSEC-2026-0285,
  RUSTSEC-2026-0346, RUSTSEC-2026-0348, and RUSTSEC-2026-0349 in the TLS stack
  the function actually uses. RUSTSEC-2026-0346 and RUSTSEC-2026-0349 also
  match the legacy rustls 0.21.12 in the AWS SDK's dormant hyper-rustls 0.24
  chain, which is never constructed at runtime and has no fixed 0.21.x
  release; both are documented as accepted risk alongside the existing
  legacy-chain advisories (see SECURITY.md).
- Refreshed pinned CI actions (dtolnay/rust-toolchain,
  taiki-e/install-action 2.87.28).

## [0.1.4] - 2026-08-26

### Changed

- Updated dependencies to current releases: thiserror 2.0.20, plus the
  test-only http 1.5.0 and aws-smithy-types 1.6.2.
- Updated the transitive h2 0.4 line to 0.4.19, fixing RUSTSEC-2026-0258
  (unbounded empty DATA frames) in the HTTP/2 stack the function actually
  uses. The legacy h2 0.3.27, part of the AWS SDK's dormant hyper-rustls 0.24
  chain that is never constructed at runtime and has no fixed 0.3.x release,
  is documented as an accepted risk alongside the existing rustls-webpki
  advisories (see SECURITY.md).
- Bumped cargo-lambda to 1.9.2 in CI and the release pipeline so ARM64
  cross-compiles work on Rust 1.98, and refreshed pinned CI actions
  (Swatinem/rust-cache 2.9.2, dtolnay/rust-toolchain,
  taiki-e/install-action 2.86.7).

## [0.1.3] - 2026-07-27

### Changed

- Updated dependencies to current releases: aws-sdk-sesv2 1.125.0, tokio
  1.53.1, and serde_json 1.0.151, plus the test-only aws-smithy-runtime 1.12.1.
- Refreshed pinned CI actions: actions/checkout 7.0.1 and taiki-e/install-action
  2.85.2.

## [0.1.2] - 2026-07-26

### Changed

- Updated dependencies to current releases: aws-sdk-s3 1.138.1, tokio 1.53.0,
  serde 1.0.229, thiserror 2.0.19, and refreshed two pinned CI action SHAs
  (dtolnay/rust-toolchain, taiki-e/install-action 2.83.4).
- Moved the transitive `spin` crate off the yanked 0.10.0 to 0.10.1 (pulled in
  via aws-sdk-s3 -> aws-smithy-checksums -> crc-fast), clearing the yanked-crate
  warning from cargo audit and cargo deny.

## [0.1.1] - 2026-07-13

### Added

- The function logs its crate version as the first line of every cold start,
  so a deployed code swap is verifiable from CloudWatch alone.

### Changed

- Updated the AWS SDK crate family (aws-config 1.9.0, aws-sdk-s3 1.138.0,
  aws-sdk-sesv2 1.124.0, and their smithy dependencies) and lambda_runtime
  (1.3.0) to current releases. The crates move in lockstep, so the update
  lands as one set; Dependabot now groups them into a single weekly PR.
- Replaced the README's Mermaid diagrams with hand-drawn SVGs that follow
  GitHub's light and dark themes.

## [0.1.0] - 2026-07-06

### Added

- Rust AWS Lambda that forwards inbound SES email: reads the raw message from
  S3, rewrites the headers SES requires (`From` → verified sender, `Reply-To` →
  original sender, strips `Return-Path`/`Sender`/`Message-ID`/`DKIM-Signature`,
  optional `Subject` prefix) byte-for-byte, and re-sends via SESv2.
- Environment-variable configuration with aggregated validation (`FROM_EMAIL`,
  `EMAIL_BUCKET`, `FORWARD_MAPPING`, and optional `SUBJECT_PREFIX`,
  `ALLOW_PLUS_SIGN`, `DROP_SPAM`, `DROP_UNSCANNED`, `IDEMPOTENCY_BUCKET`).
- Destination resolution with precedence (full address → domain → mailbox →
  catch-all), plus-tag stripping, and a per-key destination cap.
- Verdict gate: drops on virus `FAIL` (always) and spam `FAIL` (with
  `DROP_SPAM`); fail-open by default with a visible `WARN`, and `DROP_UNSCANNED`
  to fail closed.
- Opt-in duplicate suppression via S3 conditional writes (`IDEMPOTENCY_BUCKET`).
- Operator documentation: `README.md`, a from-scratch deploy runbook
  (`docs/DEPLOY.md`) with ready-to-apply IAM and S3 policies under `deploy/`.
- CI (build, test, clippy, format, coverage floor, dependency audit) and a
  tag-triggered release pipeline that publishes the ARM64 Lambda package.

[0.1.9]: https://github.com/JeronimoColon/aws-ses-relay/releases/tag/v0.1.9
[0.1.8]: https://github.com/JeronimoColon/aws-ses-relay/releases/tag/v0.1.8
[0.1.7]: https://github.com/JeronimoColon/aws-ses-relay/releases/tag/v0.1.7
[0.1.6]: https://github.com/JeronimoColon/aws-ses-relay/releases/tag/v0.1.6
[0.1.5]: https://github.com/JeronimoColon/aws-ses-relay/releases/tag/v0.1.5
[0.1.4]: https://github.com/JeronimoColon/aws-ses-relay/releases/tag/v0.1.4
[0.1.3]: https://github.com/JeronimoColon/aws-ses-relay/releases/tag/v0.1.3
[0.1.2]: https://github.com/JeronimoColon/aws-ses-relay/releases/tag/v0.1.2
[0.1.1]: https://github.com/JeronimoColon/aws-ses-relay/releases/tag/v0.1.1
[0.1.0]: https://github.com/JeronimoColon/aws-ses-relay/releases/tag/v0.1.0
