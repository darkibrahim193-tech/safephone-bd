# Secure Update Architecture

Channels: stable, beta, preview, development. An update manifest
(product, version, channel, releasedAt, minimumSupportedVersion,
artifacts with SHA-256, releaseNotes, keyId) is signed with
Ed25519 over its canonical JSON. Verification
(`safephone update verify <manifest> --key <public.pem>
--current <version> [--channel <c>] [--artifact <file>]`, and the
Release Center UI) checks structure, signature, channel,
downgrade/rollback protection, minimum-version policy and the
artifact checksum. Installation is always user-controlled;
nothing installs silently, and unsigned or unverified updates
are rejected.

Status: no production update signing key exists yet, so no
update can be trusted today — the gate reports FAIL. The
developer will generate the keypair himself, keep the private
key offline, and publish the public key through a trusted
channel. A hosting location (e.g. GitHub Pages) is never a
signing authority. Android updates additionally respect platform
signing/package rules. Recovery: reinstall the last verified
signed build; downgrade packages are refused by policy.
