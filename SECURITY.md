# Security policy

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability. Use GitHub's private
**Security → Report a vulnerability** flow for this repository. Include:

- the affected Redoubt version and operating system;
- a minimal reproduction or proof of concept;
- the security impact and any known workarounds; and
- whether the issue is already being exploited or publicly discussed.

Do not include real credentials, private endpoint evidence, quarantine payloads, or unredacted
support exports. `redoubtctl export --format support-bundle` produces the redacted diagnostic form.

The maintainers will acknowledge a complete report within seven days, coordinate validation and a
fix privately, and publish a GitHub Security Advisory when users have a safe upgrade path. Please
allow a reasonable remediation window before public disclosure.

## Supported versions

Redoubt is pre-1.0. Security fixes are applied to the latest release and the `main` branch. Older
releases may require upgrading rather than receiving a backport.

## Release verification

Every release publishes `SHA256SUMS`, CycloneDX SBOM files, and GitHub/Sigstore build-provenance
attestations. Verify a downloaded package with:

```sh
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify redoubt-<platform>.<archive> --repo erangross27/redoubt
```

The current macOS and Windows packages are not platform-code-signed. Their checksum and provenance
can be verified, but Gatekeeper or SmartScreen may still warn. Platform signing remains a separate
credentialed release step and must never be implied by an unsigned build.
