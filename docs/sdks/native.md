# Native SDK packages

The native identity clients are in the repository:

- [Android/Kotlin](../../sdks/kotlin/README.md) — AndroidX Custom Tabs,
  Android Keystore AES-GCM storage, hosted login, PKCE, refresh and revoke;
  published to Maven Central as `cn.ywbsd.sso:snaplink:0.3.0`.
- [iOS/Swift](../../sdks/swift/README.md) — `ASWebAuthenticationSession`,
  Keychain storage, hosted login, PKCE, refresh and revoke; experimental
  prerelease.

They are **native hosted-login SDKs**, not full generated REST clients. Native
applications must use the corresponding backend's OpenAPI-generated client for
business API calls. API permissions and tenant/company boundaries remain
server-side.

Their shared authorization configuration follows the Go SDK's `LoginOptions`
for scopes, resources, `prompt`, `max_age`, `login_hint`, `acr_values`, and
`ui_locales`. Server-flow orchestration options such as `ReturnTo` and `Setup`
are intentionally not native login options; the host application owns its
post-login navigation. Both SDKs parse callback query values using form-style
`+`/percent decoding, reject duplicate OAuth response fields, and bound
callback error codes/descriptions to 64/512 characters before exposing them.
Both SDKs expose distinct `clear()` and `logout()` operations: `clear()` drops
local credentials only; `logout()` also requests server revocation. Both token
transports use form-encoded requests, reject redirects, send no cookies, apply a
15-second request/resource timeout, and cap response bodies at
64 KiB. Malformed or blank OAuth error fields are ignored independently; a
missing/invalid code falls back to `http_error`, and a missing/invalid
description falls back to an HTTP-status message. Omitted refresh scope/token
fields retain the previous values.

These packages currently target Android API 23+ / iOS 17+; the Swift package
also builds for macOS 14+. Swift's host/path-bound HTTPS callback API requires
iOS 17.4 or macOS 14.4; older supported systems can use a registered custom
URI scheme. The Swift package remains experimental and is not production
approved. Swift prerelease source publication is automated by
`.github/workflows/sdk-swift-release.yml` when a new `sdks/swift/VERSION` is
merged into protected `main`; all repository and Apple build checks must pass
before a tag is created. Check GitHub Releases for availability; workflow
configuration alone is not evidence of publication. Confirm minimum versions
against the approved device-support matrix before release.
Callback URIs and OAuth client IDs must be registered before application
integration. The Kotlin package is published to Maven Central from its protected
release tag; the Swift package remains a prerelease. Production use additionally
requires platform-device acceptance and independent identity/security review.
This package work does not authorize native-client rollout or PostgreSQL
cutover.

Scope intentionally excludes DPoP, app-specific account selection, and generated
business API clients until their contracts and platform behavior are approved.
The SDK uses Authorization Code + PKCE; it never turns a browser cookie or
session ID into a native credential.
