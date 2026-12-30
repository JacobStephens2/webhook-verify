# Threat model

This states what webhook-verify protects, who can reach it, and which risks are accepted, so a security review rates findings against a stated scope instead of assuming the worst. Read it before rating a finding.

## What this protects

- **The published package `@stephenspage/webhook-verify` on npm.** It is built from `src/` by `tsc` and published by `.github/workflows/release.yml` with npm provenance. Only `dist/` ships (`files` in `package.json`), and the package has no runtime dependencies.
- **The authenticity decision in the apps that use it.** Each verifier answers one question: did the holder of this secret sign these exact bytes? `verifyBody` and `verifyGitHub` (raw-body HMAC), `verifyTimestamped`, `verifyStripe` and `constructStripeEvent` (Stripe-style `t=...,v1=...` with a freshness window), and `verifyTwilio` and `verifyMandrill` (HMAC-SHA1 over the URL and sorted params). A wrong `true` lets a forged webhook through; that is the failure this library exists to prevent.
- **No data or secrets of its own.** The library holds no state. Webhook secrets are passed in by the caller and never stored or logged. The repository has no Actions secrets: npm publishing uses Trusted Publishing over OIDC, so there is no long-lived npm token.

## Who can supply input, and how far each is trusted

| Principal | Trust | Reaches the code through |
|---|---|---|
| Jacob Stephens (sole maintainer) | Full. The only account with write access, the only release approver and the only deployer. | Commits, tags, workflow dispatch, repository settings |
| thirdshift agents running as Jacob's account | Full, the same as the maintainer (unattended Harness sessions are trusted by design). | Pull requests reviewed by CI and the Security review |
| Webhook senders, genuine or forged (anyone who can reach an integrating app's endpoint) | Untrusted | The raw body, signature header, URL and params passed to every `verify*` function and `constructStripeEvent` in `src/index.ts`, `src/raw-body.ts` and `src/timestamped-webhook.ts` |
| The integrating application | Trusted to supply the secret, the raw request bytes, the public URL and the tolerance; see the accepted risks | Every exported function |
| Other GitHub users | Untrusted | Issues and pull requests from forks, which run `.github/workflows/ci.yml` only; the release workflow never runs on a pull request |
| Upstream GitHub-owned actions (`actions/*`, `github/*`) and the npm registry | Trusted platform. A compromise of these is out of scope except as defence in depth. | CI and release workflows |
| Third-party actions and dependencies | Partly trusted. Pinning and lockfile integrity are expected. | `softprops/action-gh-release` in `release.yml`, `ossf/scorecard-action` in `scorecard.yml`, dev dependencies in `package-lock.json` |
| Node's `node:crypto` (`createHmac`, `timingSafeEqual`) | Trusted platform | The host Node 18+ runtime |

## Boundaries this project enforces

- **Missing signatures fail closed.** Every verifier returns `false` for a null, undefined or empty header; `constructStripeEvent` throws `WebhookSignatureError` instead, and also for a header that is only whitespace.
- **Empty secrets fail closed.** Every boolean verifier (`verifyBody`, `verifyGitHub`, `verifyTimestamped`, `verifyStripe`, `verifyTwilio` and `verifyMandrill`) returns `false` for every header when the secret is empty, and `constructStripeEvent` throws `WebhookSignatureError`, so a signature computed with an empty key never verifies.
- **Signatures compare in constant time.** `safeEqual` in `src/safe-equal.ts` wraps `timingSafeEqual`. Only a length mismatch returns early, and length is not secret in any scheme here.
- **Header shape is strict.** `verifyGitHub` requires the `sha256=` prefix. The timestamped dialect requires an exact `t` key whose value is a canonical integer string and at least one `v1` entry; any one `v1` may match, which supports key rotation.
- **Stale and future timestamps are rejected.** `verifyTimestamped` rejects a `t` more than `toleranceSeconds` (default 300) from now in either direction, and fails closed when `toleranceSeconds` or `nowSeconds` is `NaN`.
- **Params must be strings.** `verifyTwilio` and `verifyMandrill` return `false` if any param value is not a string, so a parsed array or object cannot be coerced into the signing base.
- **Parsing happens after verification.** `constructStripeEvent` parses JSON only once the signature and timestamp pass, and throws `WebhookSignatureError` on invalid JSON.
- **Publishing goes through one workflow.** Only `release.yml`, triggered by a `v*` tag or a dispatch by someone with write access, can publish, through npm Trusted Publishing bound to this repository and workflow with provenance. Before `npm publish`, it runs `npm run verify:package`, the same command used by CI. After the three dialect contract suites pass, `npm run verify:tarball` packs a clean build, installs it offline with install scripts disabled, checks the consumer-local entry points, compiles a strict TypeScript NodeNext consumer and runs it as Node ESM. The package suite then repeats the tarball check with a working parent copy. It requires the intact package to work and checks that a renamed package and a missing root declaration each fail for the expected reason.

## Accepted risks (rate low or informational)

- **Single-maintainer release path.** A finding that requires a second account with write access who is not the release approver has no crossed boundary while Jacob is the only writer. Rate it low and note that it becomes relevant if a collaborator is added.
- **Upstream platform compromise.** A finding whose only path is a compromised or re-pointed GitHub-owned action tag, or a compromised npm CLI release, is defence in depth. Rate it low. Third-party actions pinned by mutable tag remain worth fixing at low.
- **Integrator misconfiguration.** The library validates only what the boundaries above list: header presence and shape, timestamp form and freshness, `NaN` options, an empty secret, string param values and, in `signTimestamped`, an integer timestamp. It does not check secret strength, that `toleranceSeconds` is a sensible finite value, that `rawBody` is the unparsed request bytes, or that `url` is the public URL the provider called. A finding that needs the caller to get one of those wrong is low unless it shows the library accepting a forgery when the caller got them right.
- **Documented limits in `README.md` "Security notes".** Only the timestamped dialect resists replay, and only within its window; raw-body and URL-plus-params signatures verify forever, so deduplication by event ID is the caller's job. A valid signature authenticates the sender, not the payload's contents. Findings that restate these are informational.
- **Provider-fixed algorithms.** Twilio and Mandrill sign with HMAC-SHA1 and `verifyBody` accepts `sha1` for compatibility. HMAC-SHA1 is not broken the way SHA-1 collisions are; the choice belongs to the provider.

## Out of scope

- Vendored and third-party code.
- Applications that integrate this package, and the webhook providers themselves.
- Denial of service from body sizes the caller accepts.
- Attacks that need access to Jacob's own devices or GitHub account.
