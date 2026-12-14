# Authenticated Modal ingress

The Denali ASGI web function requires Modal proxy authentication. The Modal
workspace and environment security policy stay unchanged. Browser requests
continue through the same-origin Vercel `/api/*` rewrite, which supplies only
the transport headers `Modal-Key` and `Modal-Secret`. The original Clerk or
GitHub CI bearer, request body, query parameters and callback redirects remain
part of the existing application protocol.

FastAPI still verifies Clerk sessions, live organization membership where
required, admin/member permissions and tenant boundaries. Provider callbacks
still require their expiring one-time stored state. A Modal proxy credential
does not grant application access.

## Credential ownership

Create a dedicated Modal proxy token for the target environment. Grant it only
the intended environment where workspace RBAC supports token scoping. Do not
reuse a Modal deployment API token, a customer provider credential or Denali's
outbound Platform proxy token.

Store `DENALI_MODAL_API_PROXY_KEY` and `DENALI_MODAL_API_PROXY_SECRET` as
sensitive server-only Vercel environment variables and as protected GitHub
environment secrets for the matching deployment smoke check. Production uses
`transilience` / `denali-prod`; Preview uses the separate development pair.
Keep the current production Clerk and Neon configuration unchanged.

Never prefix these variables with `VITE_`, interpolate their values in response
headers, emit them into frontend assets or print them. The Vercel routing
configuration uses deployment environment references in outbound request
headers. No browser-supplied header may replace the configured pair. All
database, Clerk backend and provider integration secrets remain in Modal.

## Release sequence

1. Provision the target-specific token and the matching server-side variable
   names before publishing a deployment that requires them.
2. Complete the branch, PR and required checks. Merge only with the required
   user approval, then deploy the exact merged `main` revision through the
   protected production workflow. Vercel Production must use merged `main` too.
3. Check direct anonymous Modal health is denied, credentialed health is ready,
   and credentialed context without Clerk is rejected by FastAPI. Check both
   same-origin health and context. The smoke helper bounds response metadata,
   avoids redirects and never logs credentials or response bodies.
4. Verify the signed-in application, organization switching and read-only
   connection pages. Check callback routing with automated protocol tests;
   recovery does not authorize a new provider setup, validation or collection.

The application-only recovery explicitly defers direct Platform CLI/MCP
transport work. Its fixed direct `/internal/v1/*` receiver paths also require
Modal authentication after this release. Do not report CLI/MCP acceptance or
add a browser bypass for those receivers. A later common Platform transport
enhancement must preserve each product's fixed origin, delegated Clerk bearer
and capability authorization.

If ingress acceptance fails, stop at the failed check. Do not restore public
Modal endpoints or change the environment's unauthenticated-URL policy as a
rollback shortcut. Restore the matching credential or fix the reviewed routing
configuration instead.

## Protected development smoke checks

Keep Vercel Authentication enabled. Active development smoke checks use a
short-lived GitHub Actions OIDC token rather than a persistent project-wide
bypass key. Only the protected `denali-dev` deploy job has `id-token: write`;
verification jobs, production and standby do not request this token.

The operator-managed Vercel Trusted Source must restrict the destination to the
custom environment `denali-dev` and require these claims:

| Field | Required value |
| --- | --- |
| Issuer | `https://token.actions.githubusercontent.com` |
| Audience | `https://denali-dev.transilience.cloud` |
| `repository` | `transilienceai/denali` |
| `ref` | `refs/heads/dev` |
| `environment` | `denali-dev` |
| `workflow_ref` | `transilienceai/denali/.github/workflows/deploy-modal-development.yml@refs/heads/dev` |

`development_web_oidc.py` accepts the GitHub runner's injected HTTPS endpoint
only under `*.actions.githubusercontent.com`, adds the fixed audience, and makes
one GET with the runner request credential. The request has a 10-second absolute
deadline and a 64-KiB response limit; it follows no redirects or environment
proxies. A local preflight validates runner identity without minting a token.
The returned JWT must have the exact claims above, immutable repository/owner
IDs, the checked-out release SHA, and a short valid lifetime. These are local
claim checks on GitHub's authenticated HTTPS response; **Vercel verifies the JWT
signature** against its trusted issuer. No token is printed, persisted or placed
in a URL, query string, browser bundle or build output.

After the direct Modal checks pass, the helper mints once and sends
`x-vercel-trusted-oidc-idp-token` only on
`https://denali-dev.transilience.cloud/api/healthz` and `/api/v1/context`.
The development CDN rewrite removes that header before forwarding `/api/*` to
Modal. It defensively also removes `x-vercel-protection-bypass` and
`x-vercel-set-bypass-cookie`. No cookies are requested. Modal probes keep only
the dedicated Modal pair; production output and application authorization are
unchanged. Requests follow no redirects.

The assertions remain health `200` with the exact deployment identity and
context `401` from Clerk with a Bearer challenge. Vercel's own `401`, rejected or
expired OIDC, a redirect, missing runner credentials, or a wrong release identity
fails closed. This does not prove provider access, collection or scan results.
Standby performs direct staging checks only and never claims public acceptance.
Local active-dev deployment cannot replace the protected GitHub workflow.

Roll out routing first while dev remains standby. Verify the reviewed Vercel
deployment contains all three header-delete transforms before an active workflow
sends OIDC. Then configure the exact Trusted Source, set the existing protected
execution-mode variable to active, and dispatch the normal development workflow
at the exact merged dev SHA. Do not change production settings or lower
protection. If active acceptance fails, return the protected mode to standby and
run the same guarded release path; SQL migrations are not reversed. Remove only
the specific development Trusted Source if revoking its access is necessary.

References: [GitHub OIDC](https://docs.github.com/en/actions/reference/security/oidc),
[GitHub runner communication requirements](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#communication-requirements-for-github-hosted-runners),
[Vercel Trusted Sources](https://vercel.com/changelog/trusted-sources-for-deployment-protection).
