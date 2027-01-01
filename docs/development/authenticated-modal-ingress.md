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
`transilience-dev` / `denali-prod`; Preview uses the separate development pair.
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
