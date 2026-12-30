# Invite-only sign-in and Request access

Status: live since 30 December 2026. The left side and the layout have since been replaced; see
[the sign-in page's look](2026-12-30-sign-in-look-design.md). What is written here about the example
agent and about windows under 1000 px describes the first version.

## Why

Sign-up to Denali is invite-only, but the signed-out page is Clerk's stock card. It doesn't say what
Denali is, and someone without an invitation meets an error with no way forward. The new page says
what Denali does, signs invited people in, and lets everyone else ask for access.

## Goals

- Replace `<SignIn />` with Denali's own page: what Denali does on the left, signing in on the right.
- Offer **Request access** on every step where it can help. It sends a work email and a company domain
  to the team's Slack, through the same contact service that the website and BrandMonitoring use.
- Keep every way in that works today: Google, Microsoft, email code and invitation links.

## Not in this change

- No accounts or invitations are created from a request. Someone on the team decides and invites.
- Requests are not stored in Denali.
- The Members tab still offers to create a user with a password, which production sign-in does not
  accept. That needs its own decision.
- After signing in, people still land on `/`, as before.

## Approaches

| | What it means | Trade-off |
| --- | --- | --- |
| **A. Own page on Clerk's browser client, request through FastAPI (chosen)** | Denali draws each step. Rare steps, such as a password or a second factor, open Clerk's own component. | More code to own, all of it covered by tests. Same approach as BrandMonitoring, so both products behave alike. |
| B. Restyle `<SignIn />` and put a button beside it | Smallest change. | Clerk's wording and layout stay, and "no account" still can't lead to a request. |
| C. A Vercel function posts to Slack | Matches BrandMonitoring's route exactly. | Denali's web project has no functions, and its secrets belong in Modal. |

## The page

Left: "Know what your AI agents can do.", one sentence, and a worked example. Pick one of four
agents and see what it can do, with the risky part in red. The agents are made up and the picture says
"Example data". Each red line matches a check that runs on real sources today:

| Example | Check |
| --- | --- |
| Support agent sent email with a tool nobody approved | `DENALI-RUNTIME-AWS-UNAPPROVED-TOOL-001` |
| Sales assistant calls Bedrock without an AWS guardrail | `DENALI-REPO-AI-GRD-001`, `-002` |
| Meeting notes app can change mail, is in use, and was never reviewed | `DENALI-ISSUE-SHADOW-AI-CONSENT-USE-001` |
| Invoice reader | Nothing flagged |

Right: one step at a time, with the other way out along the bottom.

| Step | When |
| --- | --- |
| Sign in | Default |
| Check your email | A 6-digit code is on its way; a new one can be sent after 30 seconds |
| No account yet | Clerk doesn't know the person, or refuses the sign-up |
| Request access | `/request-access`, or the button |
| Request sent | The contact service confirmed it |
| This invitation link doesn't work | Clerk refused the ticket |
| Signing you in, Accepting your invitation | Short waits |

Under 1000 px wide, signing in comes before the picture. Both themes, reduced motion, keyboard use and
320 px are supported. Design canvas: "Denali sign-in and request access" in Claude Design.

## Signing in

- `clerk.client.signIn` and `signUp` are used directly. Clerk's refusal codes map to our own wording;
  Clerk's text is never shown and never logged.
- An address with `__clerk_ticket` opens the invitation, whatever its path, because Denali's
  invitations return to `DENALI_WEB_URL`.
- Google and Microsoft return to `/sign-in/sso-callback`. Any other step below `/sign-in/` or
  `/sign-up/` shows Clerk's own component.
- The page appears once Clerk has loaded, so signed-in people never see it flash. If Clerk fails or
  takes longer than 10 seconds, the page says so. Request access still works then.

## Asking for access

`POST /v1/access-requests` with `{email, domain}`. It is public, because the visitor has no account.

| Answer | Meaning |
| --- | --- |
| 200 `{status: "sent", email, domain}` | The contact service said it posted the message |
| 413, 415 | Over 2 KB, or not JSON |
| 422 with `errors` by field | Missing or malformed, or a personal, temporary or placeholder address |
| 429 with `Retry-After` | Fourth request in 30 minutes from one network address |
| 502 | The service didn't confirm. It may still have arrived, and the page says that |
| 503 | Not configured, or this deployment is on standby |

- The message is `Access request for Denali` and `App: <DENALI_WEB_URL>`, with the email and the
  domain as the company.
- JSON only, so another website can't send it from a visitor's browser without a CORS preflight.
- Three settings in the core Modal Secret: `DENALI_CONTACT_SERVICE_URL`,
  `DENALI_CONTACT_SERVICE_PROXY_KEY` and `DENALI_CONTACT_SERVICE_PROXY_SECRET`. Production only:
  without them the route answers 503, so previews never post to Slack. The token is only ever sent to
  `https://*.modal.run`, and redirects are not followed.
- Neither the email, the domain nor the network address is logged or stored.
- The limit is kept in memory, so each API container counts for itself. Only confirmed requests count.
  The visitor's address is the first one in `X-Forwarded-For`, which Vercel sets itself; Modal accepts
  only requests that carry Vercel's proxy token. Without an address, visitors share an allowance of 30.

## What can go wrong for a person, and what they see

1. Code pasted as "123 456": accepted.
2. A second click or a slow answer after moving on: ignored.
3. Reloading while the code is on its way: the code step comes back.
4. An invitation opened offline: "try again", never "this link doesn't work". If the bot check was
   blocked, the page says so.
5. `https://www.acme.com/about` typed as the domain: becomes `acme.com`.

## Build order

1. `src/denali/api/access_requests.py`, the public route, the surface contract and API tests.
2. `web/src/signInFlow.ts`, `signInRefusals.ts`, `signedOutEntry.ts`, `accessRequest.ts` and unit tests.
3. `SignedOutPanel.tsx`, `SignedOutPanelView.tsx`, `AgentAccessPreview.tsx`, `SignedOutPage.tsx`,
   `signedOut.css` and page tests against a stand-in for Clerk; then `main.tsx`.
4. ADR 0028, the deployment guides and the Platform change declaration.
5. Browser check with the development Clerk instance.

## Before launch

- Create a Modal proxy token for Denali that may call the `transilience-website` environment, and add
  the three settings to the production core Secret.
- After release, send one real request and see it arrive in Slack.
- Check the limit for real: from one network, the fourth request within 30 minutes is refused; from
  another network, a request still works. Vercel documents that it sends the visitor's address. Modal's
  documentation doesn't say whether it leaves that header as it is. If it doesn't, all visitors would
  share three requests.
