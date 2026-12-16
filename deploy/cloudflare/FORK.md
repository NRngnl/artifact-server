# Fork additions: Cloudflare Access and shared content zones

This file documents behavior added by this fork on top of upstream Artifact
Server. It is kept separate so upstream docs stay unchanged and easy to sync.
Read it together with [README.md](README.md).

## Opt-in Access auto-admission

With `accessLogin: true` and `autoAdmitOidcMembers: true` (Worker env
`ARTIFACT_SERVER_AUTO_ADMIT_OIDC_MEMBERS=true`), a verified Access identity with
no member record is admitted as `member` on its first browser sign-in. It is
off by default. The fork maps the flag onto upstream's automatic admission
policy for the `cloudflare-access:<teamDomain>` provider, so upstream's rules
apply: the bootstrap administrator rule still wins on an empty installation,
admission never grants administrator, only browser sign-in admits (API keys
and bearer requests never do), and a member deactivated by an administrator is
never re-admitted by login. Proved by `tests/conformance/access-login.test.ts`.

For OIDC login, use upstream's `oidcAutoAdmit` (and optionally
`oidcAllowedEmailDomains`) instead. The field name `autoAdmitOidcMembers` is
kept for existing deployments, but deployment input validation and the Worker
now refuse it without Access login. A deployment that set it with OIDC must
switch to `oidcAutoAdmit: true`; note that upstream requires the ID token's
`email_verified` claim to be exactly `true`.

### Additional deployment fields

| Field | Required | Meaning |
|---|---|---|
| `autoAdmitOidcMembers` | no | `true` admits verified Access users without a member record as `member`; requires `accessLogin`; default off (OIDC uses upstream `oidcAutoAdmit`) |
| `accessSyncPolicyId` | with `accessSyncApiTokenSecretRef` | Cloudflare Access reusable policy whose email include list mirrors active members |
| `accessSyncApiTokenSecretRef` | with `accessSyncPolicyId` | Secret reference for an API token with Access policy edit; value comes from `ARTIFACT_SERVER_CF_ACCESS_SYNC_API_TOKEN` |
| `accessTeamDomain` | with `accessAudiences` | `https://<team>.cloudflareaccess.com`; enables `Cf-Access-Jwt-Assertion` enforcement |
| `accessAudiences` | with `accessTeamDomain` | Non-empty list of Access application AUD tags accepted by the Worker |

## Sharing a content zone between installations

Cloudflare inputs may set `"contentHostSuffix": "-team.content.example.org"` alongside
`"contentDomain": "content.example.org"`. Content URLs then use
`<token>-team.content.example.org`, including live, review, and private bootstrap URLs.
Omit the field to retain `<token>.content.example.org` unchanged. Suffixes are exactly
`-<label>.<contentDomain>`, where the label has 1–16 lowercase letters, digits,
or hyphens, with no leading/trailing hyphen or `--`.
Use a different suffix and `installationName` for each group;
keep the application on its existing separate registrable domain.

The plan emits DNS name `*-team.content.example.org`, Worker route
`*-team.content.example.org/*`, and `ARTIFACT_SERVER_CONTENT_HOST_SUFFIX`. DNS wildcard
semantics only recognize a whole `*` label: **the emitted flat DNS name is not a
wildcard**. The zone administrator must separately provision a shared proxied
`*.content.example.org` DNS record (or individual content names); do not let every
installation manage the shared wildcard. Standard `*.content.example.org` TLS coverage
covers these flat hosts. No DNS or TLS behavior is proved by the local plan test.

Flat review frames receive the exact issued content hostname in their frame URL
and allow only `https://<hostname>` for scripts, stylesheets, and fetches (also
HTTP for loopback development). Missing or foreign hosts fail closed. Dotted
installations retain their original CSP unchanged.

Flat review leases use `review<hex>` rather than the dotted `review-<56 hex>`.
The digest length is `56 - label.length`, retaining 40–55 hex digits (160–220
bits); the complete first label is always 63 characters including `-<label>`.
Dotted leases retain 224 bits. Immutable and live tokens remain unchanged.

Set `ALCHEMY_STACK_NAME=artifact-server-team` for each new group and reuse it for
all subsequent operations. The default remains `artifact-server-cloudflare` for
existing deployments; group configurations using that default are rejected
before resource planning. Stack names must match `/^[a-z0-9][a-z0-9-]{0,60}$/`.
Do not rename a live stack without a state migration.
Alchemy's Cloudflare backend uses the account's `alchemy-state-store` Worker:
a Durable Object is named by **stack name**, and its resource keys are
`r\\0<stage>\\0<resource FQN>` (stack outputs: `o\\0<stage>`). Thus the same
stack name and stage collide even with different `installationName` values.
Worker, D1, and R2 resource names separately include installation name,
environment, and stage. Distinct stack names plus distinct installation names
allow groups to share a `production` stage without sharing state or resources.

## Optional Cloudflare Access hardening

Member status in Artifact Server stays the authorization boundary. These
opt-in fields add Cloudflare Access as defense in depth:

```json
{
  "autoAdmitOidcMembers": true,
  "accessSyncPolicyId": "<reusable Access policy ID>",
  "accessSyncApiTokenSecretRef": "cloudflare-secrets-store://artifact-server-access-sync-token",
  "accessTeamDomain": "https://<team>.cloudflareaccess.com",
  "accessAudiences": ["<app AUD tag>", "<content AUD tag>"]
}
```

- `autoAdmitOidcMembers` (requires Access login) admits a verified user with no
  member record as `member`. An administrator's deactivation is never undone
  by a later login.
- `accessSyncPolicyId` + `accessSyncApiTokenSecretRef` add each admitted or
  reactivated member's email to the reusable policy's include list and remove
  it on deactivation. Display-name and role changes do not touch the policy. The token needs Access policy edit on the account and is read
  from `ARTIFACT_SERVER_CF_ACCESS_SYNC_API_TOKEN`. The bootstrap administrator
  is never removed and the list is never emptied. Sync failures only log a
  warning. The API has no atomic list edit (GET then PUT), so concurrent edits
  can drop one change; reconcile by hand if a warning appears.
- `accessTeamDomain` + `accessAudiences` make the Worker reject any request
  (except `GET /health`) without a valid `Cf-Access-Jwt-Assertion` for one of
  the listed AUD tags, so traffic that bypasses Access gets a bare 403.

## Single sign-on from the Access gate

To avoid signing into Access twice, replace all `oidc*`/`workos*` login settings
with this deployment configuration (the app AUD must be in `accessAudiences`):

```json
{
  "accessLogin": true,
  "accessTeamDomain": "https://<team>.cloudflareaccess.com",
  "accessAudiences": ["<application AUD tag>", "<content AUD tag>"],
  "accessAppAudience": "<application AUD tag>"
}
```

The stack maps these to `ARTIFACT_SERVER_CF_ACCESS_LOGIN=true`,
`ARTIFACT_SERVER_CF_ACCESS_TEAM_DOMAIN`, `ARTIFACT_SERVER_CF_ACCESS_AUDIENCES`
(comma-separated), and `ARTIFACT_SERVER_CF_ACCESS_APP_AUDIENCE`. Access login
cannot be combined with any OIDC or WorkOS login variables. Auto-admission is
still opt-in via `autoAdmitOidcMembers` / `ARTIFACT_SERVER_AUTO_ADMIT_OIDC_MEMBERS=true`.

The Worker verifies RS256 signatures, issuer, audience and expiry before using
`email` and `sub` as `cloudflare-access:<teamDomain>` identities. The application
AUD is checked again for login: a content-only token cannot establish or use an
app session. Service tokens (`common_name`, or no email) are never browser users;
`Cf-Access-Authenticated-User-Email` is never trusted. Access is responsible for
email verification; configure only IdPs that verify email ownership (for example,
Google or email OTP). An unseen provider/subject is bound to an existing member
by verified email, including administrators: reusing or reassigning an admin's
email grants that identity the existing administrator role. Treat IdP account
recovery and email reassignment as administrator-level trust decisions.
Local membership and deactivation remain authoritative.

Only `Sec-Fetch-Site: same-origin` or `none` navigations may issue or revoke
sessions (missing, `same-site`, and `cross-site` headers cannot). A cross-site
navigation with a matching session may read; otherwise it receives 401.
The first allowed HTML navigation creates normal session/CSRF cookies and redirects back
to the same local path; `/auth/login?returnTo=/review` also works explicitly.
Switching Access users revokes a different member's session and re-authenticates
reads; unsafe requests fail instead of executing as the old member. Bearer/API-key
requests keep their existing behavior (and still require a valid Access assertion
when JWT enforcement is enabled). Browser-session requests check local membership
on each request; this adds identity repository work rather than caching admission.

The management UI first POSTs the CSRF-protected `/api/v1/session/logout` to revoke
the app session, then navigates to `/auth/logout`, which also revokes any app
session server-side before redirecting to
`<teamDomain>/cdn-cgi/access/logout`. An upstream IdP session may still allow an
immediate subsequent Access sign-in; Access logout does not promise IdP logout.
The existing 15-minute scheduled handler reconciles missed policy updates, retaining
manual non-member email rules and non-email rules while removing deactivated
members and adding active members plus the bootstrap administrator.


## Upstream sync status

Last reviewed against upstream `main` at `94b48e2` (v0.2.0, 2026-12-16). Since
the previous review (`dce7e5e`), upstream added Amazon RDS IAM database
authentication for PostgreSQL (short-lived IAM tokens instead of a static
password, with Helm and deployment docs), let Review render an artifact's own
embedded pages by adding a content-host-only `frame-src` to the review frame
policy (CMT-023), bumped DOMPurify and GitHub Actions, and released v0.2.0.
None of these overlap a fork change, so nothing was dropped in this sync:

- Upstream's new `frame-src` directive reuses the review frame's content
  sources, so on flat content hosts it allows only the issued content host,
  like the fork's script, style, and fetch sources. An artifact's embedded
  pages load from the same lease host and still render.
- The upstream browser test for nested frames expected the frame URL to be
  exactly `/review-frame`; the fork's frame URL carries `?content-host=`, so
  that one assertion was relaxed to check the path and query prefix.
- RDS IAM authentication applies to the PostgreSQL storage runtime only; the
  Cloudflare Worker uses D1 and is unaffected.

Earlier sync (`e9dc34e` to `dce7e5e`, 2026-12-15): upstream added opt-in OIDC
automatic admission
(`oidcAutoAdmit`, `oidcAllowedEmailDomains`, AUTH-037, decision 0033), OIDC
group roles with Keycloak directory sync (AUTH-040 to AUTH-044), artifact
owners with an opt-in `restricted` access setting and owner handover
(VIS-001 to VIS-006), a per-artifact Review mode default with a `?mode=` link
override (ART-012, PRV-006), public short links at `/review/<artifact id>`
(AUTH-036), native Markdown previews (MDV-001 to MDV-004), and a broad Review,
sharing and Settings UI modernization for desktop and mobile.

Upstream's OIDC automatic admission supersedes the fork's generic
auto-admission:

- The fork's own admission code in the installation access service, its
  `findMemberByEmail` repository additions, the `autoAdmitExternalMembers`
  adapter option, and `tests/conformance/oidc-auto-admit.test.ts` were removed
  in favor of upstream's implementation and AUTH-037 tests.
- `autoAdmitOidcMembers` now only enables admission for Access login, through
  upstream's admission policy (see "Opt-in Access auto-admission" above).
  Access login identities assert a verified email, because Access only issues
  assertions after its identity provider signs the person in.
- Access login middleware treats "not admitted" from the identity check as a
  session mismatch, so the browser sign-in path (the only one that may admit)
  decides admission.
- One small core change from the old fork admission code is kept: when an
  external subject is already bound to an active member, the access service
  returns that member without rewriting the binding, so the per-request Access
  identity check stays read-only.

Every other section above is still fork-only:

- Access login and the Access JWT guard verify `Cf-Access-Jwt-Assertion`, which
  upstream's OIDC and MCP bearer verifiers do not handle. Access login reports
  no groups claim, so upstream group roles never apply to it; group roles are
  not wired into the Cloudflare Worker. An Access user who is not admitted
  still receives the JSON refusal, not upstream's page. Access login sessions
  use upstream's `sessionLifetimeHours`; keep the Access application's session
  duration at least that long. Members signed in through Access can use
  upstream's API key self-rotation.
- Access policy sync, flat content-host suffixes, and group stack names have no
  upstream counterpart. Policy sync passes through upstream's new
  `findMemberByExternalIdentity` lookup and also covers members restored or
  removed by upstream group roles, since those use the same activate and
  deactivate operations. Upstream's `/review/<artifact id>` short links
  redirect to flat content hosts when a suffix is configured.
- Upstream moved the review iframe into a shared `ReviewDocumentFrame` that
  may mount before its document is ready. The fork's frame URL carries the
  issued content host, so the frame is remounted when that URL changes rather
  than reusing a frame that already reported ready.

Fork tests do not claim upstream conformance IDs; upstream now uses AUTH-029 for
provider claim mapping, AUTH-030 through AUTH-032 for member management,
AUTH-033 for the session lifetime, AUTH-034 for the refusal page, AUTH-035 for
member API key self-rotation, AUTH-036 for public short links, AUTH-037 for
OIDC automatic admission, and AUTH-040 through AUTH-044 for group roles and
directory sync.
