# ZTOps Agent API

A small JSON REST API that lets research agents read and write findings in
ZTOps programmatically. It is authenticated with personal, scoped, short-lived
**API tokens** and is designed to be driven by your own tooling and agents.

- **Base URL:** `https://ztops.zerotrustoffsec.com/api/v1/`
- **Transport:** JSON in, JSON out. `Content-Type: application/json` on every
  request with a body.
- **Auth:** `Authorization: Bearer <token>` only — **cookies are never
  accepted** (there is no session or CSRF surface on the API).
- Every response is sent with `Cache-Control: no-store` and the same security
  headers as the web UI.

Reference by area:

- **[findings.md](findings.md)** — list, read, create, update, change status,
  and add notes on findings.
- **[vendors.md](vendors.md)** — list/search vendors to resolve a name to a
  UUID, and create a vendor for a new program.
- **[images.md](images.md)** — upload inline images (screenshots) for a finding
  and embed them in its Markdown.

> There is **no arbitrary file-attachment API**. The only upload path is
> **inline images** ([images.md](images.md)) — re-encoded raster screenshots you
> embed in a finding's Markdown. Scripts go inline as code blocks and videos are
> linked externally; there is no store for videos, scripts or arbitrary files.

## Authenticating

Send your token in the `Authorization` header:

```bash
export ZTOPS_TOKEN='ztops_<prefix>_<secret>'   # from your secret store, never hard-coded
BASE=https://ztops.zerotrustoffsec.com/api/v1

curl -sS "$BASE/me/" -H "Authorization: Bearer $ZTOPS_TOKEN"
```

`GET /api/v1/me/` needs no particular scope and is the simplest way to check a
token. It returns the token's owner and the token's metadata:

```json
{
  "user":  {"id": "<uuid>", "email": "you@example.com", "display_name": "You"},
  "token": {"id": "<uuid>", "name": "laptop agent", "prefix": "<prefix>",
            "scopes": ["findings:read"], "created_at": "<iso8601>", "expires_at": "<iso8601>"}
}
```

A token always acts **as its owner**: it can only reach what that user could
reach in the UI. Scopes narrow a token further; they never widen a user's
access.

## Getting a token

Tokens are created in the web UI, not over the API:

1. Sign in and go to **Profile → Manage API tokens**
   (`/super/profile/api-tokens/`).
2. Enter a name, pick one or more **scopes**, and pick a lifetime
   (7, 30, 60 or 90 days).
3. Confirm with your **passkey** (a fresh step-up is required to mint a token).

The full token is shown **once**, at creation. Copy it straight into your
agent's secret store — it cannot be retrieved again. If it leaks, revoke it from
the same page and create a new one.

### Token format

```
ztops_<prefix>_<secret>
```

- `prefix` — 12 lowercase hex characters; a public identifier shown in the UI.
- `secret` — 43 URL-safe base64 characters (256 bits of randomness).

Only a hash of the token is stored server-side, so a lost token cannot be
recovered.

### Lifetime and limits

| Property                     | Value                         |
| ---------------------------- | ----------------------------- |
| Default lifetime             | 30 days                       |
| Lifetime choices             | 7, 30, 60 or 90 days          |
| Maximum lifetime             | 90 days (hard cap)            |
| Idle expiry (unused for)     | 14 days                       |
| Active tokens per user       | 10                            |
| Requests per token           | 120 / minute                  |

Give each agent its own token, with the fewest scopes and the shortest lifetime
that works.

## Scopes

Access is **denied by default**: every endpoint declares the scope(s) it
requires, and a token must hold all of them.

| Scope             | Grants                                         |
| ----------------- | ---------------------------------------------- |
| `findings:read`   | List and read findings you can access          |
| `findings:write`  | Create findings and update their content       |
| `findings:status` | Change a finding's disclosure status            |
| `notes:write`     | Add notes to findings you can edit             |
| `attachments:write` | Upload inline images to findings you can edit ([images.md](images.md)) |
| `vendors:read`    | List, search and read vendors ([vendors.md](vendors.md)) |
| `vendors:write`   | Create vendors ([vendors.md](vendors.md))      |

Review approval and any superadmin action are deliberately **not** reachable
through the API.

## Errors

Errors are JSON with a `detail` (or per-field) message and a conventional HTTP
status:

| Status | Meaning |
| ------ | ------- |
| `400`  | Validation failure — a missing required field, an unknown or read-only field in the body, or an invalid value. The body names the offending field(s). |
| `401`  | Missing, malformed, unknown, revoked, expired or idle token (or the owner's account is inactive). The body is a generic message and never reveals which check failed. |
| `403`  | The token is valid but lacks a scope the endpoint requires, or the owner may view but not edit the target. |
| `404`  | The target does not exist **or** the owner cannot view it — existence is never disclosed. |
| `429`  | A rate limit was exceeded. Honor the `Retry-After` header and back off. |

## Security notes

- Treat a token like a password: store it in a secret manager; never commit it
  or paste it into tickets, logs or URLs.
- Revoke a token immediately if it might have leaked.
- All writes through the API are recorded in the server's audit log, attributed
  to the token that made them.
