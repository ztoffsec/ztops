# Findings API

JSON endpoints for reading and writing findings. All the transport and auth
rules from the [overview](README.md) apply unchanged: `Authorization: Bearer`
only, JSON in / JSON out.

A token acts **as its owner**, and two independent checks gate every call:

- **Scope** — the token must hold the scope the endpoint declares (deny by
  default).
- **Per-object access** — the owner must be allowed to view (and, for writes,
  edit) the specific finding.

The two are ANDed. A scope never widens what the owner can reach: a
`findings:read` token can only read findings its owner could read in the UI.

## Endpoints

| Method | Path | Scope | Purpose |
| --- | --- | --- | --- |
| GET | `/api/v1/findings/` | `findings:read` | List findings the owner can view (paginated). |
| GET | `/api/v1/findings/{id}/` | `findings:read` | Finding detail. |
| POST | `/api/v1/findings/` | `findings:write` | Create a finding (owner becomes the reporter). |
| PATCH | `/api/v1/findings/{id}/` | `findings:write` | Partial update of content fields. |
| PATCH | `/api/v1/findings/{id}/status/` | `findings:status` | Change `status` only. |
| POST | `/api/v1/findings/{id}/notes/` | `notes:write` | Append a note. |
| POST | `/api/v1/findings/{id}/images/` | `attachments:write` | Upload an inline image ([images.md](images.md)). |

`{id}` is the finding UUID. A non-UUID path returns 404 at routing.

## Visibility and access

- **List** returns only findings the owner may view: approved findings, plus
  the owner's own reports. A reviewer/superadmin sees all.
- **Detail / PATCH / status / notes** on a finding the owner **cannot view**
  returns **404** (never 403), so the API never reveals that a finding under
  review exists.
- A finding the owner can view but **cannot edit** (e.g. someone else's
  approved finding) returns **403** on PATCH / status / notes. Edit access
  means assigned researchers (the reporter is always one) and superadmins.

## Writable fields

Create and PATCH accept **only** this allow-list — the content fields a
researcher owns:

`title`, `vendor` (UUID), `channel`, `channel_program`, `cve_id`,
`cvss_31_score`, `cvss_31_vector`, `cvss_4_score`, `cvss_4_vector`,
`narrative`, `poc`, `remediation`, `cwe_ids` (list of strings),
`references` (list of URLs), `affected_hosts` (list of host strings),
`disclosed_at`, `acknowledged_at`, `patched_at`, `published_at`.

Any other key in the body — including `review_state`, `reported_by`,
`severity`, `status`, `id`, or an unknown field — is **rejected with 400**, not
silently ignored.

Read-only in responses: `id`, `internal_id`, `reported_by`,
`reported_by_email`, `status`, `review_state`, `reviewed_by`, `reviewed_at`,
`severity` (derived from the CVSS scores), `vendor_name`, `created_at`,
`updated_at`.

Field notes:

- **`status`** is **not** writable through create/PATCH — use the separate
  `/status/` endpoint and the `findings:status` scope.
- **`severity`** is derived from the CVSS scores on save; it is never set by
  hand.
- **`references`** must be `http`/`https` URLs with a host. Other schemes
  (`javascript:`, `data:`, `file:`, …) are rejected.
- **`narrative` / `poc` / `remediation`** and a note's **`body`** are Markdown,
  stored and returned **raw** — the API does not render HTML. A note `body` is
  trimmed and may not be empty. Put screenshots and other evidence inline in the
  Markdown — upload them with the [images API](images.md) and embed the returned
  URL. There is no arbitrary file-attachment API.
- **`affected_hosts`** are scoped to the finding's vendor and de-duplicated
  case-insensitively.

## Review status on create

`review_state` is never client-supplied. On create it is set from the owner's
role, exactly as the UI does:

- A regular reporter's finding is born **`pending`** (not shown in the team feed
  until a reviewer approves it).
- A reviewer's/superadmin's finding is born **`approved`**.

The `/status/` endpoint changes `Finding.status` (the disclosure-lifecycle
value) only. It can never touch `review_state`, `reviewed_by` or `reviewed_at`:
the review workflow is not exposed through the API.

## Pagination

List responses are page-number paginated with `page` and `page_size`
(default 50, maximum 100):

```json
{
  "count": 2,
  "next": "https://.../api/v1/findings/?page=2&page_size=50",
  "previous": null,
  "results": [
    {
      "id": "<uuid>", "internal_id": "ZT-2026-0000001", "title": "...",
      "vendor": "<uuid>", "vendor_name": "Acme", "status": "drafted",
      "review_state": "approved", "severity": "high", "narrative": "...raw markdown...",
      "references": ["https://..."], "affected_hosts": ["app.example.com"],
      "reported_by": "<uuid>", "created_at": "<iso8601>", "updated_at": "<iso8601>"
    }
  ]
}
```

## Examples

```bash
export ZTOPS_TOKEN='ztops_<prefix>_<secret>'   # from your secret store
BASE=https://ztops.zerotrustoffsec.com/api/v1

# List (paginated)
curl -sS "$BASE/findings/?page_size=50" -H "Authorization: Bearer $ZTOPS_TOKEN"

# Read one
curl -sS "$BASE/findings/<id>/" -H "Authorization: Bearer $ZTOPS_TOKEN"

# Create
curl -sS -X POST "$BASE/findings/" \
  -H "Authorization: Bearer $ZTOPS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"title":"Reflected XSS in search","vendor":"<vendor-uuid>","channel":"hackerone",
       "narrative":"## Impact\n...","references":["https://example.com/advisory"],
       "cwe_ids":["CWE-79"],"affected_hosts":["app.example.com"]}'

# Partial update
curl -sS -X PATCH "$BASE/findings/<id>/" \
  -H "Authorization: Bearer $ZTOPS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"remediation":"Encode output in the search template."}'

# Change status (separate scope)
curl -sS -X PATCH "$BASE/findings/<id>/status/" \
  -H "Authorization: Bearer $ZTOPS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"status":"in_triage"}'

# Add a note
curl -sS -X POST "$BASE/findings/<id>/notes/" \
  -H "Authorization: Bearer $ZTOPS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"body":"Vendor acknowledged on 2026-12-10."}'
```

## Errors

See the [overview](README.md#errors) for the shared status codes. For findings
specifically:

- **400** — missing required field on create, an unknown/read-only field in the
  body (e.g. `review_state`), an unsafe `reference`, or an invalid `status`.
- **403** — the token lacks the required scope, or the owner can view but not
  edit the finding.
- **404** — the finding does not exist, or the owner cannot view it.

## Scope matrix

| Scope | Lets the token | Does **not** let it |
| --- | --- | --- |
| `findings:read` | List + read findings the owner can view | See findings under review it doesn't own |
| `findings:write` | Create + update content fields | Change `status` or any review field |
| `findings:status` | Change `status` | Change content or `review_state` |
| `notes:write` | Add notes to findings the owner can edit | Edit or delete existing notes |
