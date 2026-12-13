# Vendors API

JSON endpoints for resolving and registering **vendors** — the party
(program / project) a finding is reported against. All the transport and auth
rules from the [overview](README.md) apply unchanged: `Authorization: Bearer`
only, JSON in / JSON out, `Cache-Control: no-store`.

Use these to turn a vendor **name into a UUID** (which
[`POST /api/v1/findings/`](findings.md) requires) and to **register a new
vendor** for a program you are onboarding before attaching findings to it.

A token acts **as its owner**. Vendors are visible to every authenticated
user, so there is no per-object restriction on reading them — but the token
must still hold the right **scope** (access is denied by default).

## Endpoints

| Method | Path | Scope | Purpose |
| --- | --- | --- | --- |
| GET | `/api/v1/vendors/` | `vendors:read` | List vendors (paginated). `?search=` resolves a name/slug. |
| GET | `/api/v1/vendors/{id}/` | `vendors:read` | Vendor detail. |
| POST | `/api/v1/vendors/` | `vendors:write` | Create a vendor (owner becomes the creator). |

`{id}` is the vendor UUID. A non-UUID path returns 404 at routing. There is
**no edit or delete** over the API; those remain in the web UI (creator and
superadmins only).

## Searching (resolve a name to a UUID)

`GET /api/v1/vendors/?search=<text>` filters to vendors whose **name or slug**
contains `<text>`, case-insensitively. This is the intended way for an agent to
find a vendor's UUID before creating a finding:

```bash
curl -sS "$BASE/vendors/?search=acme" -H "Authorization: Bearer $ZTOPS_TOKEN"
```

If the search returns nothing, the program is not registered yet — create it
with `POST` (below).

## Writable fields

Create accepts **only** this allow-list:

| Field | Required | Notes |
| --- | --- | --- |
| `name` | yes | Display name, up to 200 characters. |
| `website` | no | Must be an `http`/`https` URL. Other schemes are rejected. |
| `description` | no | Free text. |

Any other key in the body — including `slug`, `created_by`,
`created_by_email`, `id`, or an unknown field — is **rejected with 400**, not
silently ignored.

- **`slug`** is **derived server-side** from the name and is **never**
  client-settable. Sending a `slug` is a 400.
- **`created_by` / `created_by_email`** are set to the token owner.

Read-only in responses: `id`, `slug`, `created_by_email`, `created_at`,
`updated_at`.

## Duplicate vendors (409)

A vendor's slug is unique and is derived from its name, so two attempts to
register the same program collide. Instead of failing opaquely, the second
create returns **`409 Conflict`** with the **existing** vendor's `id` and
`slug` so you can reuse it:

```json
{
  "detail": "A vendor with this slug already exists.",
  "id": "<existing-uuid>",
  "slug": "acme-corporation"
}
```

On a 409, use the returned `id` as the `vendor` on your finding — do not retry
with a tweaked name. Note that names differing only in case, spacing or
punctuation can derive the **same** slug (e.g. `Acme Corp` and `ACME  Corp`),
and will collide.

## Pagination

List responses are page-number paginated with `page` and `page_size`
(default 50, maximum 100 — a larger `page_size` is clamped, never honored):

```json
{
  "count": 2,
  "next": "https://.../api/v1/vendors/?page=2&page_size=50",
  "previous": null,
  "results": [
    {
      "id": "<uuid>", "slug": "acme-corporation", "name": "Acme Corporation",
      "description": "", "website": "https://acme.example",
      "created_by_email": "you@example.com",
      "created_at": "<iso8601>", "updated_at": "<iso8601>"
    }
  ]
}
```

## Examples

```bash
export ZTOPS_TOKEN='ztops_<prefix>_<secret>'   # from your secret store
BASE=https://ztops.zerotrustoffsec.com/api/v1

# Resolve a name to a UUID
curl -sS "$BASE/vendors/?search=acme" -H "Authorization: Bearer $ZTOPS_TOKEN"

# Read one
curl -sS "$BASE/vendors/<id>/" -H "Authorization: Bearer $ZTOPS_TOKEN"

# Create (slug is derived from the name server-side)
curl -sS -X POST "$BASE/vendors/" \
  -H "Authorization: Bearer $ZTOPS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"Acme Corporation","website":"https://acme.example",
       "description":"Public bug bounty program"}'
# -> 201 with {"id":"<uuid>","slug":"acme-corporation", ...}

# Then attach a finding to the returned id
curl -sS -X POST "$BASE/findings/" \
  -H "Authorization: Bearer $ZTOPS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"title":"Reflected XSS","vendor":"<uuid-from-above>","channel":"other",
       "narrative":"## Impact\n..."}'
```

## Errors

See the [overview](README.md#errors) for the shared status codes. For vendors
specifically:

- **400** — missing `name`, a `name` with no letters/digits to form a slug, an
  invalid/non-`http(s)` `website`, or an unknown/read-only field (e.g. `slug`).
- **403** — the token lacks `vendors:read` (read) or `vendors:write` (create).
- **404** — the vendor id does not exist.
- **409** — a vendor with the derived slug already exists; the body carries its
  `id` and `slug` to reuse.

## Scope matrix

| Scope | Lets the token | Does **not** let it |
| --- | --- | --- |
| `vendors:read` | List, search and read vendors | Create, edit or delete vendors |
| `vendors:write` | Create vendors | Edit or delete vendors, or change the creator |
