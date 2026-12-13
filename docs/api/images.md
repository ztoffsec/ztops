# Inline images API

Upload a screenshot (or other raster image) as an **inline image** on a
finding, then embed the returned URL in the finding's Markdown so client-grade
reports can carry visual evidence.

All the transport and auth rules from the [overview](README.md) apply
unchanged — `Authorization: Bearer` only — with **one deliberate exception on
this endpoint**: it accepts `multipart/form-data` instead of JSON (see
[Request](#request) below). Every other endpoint remains JSON-only.

> This is **not** a general file-attachment API. Only raster images are
> accepted, and every upload is re-encoded server-side (see
> [What happens to your image](#what-happens-to-your-image)). There is no way
> to store videos, scripts or arbitrary files — put scripts inline as Markdown
> code blocks and link videos externally.

## Endpoint

| Method | Path | Scope | Purpose |
| --- | --- | --- | --- |
| POST | `/api/v1/findings/{id}/images/` | `attachments:write` | Upload an inline image to a finding you can edit. |

`{id}` is the finding UUID. Access is gated exactly like a finding write:

- The finding must be **viewable** by the token owner, or the call returns
  **404** (existence is never disclosed).
- The owner must be able to **edit** it (assigned researcher or superadmin), or
  the call returns **403**.

## Request

Send the image as a single multipart file field named **`image`**:

```bash
export ZTOPS_TOKEN='ztops_<prefix>_<secret>'   # from your secret store
BASE=https://ztops.zerotrustoffsec.com/api/v1

curl -sS -X POST "$BASE/findings/<id>/images/" \
  -H "Authorization: Bearer $ZTOPS_TOKEN" \
  -F 'image=@screenshot.png'
```

- `Content-Type: multipart/form-data` (curl's `-F` sets this). A JSON body is
  **rejected with 415** — this endpoint is the only one that takes multipart.
- One file per request, in the `image` field. A missing file or a different
  field name is a **400**.

### Limits

| Property | Value |
| --- | --- |
| Accepted input | Any raster image Pillow can decode (PNG, JPEG, GIF, WebP, …) |
| Maximum size | 100 MiB per image |
| Output format | Re-encoded to **PNG** (or **JPEG** for photographic sources) |
| Images per finding | 100 (newer uploads are rejected once the cap is reached) |

## Response

**201 Created:**

```json
{
  "id": "<attachment-uuid>",
  "url": "/findings/artifacts/<finding-id>/<attachment-id>/image/"
}
```

- `url` is a **relative, same-origin** path — the same URL the web UI serves the
  image from. It is only served to users who can view the finding.
- Uploading the same bytes twice returns the **same** `id`/`url` (images are
  content-addressed and de-duplicated per finding).

## Embedding the image in a finding

The upload does **not** place the image anywhere by itself. Embed the returned
URL in the finding's Markdown (`narrative`, `poc` or `remediation`) with a
normal image tag, via a [finding PATCH](findings.md):

```bash
curl -sS -X PATCH "$BASE/findings/<id>/" \
  -H "Authorization: Bearer $ZTOPS_TOKEN" -H 'Content-Type: application/json' \
  -d '{"narrative":"## PoC\n\n![login bypass](/findings/artifacts/<finding-id>/<attachment-id>/image/)\n"}'
```

The relative URL survives the Markdown sanitizer and renders inline in the UI
and in generated reports. Use the relative path exactly as returned; absolute
or cross-origin image URLs are not required and may be stripped.

## What happens to your image

Uploaded bytes are never trusted or served as-is. On upload the image is:

1. Rejected if it exceeds the size limit.
2. **Decoded and re-encoded** with Pillow to a clean PNG/JPEG raster. This
   strips EXIF/metadata, defeats polyglot files (e.g. a PNG with appended
   HTML/JS), and rejects anything that is not a decodable raster image
   (SVG, HTML and scripts are refused with **400**).
3. Stored content-addressed and served `inline` with its re-encoded `image/*`
   type and `X-Content-Type-Options: nosniff`, only to users who can view the
   finding.

## Errors

See the [overview](README.md#errors) for the shared status codes. For this
endpoint specifically:

- **400** — no file in the `image` field, wrong field name, a file that is not
  a decodable raster image, or one over the 100 MiB limit.
- **403** — the token lacks `attachments:write`, or the owner can view but not
  edit the finding.
- **404** — the finding does not exist, or the owner cannot view it.
- **409** — the finding already holds the maximum number of inline images.
- **415** — the body was not `multipart/form-data` (e.g. a JSON body).
