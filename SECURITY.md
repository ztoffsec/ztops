# Security Policy

ZTOps is a security platform built by security researchers. We take reports seriously and we will work with reporters in good faith.

## Reporting a vulnerability

Email: **security@zerotrustoffsec.com**

Include:

- Affected component (UI / API / deployment / dependency).
- Reproduction steps. PoC code/script if applicable.
- Impact (what an attacker gains).
- Your preferred disclosure timeline if it differs from the default.

Do **not** open a public GitHub issue for security reports. The issue tracker is for non-security bugs.

Expect an initial acknowledgement within **72 hours**.

## Supported versions

Only the `main` branch is supported. There is no LTS branch. Production deployments should pin to a recent tagged release and upgrade promptly.

| Version       | Supported          |
| ------------- | ------------------ |
| `main` (HEAD) | :white_check_mark: |
| Anything else | :x:                |

## Disclosure timeline

Default: **90 days** from initial acknowledgement to public disclosure, or sooner if a fix ships and is deployed.

We will negotiate longer windows when the underlying issue is in a transitive dependency we do not control, or when a coordinated disclosure with another vendor is in progress.

## Scope

In scope:

- Code in this repository.
- The production deployment at `https://ztops.zerotrustoffsec.com`.

Out of scope (report upstream):

- Third-party dependencies (Django, Postgres, etc.). Report to upstream first; we will track and patch downstream.
- Findings that require operator-side misconfiguration not produced by this repo's defaults.
- Self-XSS, social-engineering, physical attacks, denial-of-service against the public site by traffic flooding.

## Safe harbor

Good-faith research is welcomed. Do not access data that is not yours, do not pivot, do not exfiltrate. If you make a mistake in good faith and report it promptly, we will not pursue.

## Hardening commitments built into this codebase

These are enforced by code, not policy:

- WebAuthn-only authentication. No password path exists.
- Two-person rule on superadmin-destructive actions.
- Append-only audit log enforced at the Postgres role layer.
- Per-object access control (`can_user_view` / `can_user_edit`) on every finding, note, and attachment — no cross-user data exposure via a missing filter.
- No arbitrary file uploads. The only upload path is inline images embedded in markdown: they are re-encoded server-side with Pillow (which strips EXIF/metadata, defeats polyglots, and rejects SVG/HTML/scripts), stored content-addressed outside the static-files tree under non-user-controlled paths, and served only to users who can view the finding — `inline` with their re-encoded raster `image/*` type and `X-Content-Type-Options: nosniff`. The re-encode is the active defense; anti-virus scanning is planned but not yet wired. This inline-image upload is also reachable through the authenticated, scoped (`attachments:write`) agent API, gated by the same per-object view/edit checks and a per-finding image cap, and defended by the same Pillow re-encode — still no arbitrary files (no videos, scripts or general file store).
- Rate limiting on the unauthenticated login / enrollment endpoints.
- CSP, HSTS, COOP, COEP, X-Frame-Options on every response.
- API tokens (`/api/v1/`, `Authorization: Bearer`): hashed at rest (argon2id, plaintext shown once), scoped (deny by default), short-lived (30-day default, 90-day hard maximum enforced in the database), idle-expire after 14 days unused, instantly revocable by the owner or a superadmin. Minting a token requires a fresh passkey assertion (step-up). The API accepts bearer tokens only (session cookies never authenticate it), with per-token throttling and per-IP limits on failed authentication. A token acts only as its owner: the finding endpoints enforce the same per-object `can_user_view` / `can_user_edit` checks as the UI (a finding the owner cannot view returns 404, not 403), writes are mass-assignment-limited to an explicit field allow-list, and `review_state`, review approval and superadmin actions are never writable or reachable through the API.
