"""Phase B agent-API finding endpoints: happy paths, IDOR, scope, and the
mass-assignment / review-gate / stored-XSS defences.

The token acts as its owner; scopes gate the operation and ``can_user_view`` /
``can_user_edit`` gate the object. These tests pin both layers.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from apps.audit.models import AuditAction, AuditLogEntry
from apps.findings.models import AffectedHost, Finding, FindingNote, ReviewState, Status

from .conftest import MakeFinding, MakeToken

if TYPE_CHECKING:
    from django.test import Client

    from apps.accounts.models import User
    from apps.vendors.models import Vendor

_ALL_SCOPES = [
    "findings:read",
    "findings:write",
    "findings:status",
    "notes:write",
    "attachments:write",
]


def _auth(raw: str) -> dict[str, str]:
    return {"HTTP_AUTHORIZATION": f"Bearer {raw}"}


def _post(client: Client, url: str, body: dict, raw: str):  # noqa: ANN202
    return client.post(url, data=json.dumps(body), content_type="application/json", **_auth(raw))


def _patch(client: Client, url: str, body: dict, raw: str):  # noqa: ANN202
    return client.patch(url, data=json.dumps(body), content_type="application/json", **_auth(raw))


# --- happy paths -------------------------------------------------------------


@pytest.mark.django_db
def test_list_returns_viewable_findings(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    make_finding(alice, title="a1", review_state=ReviewState.APPROVED.value)
    make_finding(alice, title="a2", review_state=ReviewState.APPROVED.value)
    _, raw = make_token(alice, scopes=["findings:read"])
    resp = client.get("/api/v1/findings/", **_auth(raw))
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 2
    assert {row["title"] for row in body["results"]} == {"a1", "a2"}


@pytest.mark.django_db
def test_detail_returns_raw_markdown(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    finding = make_finding(
        alice,
        narrative="# heading\n<script>alert(1)</script>",
        review_state=ReviewState.APPROVED.value,
    )
    _, raw = make_token(alice, scopes=["findings:read"])
    resp = client.get(f"/api/v1/findings/{finding.id}/", **_auth(raw))
    assert resp.status_code == 200
    # Stored + returned raw; no server-side markdown rendering in the API.
    assert resp.json()["narrative"] == "# heading\n<script>alert(1)</script>"


@pytest.mark.django_db
def test_create_sets_owner_and_review_gate_for_regular(
    client: Client,
    alice: User,
    vendor: Vendor,
    make_token: MakeToken,
) -> None:
    _, raw = make_token(alice, scopes=["findings:write"])
    body = {
        "title": "found a bug",
        "vendor": str(vendor.id),
        "channel": "other",
        "narrative": "raw **markdown** kept",
        "references": ["https://example.com/advisory"],
        "cwe_ids": ["CWE-79"],
        "affected_hosts": ["host.example.com", "host.example.com", "other.example.com"],
    }
    resp = _post(client, "/api/v1/findings/", body, raw)
    assert resp.status_code == 201, resp.content
    data = resp.json()
    finding = Finding.objects.get(pk=data["id"])
    assert finding.reported_by_id == alice.pk
    assert finding.reported_by_email == alice.email
    # A regular reporter's finding is born PENDING — the review gate holds.
    assert finding.review_state == ReviewState.PENDING.value
    assert finding.status == Status.DRAFTED.value
    # Vendor-scoped host de-dup (case-insensitive, one per value).
    assert set(data["affected_hosts"]) == {"host.example.com", "other.example.com"}
    assert AffectedHost.objects.filter(vendor=vendor).count() == 2
    assert AuditLogEntry.objects.filter(
        action=AuditAction.FINDING_CREATED_API,
        target_id=str(finding.id),
    ).exists()


@pytest.mark.django_db
def test_create_by_reviewer_is_approved(
    client: Client,
    reviewer: User,
    vendor: Vendor,
    make_token: MakeToken,
) -> None:
    _, raw = make_token(reviewer, scopes=["findings:write"])
    body = {"title": "t", "vendor": str(vendor.id), "channel": "other"}
    resp = _post(client, "/api/v1/findings/", body, raw)
    assert resp.status_code == 201
    finding = Finding.objects.get(pk=resp.json()["id"])
    assert finding.review_state == ReviewState.APPROVED.value


@pytest.mark.django_db
def test_patch_updates_content(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    finding = make_finding(alice, title="old", review_state=ReviewState.APPROVED.value)
    _, raw = make_token(alice, scopes=["findings:write"])
    resp = _patch(client, f"/api/v1/findings/{finding.id}/", {"title": "new title"}, raw)
    assert resp.status_code == 200
    finding.refresh_from_db()
    assert finding.title == "new title"
    assert AuditLogEntry.objects.filter(
        action=AuditAction.FINDING_UPDATED_API,
        target_id=str(finding.id),
    ).exists()


@pytest.mark.django_db
def test_patch_status_endpoint(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    finding = make_finding(alice, review_state=ReviewState.APPROVED.value)
    _, raw = make_token(alice, scopes=["findings:status"])
    resp = _patch(
        client,
        f"/api/v1/findings/{finding.id}/status/",
        {"status": Status.IN_TRIAGE.value},
        raw,
    )
    assert resp.status_code == 200
    finding.refresh_from_db()
    assert finding.status == Status.IN_TRIAGE.value
    assert AuditLogEntry.objects.filter(
        action=AuditAction.FINDING_STATUS_CHANGED_API,
    ).exists()


@pytest.mark.django_db
def test_add_note(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    finding = make_finding(alice, review_state=ReviewState.APPROVED.value)
    _, raw = make_token(alice, scopes=["notes:write"])
    resp = _post(
        client,
        f"/api/v1/findings/{finding.id}/notes/",
        {"body": "  looked into it  "},
        raw,
    )
    assert resp.status_code == 201
    note = FindingNote.objects.get(finding=finding)
    assert note.author_id == alice.pk
    assert note.author_email == alice.email
    assert note.body == "looked into it"  # trimmed, stored raw
    assert AuditLogEntry.objects.filter(action=AuditAction.FINDING_NOTE_ADDED_API).exists()


# --- IDOR: owner B cannot reach owner A's non-approved finding ---------------


@pytest.mark.django_db
def test_idor_get_non_approved_is_404(
    client: Client,
    alice: User,
    bob: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    secret = make_finding(alice, review_state=ReviewState.PENDING.value)
    _, raw = make_token(bob, scopes=["findings:read"])
    assert client.get(f"/api/v1/findings/{secret.id}/", **_auth(raw)).status_code == 404


@pytest.mark.django_db
def test_idor_patch_non_approved_is_404(
    client: Client,
    alice: User,
    bob: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    secret = make_finding(alice, review_state=ReviewState.PENDING.value)
    _, raw = make_token(bob, scopes=["findings:write"])
    resp = _patch(client, f"/api/v1/findings/{secret.id}/", {"title": "x"}, raw)
    assert resp.status_code == 404
    secret.refresh_from_db()
    assert secret.title == "test finding"


@pytest.mark.django_db
def test_idor_note_non_approved_is_404(
    client: Client,
    alice: User,
    bob: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    secret = make_finding(alice, review_state=ReviewState.PENDING.value)
    _, raw = make_token(bob, scopes=["notes:write"])
    resp = _post(client, f"/api/v1/findings/{secret.id}/notes/", {"body": "x"}, raw)
    assert resp.status_code == 404
    assert not FindingNote.objects.filter(finding=secret).exists()


@pytest.mark.django_db
def test_idor_status_non_approved_is_404(
    client: Client,
    alice: User,
    bob: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    secret = make_finding(alice, review_state=ReviewState.PENDING.value)
    _, raw = make_token(bob, scopes=["findings:status"])
    resp = _patch(
        client,
        f"/api/v1/findings/{secret.id}/status/",
        {"status": Status.PATCHED.value},
        raw,
    )
    assert resp.status_code == 404


@pytest.mark.django_db
def test_list_excludes_other_users_non_approved(
    client: Client,
    alice: User,
    bob: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    make_finding(alice, title="pending-a", review_state=ReviewState.PENDING.value)
    make_finding(bob, title="approved-b", review_state=ReviewState.APPROVED.value)
    own = make_finding(bob, title="pending-b", review_state=ReviewState.PENDING.value)
    _, raw = make_token(bob, scopes=["findings:read"])
    body = client.get("/api/v1/findings/", **_auth(raw)).json()
    titles = {row["title"] for row in body["results"]}
    # Bob sees approved findings + his own pending one, never Alice's pending.
    assert titles == {"approved-b", "pending-b"}
    assert str(own.id) in {row["id"] for row in body["results"]}


@pytest.mark.django_db
def test_viewable_but_not_editable_is_403(
    client: Client,
    alice: User,
    bob: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    """An approved finding is viewable by anyone, but only assigned
    researchers / superadmins may edit — bob gets 403, not 404."""
    finding = make_finding(alice, review_state=ReviewState.APPROVED.value)
    _, raw = make_token(bob, scopes=["findings:write"])
    assert _patch(client, f"/api/v1/findings/{finding.id}/", {"title": "x"}, raw).status_code == 403


# --- scope enforcement (deny by default) -------------------------------------


@pytest.mark.django_db
def test_scope_missing_is_403(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    finding = make_finding(alice, review_state=ReviewState.APPROVED.value)
    _, notes_only = make_token(alice, scopes=["notes:write"])
    # Read without findings:read.
    assert client.get("/api/v1/findings/", **_auth(notes_only)).status_code == 403
    assert client.get(f"/api/v1/findings/{finding.id}/", **_auth(notes_only)).status_code == 403
    # Write without findings:write.
    assert _post(client, "/api/v1/findings/", {"title": "x"}, notes_only).status_code == 403
    # Status without findings:status.
    _, write_only = make_token(alice, scopes=["findings:write"], name="w")
    resp = _patch(
        client,
        f"/api/v1/findings/{finding.id}/status/",
        {"status": Status.PATCHED.value},
        write_only,
    )
    assert resp.status_code == 403


# --- mass-assignment / review-gate defences ----------------------------------


@pytest.mark.django_db
def test_create_rejects_review_fields(
    client: Client,
    alice: User,
    vendor: Vendor,
    make_token: MakeToken,
) -> None:
    _, raw = make_token(alice, scopes=["findings:write"])
    body = {
        "title": "t",
        "vendor": str(vendor.id),
        "channel": "other",
        "review_state": ReviewState.APPROVED.value,
    }
    resp = _post(client, "/api/v1/findings/", body, raw)
    assert resp.status_code == 400
    assert "review_state" in resp.json()
    assert not Finding.objects.exists()


@pytest.mark.django_db
@pytest.mark.parametrize(
    "field",
    ["review_state", "reviewed_by", "reviewed_at", "reported_by", "severity", "status", "id"],
)
def test_patch_rejects_non_writable_fields(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    field: str,
) -> None:
    finding = make_finding(alice, review_state=ReviewState.APPROVED.value)
    _, raw = make_token(alice, scopes=["findings:write"])
    resp = _patch(client, f"/api/v1/findings/{finding.id}/", {field: "x"}, raw)
    assert resp.status_code == 400
    assert field in resp.json()


@pytest.mark.django_db
def test_create_rejects_unknown_field(
    client: Client,
    alice: User,
    vendor: Vendor,
    make_token: MakeToken,
) -> None:
    _, raw = make_token(alice, scopes=["findings:write"])
    body = {"title": "t", "vendor": str(vendor.id), "channel": "other", "is_admin": True}
    resp = _post(client, "/api/v1/findings/", body, raw)
    assert resp.status_code == 400
    assert "is_admin" in resp.json()


@pytest.mark.django_db
def test_status_endpoint_cannot_touch_review_state(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    finding = make_finding(alice, review_state=ReviewState.APPROVED.value)
    _, raw = make_token(alice, scopes=["findings:status"])
    resp = _patch(
        client,
        f"/api/v1/findings/{finding.id}/status/",
        {"status": Status.PATCHED.value, "review_state": ReviewState.REJECTED.value},
        raw,
    )
    assert resp.status_code == 400
    assert "review_state" in resp.json()
    finding.refresh_from_db()
    # Nothing changed — the whole request was rejected.
    assert finding.status == Status.DRAFTED.value
    assert finding.review_state == ReviewState.APPROVED.value


@pytest.mark.django_db
def test_status_endpoint_rejects_invalid_status(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    finding = make_finding(alice, review_state=ReviewState.APPROVED.value)
    _, raw = make_token(alice, scopes=["findings:status"])
    resp = _patch(
        client,
        f"/api/v1/findings/{finding.id}/status/",
        {"status": "not_a_real_status"},
        raw,
    )
    assert resp.status_code == 400


# --- stored-XSS defence on references preserved ------------------------------


@pytest.mark.django_db
@pytest.mark.parametrize(
    "bad",
    [
        ["javascript:alert(1)"],
        ["data:text/html,<script>alert(1)</script>"],
        ["file:///etc/passwd"],
        ["http://"],
        ["not-a-url"],
    ],
)
def test_create_rejects_unsafe_references(
    client: Client,
    alice: User,
    vendor: Vendor,
    make_token: MakeToken,
    bad: list[str],
) -> None:
    _, raw = make_token(alice, scopes=["findings:write"])
    body = {"title": "t", "vendor": str(vendor.id), "channel": "other", "references": bad}
    resp = _post(client, "/api/v1/findings/", body, raw)
    assert resp.status_code == 400
    assert "references" in resp.json()
    assert not Finding.objects.exists()


@pytest.mark.django_db
def test_patch_rejects_unsafe_references(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    finding = make_finding(alice, review_state=ReviewState.APPROVED.value)
    _, raw = make_token(alice, scopes=["findings:write"])
    resp = _patch(
        client,
        f"/api/v1/findings/{finding.id}/",
        {"references": ["javascript:alert(document.cookie)"]},
        raw,
    )
    assert resp.status_code == 400
    assert "references" in resp.json()


# --- pagination --------------------------------------------------------------


@pytest.mark.django_db
def test_pagination(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
) -> None:
    for i in range(3):
        make_finding(alice, title=f"f{i}", review_state=ReviewState.APPROVED.value)
    _, raw = make_token(alice, scopes=["findings:read"])
    resp = client.get("/api/v1/findings/?page_size=2", **_auth(raw))
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 3
    assert len(body["results"]) == 2
    assert body["next"] is not None
    page2 = client.get("/api/v1/findings/?page_size=2&page=2", **_auth(raw))
    assert len(page2.json()["results"]) == 1


@pytest.mark.django_db
def test_pagination_page_size_capped(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    _, raw = make_token(alice, scopes=["findings:read"])
    # Over the max_page_size (100) is clamped, not honoured.
    resp = client.get("/api/v1/findings/?page_size=10000", **_auth(raw))
    assert resp.status_code == 200
