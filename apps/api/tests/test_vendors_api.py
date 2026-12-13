"""Agent-API vendor endpoints: list/search, detail, create, and the
scope / mass-assignment / duplicate-slug defences.

Vendors are globally visible to any authenticated user, so there is no
per-object view gate — the scope layer is the only authorization gate. These
tests pin that, plus the server-side slug derivation (never client-settable)
and the agent-recoverable 409 on a duplicate slug.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from apps.audit.models import AuditAction, AuditLogEntry
from apps.vendors.models import Vendor

from .conftest import MakeToken

if TYPE_CHECKING:
    from django.test import Client

    from apps.accounts.models import User


def _auth(raw: str) -> dict[str, str]:
    return {"HTTP_AUTHORIZATION": f"Bearer {raw}"}


def _post(client: Client, url: str, body: dict, raw: str):  # noqa: ANN202
    return client.post(url, data=json.dumps(body), content_type="application/json", **_auth(raw))


# --- list / search -----------------------------------------------------------


@pytest.mark.django_db
def test_list_returns_all_vendors(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    Vendor.objects.create(slug="acme", name="Acme")
    Vendor.objects.create(slug="globex", name="Globex")
    _, raw = make_token(alice, scopes=["vendors:read"])
    resp = client.get("/api/v1/vendors/", **_auth(raw))
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 2
    assert {row["slug"] for row in body["results"]} == {"acme", "globex"}
    # created_by_email is exposed (mirrors FindingSerializer.reported_by_email).
    assert all("created_by_email" in row for row in body["results"])


@pytest.mark.django_db
def test_search_matches_name_case_insensitive(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    Vendor.objects.create(slug="acme", name="Acme Corporation")
    Vendor.objects.create(slug="globex", name="Globex")
    _, raw = make_token(alice, scopes=["vendors:read"])
    resp = client.get("/api/v1/vendors/?search=ACME", **_auth(raw))
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 1
    assert body["results"][0]["slug"] == "acme"


@pytest.mark.django_db
def test_search_matches_slug_case_insensitive(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    Vendor.objects.create(slug="acme-security", name="Totally Different Name")
    Vendor.objects.create(slug="globex", name="Globex")
    _, raw = make_token(alice, scopes=["vendors:read"])
    resp = client.get("/api/v1/vendors/?search=ACME-SEC", **_auth(raw))
    assert resp.status_code == 200
    body = resp.json()
    assert {row["slug"] for row in body["results"]} == {"acme-security"}


# --- detail ------------------------------------------------------------------


@pytest.mark.django_db
def test_detail_returns_vendor(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    vendor = Vendor.objects.create(slug="acme", name="Acme", website="https://acme.example")
    _, raw = make_token(alice, scopes=["vendors:read"])
    resp = client.get(f"/api/v1/vendors/{vendor.id}/", **_auth(raw))
    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == str(vendor.id)
    assert data["slug"] == "acme"
    assert data["website"] == "https://acme.example"


@pytest.mark.django_db
def test_detail_unknown_is_404(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    _, raw = make_token(alice, scopes=["vendors:read"])
    missing = "00000000-0000-0000-0000-000000000000"
    assert client.get(f"/api/v1/vendors/{missing}/", **_auth(raw)).status_code == 404


# --- create happy path -------------------------------------------------------


@pytest.mark.django_db
def test_create_sets_owner_and_derives_slug(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    _, raw = make_token(alice, scopes=["vendors:write"])
    body = {
        "name": "Acme Corporation",
        "website": "https://acme.example",
        "description": "a program",
    }
    resp = _post(client, "/api/v1/vendors/", body, raw)
    assert resp.status_code == 201, resp.content
    data = resp.json()
    vendor = Vendor.objects.get(pk=data["id"])
    # Slug derived server-side from the name, never supplied by the client.
    assert vendor.slug == "acme-corporation"
    assert data["slug"] == "acme-corporation"
    # Owner attribution is the token owner.
    assert vendor.created_by_id == alice.pk
    assert vendor.created_by_email == alice.email
    assert data["created_by_email"] == alice.email
    assert AuditLogEntry.objects.filter(
        action=AuditAction.VENDOR_CREATED_API,
        target_id=str(vendor.id),
    ).exists()


@pytest.mark.django_db
def test_create_minimal_name_only(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    _, raw = make_token(alice, scopes=["vendors:write"])
    resp = _post(client, "/api/v1/vendors/", {"name": "Globex"}, raw)
    assert resp.status_code == 201
    vendor = Vendor.objects.get(pk=resp.json()["id"])
    assert vendor.slug == "globex"
    assert vendor.website == ""
    assert vendor.description == ""


# --- duplicate slug -> 409 ---------------------------------------------------


@pytest.mark.django_db
def test_create_duplicate_slug_is_409_with_existing_id(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    existing = Vendor.objects.create(slug="acme-corporation", name="Acme Corporation")
    _, raw = make_token(alice, scopes=["vendors:write"])
    # A different display name that slugifies to the same slug still collides.
    resp = _post(client, "/api/v1/vendors/", {"name": "ACME  Corporation"}, raw)
    assert resp.status_code == 409, resp.content
    data = resp.json()
    assert data["id"] == str(existing.id)
    assert data["slug"] == "acme-corporation"
    # No near-duplicate was created.
    assert Vendor.objects.filter(slug="acme-corporation").count() == 1


# --- scope enforcement (deny by default) -------------------------------------


@pytest.mark.django_db
def test_read_without_vendors_read_is_403(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    vendor = Vendor.objects.create(slug="acme", name="Acme")
    _, raw = make_token(alice, scopes=["findings:read"])
    assert client.get("/api/v1/vendors/", **_auth(raw)).status_code == 403
    assert client.get(f"/api/v1/vendors/{vendor.id}/", **_auth(raw)).status_code == 403


@pytest.mark.django_db
def test_create_without_vendors_write_is_403(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    # A read-only token (or any token lacking vendors:write) cannot create.
    _, raw = make_token(alice, scopes=["vendors:read"])
    resp = _post(client, "/api/v1/vendors/", {"name": "Acme"}, raw)
    assert resp.status_code == 403
    assert not Vendor.objects.exists()


# --- mass-assignment / strict fields -----------------------------------------


@pytest.mark.django_db
@pytest.mark.parametrize("field", ["slug", "created_by", "created_by_email", "id"])
def test_create_rejects_non_writable_fields(
    client: Client,
    alice: User,
    make_token: MakeToken,
    field: str,
) -> None:
    _, raw = make_token(alice, scopes=["vendors:write"])
    body = {"name": "Acme", field: "attacker-controlled"}
    resp = _post(client, "/api/v1/vendors/", body, raw)
    assert resp.status_code == 400, resp.content
    assert field in resp.json()
    assert not Vendor.objects.exists()


@pytest.mark.django_db
def test_create_rejects_unknown_field(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    _, raw = make_token(alice, scopes=["vendors:write"])
    resp = _post(client, "/api/v1/vendors/", {"name": "Acme", "is_admin": True}, raw)
    assert resp.status_code == 400
    assert "is_admin" in resp.json()


@pytest.mark.django_db
def test_client_slug_is_never_honoured(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    """Even though it is rejected, prove no row is created with the attacker
    slug — the slug is derived, never client-settable."""
    _, raw = make_token(alice, scopes=["vendors:write"])
    resp = _post(client, "/api/v1/vendors/", {"name": "Acme", "slug": "pwned"}, raw)
    assert resp.status_code == 400
    assert not Vendor.objects.filter(slug="pwned").exists()


# --- validation --------------------------------------------------------------


@pytest.mark.django_db
def test_create_missing_name_is_400(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    _, raw = make_token(alice, scopes=["vendors:write"])
    resp = _post(client, "/api/v1/vendors/", {"website": "https://acme.example"}, raw)
    assert resp.status_code == 400
    assert "name" in resp.json()


@pytest.mark.django_db
@pytest.mark.parametrize(
    "bad",
    [
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "ftp://acme.example/x",
        "not-a-url",
        "file:///etc/passwd",
    ],
)
def test_create_bad_website_is_400(
    client: Client,
    alice: User,
    make_token: MakeToken,
    bad: str,
) -> None:
    _, raw = make_token(alice, scopes=["vendors:write"])
    resp = _post(client, "/api/v1/vendors/", {"name": "Acme", "website": bad}, raw)
    assert resp.status_code == 400
    assert "website" in resp.json()
    assert not Vendor.objects.exists()


@pytest.mark.django_db
def test_create_name_without_sluggable_chars_is_400(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    """A name that slugifies to empty (e.g. only punctuation) is a clean 400
    on `name`, not a 500 from a blank unique slug."""
    _, raw = make_token(alice, scopes=["vendors:write"])
    resp = _post(client, "/api/v1/vendors/", {"name": "!!! ---"}, raw)
    assert resp.status_code == 400
    assert "name" in resp.json()
    assert not Vendor.objects.exists()


# --- pagination --------------------------------------------------------------


@pytest.mark.django_db
def test_pagination(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    for i in range(3):
        Vendor.objects.create(slug=f"v{i}", name=f"Vendor {i}")
    _, raw = make_token(alice, scopes=["vendors:read"])
    resp = client.get("/api/v1/vendors/?page_size=2", **_auth(raw))
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 3
    assert len(body["results"]) == 2
    assert body["next"] is not None
    page2 = client.get("/api/v1/vendors/?page_size=2&page=2", **_auth(raw))
    assert len(page2.json()["results"]) == 1


@pytest.mark.django_db
def test_pagination_page_size_capped(
    client: Client,
    alice: User,
    make_token: MakeToken,
) -> None:
    _, raw = make_token(alice, scopes=["vendors:read"])
    resp = client.get("/api/v1/vendors/?page_size=10000", **_auth(raw))
    assert resp.status_code == 200
