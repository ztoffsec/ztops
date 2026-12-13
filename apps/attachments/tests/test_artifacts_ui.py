"""Tests for the attachment views after arbitrary file uploads were removed.

The arbitrary-file ``upload`` and ``download`` surfaces are gone; only inline
images remain. These tests pin that the routes no longer exist, that the
finding detail page references none of the removed routes (and no longer
shows an Artifacts tab), and that attachment deletion still works for inline
images with the redirect fixed now that the artifacts tab is gone.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from django.urls import NoReverseMatch, reverse

from apps.accounts.models import Role, User
from apps.attachments.models import Attachment, ScanStatus
from apps.attachments.storage import store_bytes
from apps.findings.models import Channel, Finding, ReviewState
from apps.vendors.models import Vendor

if TYPE_CHECKING:
    from pathlib import Path

    from django.test import Client


def _user(email: str, role: str = Role.REGULAR.value) -> User:
    return User.objects.create_user(email=email, display_name=email[:6], role=role)


def _finding(owner: User, internal_id: str = "ART-001") -> Finding:
    vendor, _ = Vendor.objects.get_or_create(slug="vart", defaults={"name": "VArt"})
    return Finding.objects.create(
        internal_id=internal_id,
        title="x",
        vendor=vendor,
        channel=Channel.OTHER,
        reported_by=owner,
        review_state=ReviewState.APPROVED.value,
    )


def _make_attachment(
    finding: Finding,
    uploader: User,
    payload: bytes,
    *,
    inline: bool,
) -> Attachment:
    """Create an Attachment row and its content-addressed blob on disk,
    bypassing any view (the upload views no longer exist)."""
    sha256, _path, size = store_bytes(payload, str(finding.id))
    return Attachment.objects.create(
        finding=finding,
        filename="image-x.png" if inline else "poc.bin",
        content_type="image/png" if inline else "application/octet-stream",
        size_bytes=size,
        sha256_hash=sha256,
        storage_path="",
        uploaded_by=uploader,
        uploaded_by_email=uploader.email,
        is_inline_image=inline,
        scan_status=ScanStatus.SKIPPED,
    )


# ---- the arbitrary-file routes are gone ---------------------------------


def test_upload_route_no_longer_exists() -> None:
    with pytest.raises(NoReverseMatch):
        reverse("attachments:upload", args=["00000000-0000-0000-0000-000000000000"])


def test_download_route_no_longer_exists() -> None:
    with pytest.raises(NoReverseMatch):
        reverse(
            "attachments:download",
            args=[
                "00000000-0000-0000-0000-000000000000",
                "00000000-0000-0000-0000-000000000001",
            ],
        )


@pytest.mark.django_db
def test_detail_page_references_no_removed_routes_and_has_no_artifacts_tab(
    client: Client,
    settings_root: Path,
) -> None:
    owner = _user("det@example.com")
    f = _finding(owner)
    # Even with an inline image present, nothing links to a removed route.
    _make_attachment(f, owner, b"\x89PNG-ish", inline=True)
    client.force_login(owner)
    resp = client.get(f"/findings/{f.id}/")
    assert resp.status_code == 200
    body = resp.content.decode()
    # No artifacts tab control or panel.
    assert 'data-tab-link="artifacts"' not in body
    assert 'data-tab-panel="artifacts"' not in body
    assert "tab=artifacts" not in body
    # No arbitrary-file download link or multipart upload dropzone.
    assert "/download/" not in body
    assert 'enctype="multipart/form-data"' not in body
    _ = settings_root


@pytest.mark.django_db
def test_artifacts_tab_query_param_falls_back_to_overview(
    client: Client,
    settings_root: Path,
) -> None:
    """A stale ?tab=artifacts link must not 500 — it falls back to overview."""
    owner = _user("stale@example.com")
    f = _finding(owner)
    client.force_login(owner)
    resp = client.get(f"/findings/{f.id}/?tab=artifacts")
    assert resp.status_code == 200
    body = resp.content.decode()
    assert 'data-tab-panel="overview"' in body
    _ = settings_root


# ---- delete still works for inline images -------------------------------


@pytest.mark.django_db
def test_uploader_can_delete_their_inline_image(
    client: Client,
    settings_root: Path,
) -> None:
    owner = _user("u@example.com")
    f = _finding(owner)
    att = _make_attachment(f, owner, b"inline-bytes", inline=True)
    blob = settings_root / str(f.id) / att.sha256_hash
    assert blob.exists()

    client.force_login(owner)
    response = client.post(f"/findings/artifacts/{f.id}/{att.id}/delete/")
    assert response.status_code == 302
    assert response["Location"] == f"/findings/{f.id}/"
    assert not Attachment.objects.filter(pk=att.id).exists()
    assert not blob.exists()


@pytest.mark.django_db
def test_random_user_cannot_delete_someone_elses(
    client: Client,
    settings_root: Path,
) -> None:
    owner = _user("orig@example.com")
    other = _user("oth@example.com")
    f = _finding(owner)
    att = _make_attachment(f, owner, b"a", inline=True)

    client.force_login(other)
    response = client.post(f"/findings/artifacts/{f.id}/{att.id}/delete/")
    assert response.status_code == 404
    assert Attachment.objects.filter(pk=att.id).exists()
    _ = settings_root


@pytest.mark.django_db
def test_superadmin_can_delete_anyones(
    client: Client,
    settings_root: Path,
) -> None:
    owner = _user("sao@example.com")
    su = _user("su@example.com", role=Role.SUPERADMIN.value)
    f = _finding(owner)
    att = _make_attachment(f, owner, b"sa", inline=True)

    client.force_login(su)
    response = client.post(f"/findings/artifacts/{f.id}/{att.id}/delete/")
    assert response.status_code == 302
    assert not Attachment.objects.filter(pk=att.id).exists()
    _ = settings_root


@pytest.mark.django_db
def test_delete_keeps_blob_shared_with_another_row(
    client: Client,
    settings_root: Path,
) -> None:
    """Content-addressed dedup: deleting one row must not remove a blob that
    another row still references."""
    owner = _user("dedup@example.com")
    f = _finding(owner)
    payload = b"shared-bytes"
    a1 = _make_attachment(f, owner, payload, inline=True)
    a2 = _make_attachment(f, owner, payload, inline=True)
    assert a1.sha256_hash == a2.sha256_hash
    blob = settings_root / str(f.id) / a1.sha256_hash

    client.force_login(owner)
    resp = client.post(f"/findings/artifacts/{f.id}/{a1.id}/delete/")
    assert resp.status_code == 302
    assert not Attachment.objects.filter(pk=a1.id).exists()
    assert Attachment.objects.filter(pk=a2.id).exists()
    assert blob.exists()  # still referenced by a2


# ---- finding deletion cascades to attachment blobs ----------------------


@pytest.mark.django_db
def test_finding_delete_purges_attachment_bucket(
    client: Client,
    settings_root: Path,
) -> None:
    owner = _user("p@example.com")  # reporter can delete their own finding
    f = _finding(owner)
    _make_attachment(f, owner, b"p", inline=True)
    bucket = settings_root / str(f.id)
    assert bucket.exists()

    client.force_login(owner)
    response = client.post(f"/findings/{f.id}/delete/")
    assert response.status_code == 302
    assert not bucket.exists()
