"""Tests for the export/purge operator management commands.

These back the one-time data migration off arbitrary file attachments:
``export_file_attachments`` (read-only archive) then
``purge_file_attachments`` (destructive, dedup-aware, --confirm-gated).
"""

from __future__ import annotations

import json
from io import StringIO
from typing import TYPE_CHECKING

import pytest
from django.core.management import call_command

from apps.accounts.models import Role, User
from apps.attachments.models import Attachment, ScanStatus
from apps.attachments.storage import store_bytes
from apps.findings.models import Channel, Finding, ReviewState
from apps.vendors.models import Vendor

if TYPE_CHECKING:
    from pathlib import Path


def _finding() -> Finding:
    owner = User.objects.create_user(
        email="cmd@example.com",
        display_name="cmd",
        role=Role.SUPERADMIN.value,
    )
    vendor, _ = Vendor.objects.get_or_create(slug="vc", defaults={"name": "VC"})
    return Finding.objects.create(
        internal_id="CMD-1",
        title="x",
        vendor=vendor,
        channel=Channel.OTHER,
        reported_by=owner,
        review_state=ReviewState.APPROVED.value,
    )


def _attach(finding: Finding, payload: bytes, *, inline: bool, name: str) -> Attachment:
    sha256, _path, size = store_bytes(payload, str(finding.id))
    return Attachment.objects.create(
        finding=finding,
        filename=name,
        content_type="image/png" if inline else "application/octet-stream",
        size_bytes=size,
        sha256_hash=sha256,
        storage_path="",
        uploaded_by=finding.reported_by,
        uploaded_by_email="cmd@example.com",
        is_inline_image=inline,
        scan_status=ScanStatus.SKIPPED,
    )


# ---- export --------------------------------------------------------------


@pytest.mark.django_db
def test_export_archives_only_non_inline_and_changes_nothing(
    settings_root: Path,
    tmp_path: Path,
) -> None:
    f = _finding()
    file_att = _attach(f, b"file-bytes", inline=False, name="poc.bin")
    inline_att = _attach(f, b"image-bytes", inline=True, name="shot.png")
    out = tmp_path / "archive"

    call_command("export_file_attachments", "--output", str(out), stdout=StringIO())

    manifest = json.loads((out / "manifest.json").read_text())
    ids = {e["id"] for e in manifest["attachments"]}
    assert ids == {str(file_att.id)}  # inline excluded
    assert manifest["attachment_count"] == 1
    assert manifest["blobs_copied"] == 1
    # The archived blob was copied out.
    assert (out / "blobs" / str(f.id) / file_att.sha256_hash).read_bytes() == b"file-bytes"
    # Nothing in the DB or live store changed.
    assert Attachment.objects.filter(pk=file_att.id).exists()
    assert Attachment.objects.filter(pk=inline_att.id).exists()
    assert (settings_root / str(f.id) / file_att.sha256_hash).exists()
    assert (settings_root / str(f.id) / inline_att.sha256_hash).exists()


@pytest.mark.django_db
def test_export_records_rows_with_missing_blob(settings_root: Path, tmp_path: Path) -> None:
    f = _finding()
    att = _attach(f, b"gone", inline=False, name="gone.bin")
    # Simulate a metadata row whose blob is absent on this host.
    (settings_root / str(f.id) / att.sha256_hash).unlink()
    out = tmp_path / "archive"

    call_command("export_file_attachments", "--output", str(out), stdout=StringIO())
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["blobs_missing"] == 1
    assert manifest["attachments"][0]["blob_archived"] is False


# ---- purge ---------------------------------------------------------------


@pytest.mark.django_db
def test_purge_dry_run_deletes_nothing(settings_root: Path) -> None:
    f = _finding()
    file_att = _attach(f, b"f", inline=False, name="a.bin")
    out = StringIO()
    call_command("purge_file_attachments", stdout=out)
    assert "DRY RUN" in out.getvalue()
    assert Attachment.objects.filter(pk=file_att.id).exists()
    assert (settings_root / str(f.id) / file_att.sha256_hash).exists()


@pytest.mark.django_db
def test_purge_confirm_deletes_only_non_inline(settings_root: Path) -> None:
    f = _finding()
    file_att = _attach(f, b"file", inline=False, name="a.bin")
    inline_att = _attach(f, b"img", inline=True, name="b.png")
    file_blob = settings_root / str(f.id) / file_att.sha256_hash
    inline_blob = settings_root / str(f.id) / inline_att.sha256_hash

    call_command("purge_file_attachments", "--confirm", stdout=StringIO())

    assert not Attachment.objects.filter(pk=file_att.id).exists()
    assert Attachment.objects.filter(pk=inline_att.id).exists()
    assert not file_blob.exists()
    assert inline_blob.exists()


@pytest.mark.django_db
def test_purge_keeps_blob_shared_with_inline(settings_root: Path) -> None:
    """Dedup: a non-inline row sharing bytes with an inline row is deleted,
    but the shared blob is kept because the inline row still references it."""
    f = _finding()
    shared = b"same-bytes"
    file_att = _attach(f, shared, inline=False, name="a.bin")
    inline_att = _attach(f, shared, inline=True, name="b.png")
    assert file_att.sha256_hash == inline_att.sha256_hash
    blob = settings_root / str(f.id) / file_att.sha256_hash

    call_command("purge_file_attachments", "--confirm", stdout=StringIO())

    assert not Attachment.objects.filter(pk=file_att.id).exists()
    assert Attachment.objects.filter(pk=inline_att.id).exists()
    assert blob.exists()  # retained — still referenced by the inline row


@pytest.mark.django_db
def test_purge_is_idempotent(settings_root: Path) -> None:
    f = _finding()
    _attach(f, b"file", inline=False, name="a.bin")
    call_command("purge_file_attachments", "--confirm", stdout=StringIO())
    out = StringIO()
    call_command("purge_file_attachments", "--confirm", stdout=out)
    assert "Nothing to do" in out.getvalue()
    assert not Attachment.objects.filter(is_inline_image=False).exists()
    _ = settings_root
