"""Agent-API inline-image upload endpoint.

``POST /api/v1/findings/{id}/images/`` exposes the existing inline-image
pipeline (``apps.attachments``) to a bearer token. These tests pin both
authorization layers (scope + per-object view/edit), the re-encode-driven
input rejection, the per-finding cap, the multipart-only parser deviation,
and the audit trail.
"""

from __future__ import annotations

import io
import json
from typing import TYPE_CHECKING

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from PIL import Image
from PIL.Image import DecompressionBombError

from apps.attachments.models import Attachment, ScanStatus
from apps.audit.models import AuditAction, AuditLogEntry
from apps.findings.models import ReviewState

from .conftest import MakeFinding, MakeToken

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from django.test import Client

    from apps.accounts.models import User

pytestmark = pytest.mark.django_db


def _auth(raw: str) -> dict[str, str]:
    return {"HTTP_AUTHORIZATION": f"Bearer {raw}"}


def _png_bytes(color: str = "red", size: tuple[int, int] = (3, 3)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format="PNG")
    return buf.getvalue()


def _jpeg_bytes(color: str = "blue", size: tuple[int, int] = (4, 4)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, format="JPEG")
    return buf.getvalue()


def _png_upload(name: str = "shot.png") -> SimpleUploadedFile:
    return SimpleUploadedFile(name, _png_bytes(), content_type="image/png")


def _url(finding_id: str) -> str:
    return f"/api/v1/findings/{finding_id}/images/"


@pytest.fixture
def image_store(settings: object, tmp_path: Path) -> Iterator[Path]:
    """Isolate the on-disk attachment store per test."""
    root = tmp_path / "attachments"
    root.mkdir()
    settings.ATTACHMENTS_ROOT = str(root)  # type: ignore[attr-defined]
    yield root


# --- happy paths -------------------------------------------------------------


def test_upload_png_returns_id_and_url(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
) -> None:
    finding = make_finding(alice)
    _, raw = make_token(alice, scopes=["attachments:write"])
    resp = client.post(_url(str(finding.id)), data={"image": _png_upload()}, **_auth(raw))
    assert resp.status_code == 201, resp.content
    body = resp.json()
    att = Attachment.objects.get(finding=finding)
    assert body["id"] == str(att.id)
    # Relative, same-origin serve URL the UI uses.
    assert body["url"] == f"/findings/artifacts/{finding.id}/{att.id}/image/"
    assert att.is_inline_image is True
    assert att.scan_status == ScanStatus.SKIPPED
    assert att.content_type == "image/png"


def test_upload_jpeg_is_reencoded_to_jpeg(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
) -> None:
    finding = make_finding(alice)
    _, raw = make_token(alice, scopes=["attachments:write"])
    upload = SimpleUploadedFile("shot.jpg", _jpeg_bytes(), content_type="image/jpeg")
    resp = client.post(_url(str(finding.id)), data={"image": upload}, **_auth(raw))
    assert resp.status_code == 201, resp.content
    att = Attachment.objects.get(finding=finding)
    assert att.content_type == "image/jpeg"


def test_uploaded_image_is_served_inline(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
) -> None:
    """The returned URL resolves through serve_image for a viewer."""
    finding = make_finding(alice)
    _, raw = make_token(alice, scopes=["attachments:write"])
    url = client.post(_url(str(finding.id)), data={"image": _png_upload()}, **_auth(raw)).json()[
        "url"
    ]
    # serve_image is the web-UI (session) endpoint; log in to fetch the bytes.
    client.force_login(alice)
    served = client.get(url)
    assert served.status_code == 200
    assert served["Content-Type"] == "image/png"
    assert served["X-Content-Type-Options"] == "nosniff"
    assert "inline" in served["Content-Disposition"]


def test_upload_writes_audit_entry(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
) -> None:
    finding = make_finding(alice)
    _, raw = make_token(alice, scopes=["attachments:write"])
    resp = client.post(_url(str(finding.id)), data={"image": _png_upload()}, **_auth(raw))
    att_id = resp.json()["id"]
    entry = AuditLogEntry.objects.get(
        action=AuditAction.FINDING_IMAGE_UPLOADED_API,
        target_id=str(finding.id),
    )
    assert entry.metadata["attachment_id"] == att_id
    assert entry.metadata["content_type"] == "image/png"
    assert entry.metadata["size_bytes"] > 0
    assert entry.metadata["via"] == "api"


def test_upload_dedups(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
) -> None:
    """Re-uploading identical bytes returns the same content-addressed row."""
    finding = make_finding(alice)
    _, raw = make_token(alice, scopes=["attachments:write"])
    ids = {
        client.post(_url(str(finding.id)), data={"image": _png_upload()}, **_auth(raw)).json()["id"]
        for _ in range(2)
    }
    assert len(ids) == 1
    assert Attachment.objects.filter(finding=finding).count() == 1


# --- authorization: scope + two-layer per-object -----------------------------


def test_scope_missing_is_403(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
) -> None:
    finding = make_finding(alice)
    _, raw = make_token(alice, scopes=["findings:write"])  # no attachments:write
    resp = client.post(_url(str(finding.id)), data={"image": _png_upload()}, **_auth(raw))
    assert resp.status_code == 403
    assert not Attachment.objects.filter(finding=finding).exists()


def test_not_viewable_finding_is_404(
    client: Client,
    alice: User,
    bob: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
) -> None:
    secret = make_finding(alice, review_state=ReviewState.PENDING.value)
    _, raw = make_token(bob, scopes=["attachments:write"])
    resp = client.post(_url(str(secret.id)), data={"image": _png_upload()}, **_auth(raw))
    assert resp.status_code == 404
    assert not Attachment.objects.filter(finding=secret).exists()


def test_viewable_not_editable_is_403(
    client: Client,
    alice: User,
    bob: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
) -> None:
    finding = make_finding(alice, review_state=ReviewState.APPROVED.value)
    _, raw = make_token(bob, scopes=["attachments:write"])
    resp = client.post(_url(str(finding.id)), data={"image": _png_upload()}, **_auth(raw))
    assert resp.status_code == 403
    assert not Attachment.objects.filter(finding=finding).exists()


# --- input rejection (re-encode guard) ---------------------------------------


def test_non_image_is_400(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
) -> None:
    finding = make_finding(alice)
    _, raw = make_token(alice, scopes=["attachments:write"])
    bad = SimpleUploadedFile("x.png", b"this is not an image at all", content_type="image/png")
    resp = client.post(_url(str(finding.id)), data={"image": bad}, **_auth(raw))
    assert resp.status_code == 400
    assert "image" in resp.json()
    assert not Attachment.objects.filter(finding=finding).exists()


def test_svg_with_script_is_400(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
) -> None:
    finding = make_finding(alice)
    _, raw = make_token(alice, scopes=["attachments:write"])
    svg = SimpleUploadedFile(
        "x.svg",
        b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
        content_type="image/svg+xml",
    )
    resp = client.post(_url(str(finding.id)), data={"image": svg}, **_auth(raw))
    assert resp.status_code == 400
    assert not Attachment.objects.filter(finding=finding).exists()


def test_oversize_is_400(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
    settings: object,
) -> None:
    finding = make_finding(alice)
    _, raw = make_token(alice, scopes=["attachments:write"])
    settings.ATTACHMENTS_MAX_SIZE = 10  # type: ignore[attr-defined]
    resp = client.post(_url(str(finding.id)), data={"image": _png_upload()}, **_auth(raw))
    assert resp.status_code == 400
    assert "image" in resp.json()


def test_decompression_bomb_is_400(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A huge-canvas image trips Pillow's bomb guard; the endpoint must map that
    to a clean 400 (fail closed), not surface a 500 to the caller."""

    def _boom(*_args: object, **_kwargs: object) -> None:
        raise DecompressionBombError("too big")

    monkeypatch.setattr("apps.api.views.attach_inline_image", _boom)
    finding = make_finding(alice)
    _, raw = make_token(alice, scopes=["attachments:write"])
    resp = client.post(_url(str(finding.id)), data={"image": _png_upload()}, **_auth(raw))
    assert resp.status_code == 400
    assert "image" in resp.json()
    assert not Attachment.objects.filter(finding=finding).exists()


# --- per-finding cap ---------------------------------------------------------


def test_cap_exceeded_is_409(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
    settings: object,
) -> None:
    finding = make_finding(alice)
    settings.API_MAX_IMAGES_PER_FINDING = 2  # type: ignore[attr-defined]
    # Fill the cap with inline-image rows directly (no Pillow work needed).
    for i in range(2):
        Attachment.objects.create(
            finding=finding,
            filename=f"img-{i}.png",
            content_type="image/png",
            size_bytes=1,
            sha256_hash=f"{i:064d}",
            is_inline_image=True,
            scan_status=ScanStatus.SKIPPED,
        )
    _, raw = make_token(alice, scopes=["attachments:write"])
    resp = client.post(_url(str(finding.id)), data={"image": _png_upload()}, **_auth(raw))
    assert resp.status_code == 409
    assert "maximum" in resp.json()["detail"]
    # No new row created.
    assert Attachment.objects.filter(finding=finding).count() == 2


# --- malformed request -------------------------------------------------------


def test_missing_file_is_400(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
) -> None:
    finding = make_finding(alice)
    _, raw = make_token(alice, scopes=["attachments:write"])
    resp = client.post(_url(str(finding.id)), data={}, **_auth(raw))
    assert resp.status_code == 400
    assert "image" in resp.json()


def test_wrong_field_name_is_400(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
) -> None:
    finding = make_finding(alice)
    _, raw = make_token(alice, scopes=["attachments:write"])
    resp = client.post(
        _url(str(finding.id)),
        data={"screenshot": _png_upload()},  # wrong field
        **_auth(raw),
    )
    assert resp.status_code == 400
    assert "image" in resp.json()
    assert not Attachment.objects.filter(finding=finding).exists()


def test_json_body_is_rejected(
    client: Client,
    alice: User,
    make_token: MakeToken,
    make_finding: MakeFinding,
    image_store: Path,
) -> None:
    """A JSON (non-multipart) body is refused by content negotiation (415).

    The endpoint is the only multipart one; it does not accept JSON.
    """
    finding = make_finding(alice)
    _, raw = make_token(alice, scopes=["attachments:write"])
    resp = client.post(
        _url(str(finding.id)),
        data=json.dumps({"image": "not a file"}),
        content_type="application/json",
        **_auth(raw),
    )
    assert resp.status_code == 415
    assert not Attachment.objects.filter(finding=finding).exists()
