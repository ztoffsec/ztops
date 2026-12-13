"""End-to-end: passkey sign-in -> step-up -> mint token -> create a finding,
upload an inline image over the API, embed its URL in the narrative, read back.

Proves the minted bearer token (scoped findings:write + attachments:write) can
drive the full agent evidence flow with no session cookie: upload a screenshot
through the multipart image endpoint and embed the returned same-origin URL in
the finding's markdown via PATCH.
"""

from __future__ import annotations

import io
import json
import re
from typing import TYPE_CHECKING

import pytest
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from PIL import Image

from apps.api.models import ApiToken
from apps.attachments.models import Attachment
from apps.vendors.models import Vendor

from ._virtual_authenticator import VirtualAuthenticator
from .test_passkey_flow import _b64u_decode, _login, _register

if TYPE_CHECKING:
    from pathlib import Path

    from django.test import Client

_ORIGIN = "http://testserver"
_TOKEN_RE = re.compile(r"ztops_[0-9a-f]{12}_[A-Za-z0-9_-]{43}")


def _png_bytes() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (5, 5), "green").save(buf, format="PNG")
    return buf.getvalue()


@pytest.mark.e2e
@pytest.mark.django_db
def test_mint_token_then_upload_and_embed_image(
    client: Client,
    settings: object,
    tmp_path: Path,
) -> None:
    cache.clear()
    root = tmp_path / "attachments"
    root.mkdir()
    settings.ATTACHMENTS_ROOT = str(root)  # type: ignore[attr-defined]

    authenticator = VirtualAuthenticator()
    user, _ = _register(
        client,
        user_email="agent-images@example.com",
        user_display_name="Agent Images",
        authenticator=authenticator,
    )
    _login(client, authenticator=authenticator)
    vendor = Vendor.objects.create(slug="initech", name="Initech")

    # Fresh step-up ceremony, then mint a scoped token.
    start = client.post(
        "/webauthn/step-up/start/",
        data=json.dumps({"purpose": "api_token_create"}),
        content_type="application/json",
    )
    assert start.status_code == 200
    options = start.json()
    assertion = authenticator.get(
        rp_id=options["rpId"],
        challenge=_b64u_decode(options["challenge"]),
        origin=_ORIGIN,
    )
    finish = client.post(
        "/webauthn/step-up/finish/",
        data=json.dumps(assertion),
        content_type="application/json",
    )
    assert finish.status_code == 200, finish.content

    # findings:write + attachments:write drive the upload/embed flow;
    # findings:read is added so the final GET-and-assert read-back works.
    form = {
        "name": "e2e images agent",
        "scopes": ["findings:read", "findings:write", "attachments:write"],
        "lifetime_days": "7",
    }
    created = client.post("/super/profile/api-tokens/", form)
    assert created.status_code == 200
    match = _TOKEN_RE.search(created.content.decode())
    assert match is not None
    raw = match.group(0)
    assert ApiToken.objects.filter(user=user).exists()

    auth = {"HTTP_AUTHORIZATION": f"Bearer {raw}"}

    # Create a finding over the wire.
    create_resp = client.post(
        "/api/v1/findings/",
        data=json.dumps(
            {"title": "needs a screenshot", "vendor": str(vendor.id), "channel": "other"},
        ),
        content_type="application/json",
        **auth,
    )
    assert create_resp.status_code == 201, create_resp.content
    finding_id = create_resp.json()["id"]

    # Upload an inline image (multipart) and get its same-origin URL.
    upload_resp = client.post(
        f"/api/v1/findings/{finding_id}/images/",
        data={"image": SimpleUploadedFile("evidence.png", _png_bytes(), content_type="image/png")},
        **auth,
    )
    assert upload_resp.status_code == 201, upload_resp.content
    image_url = upload_resp.json()["url"]
    assert Attachment.objects.filter(finding_id=finding_id, is_inline_image=True).count() == 1

    # Embed the URL in the narrative via PATCH.
    narrative = f"## PoC\n\n![evidence]({image_url})\n"
    patch_resp = client.patch(
        f"/api/v1/findings/{finding_id}/",
        data=json.dumps({"narrative": narrative}),
        content_type="application/json",
        **auth,
    )
    assert patch_resp.status_code == 200, patch_resp.content

    # Read the finding back and assert the embedded URL survived.
    read_resp = client.get(f"/api/v1/findings/{finding_id}/", **auth)
    assert read_resp.status_code == 200
    assert image_url in read_resp.json()["narrative"]
    cache.clear()
