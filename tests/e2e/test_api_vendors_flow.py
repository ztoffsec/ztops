"""End-to-end: passkey sign-in -> step-up -> mint token -> create a vendor,
then create a finding against the returned vendor id, over the wire.

Proves the minted bearer token (scoped vendors:write + findings:write) can
register a vendor and immediately attach a finding to it through ``/api/v1/``
with no session cookie — the gap this vendors API closes.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING

import pytest
from django.core.cache import cache

from apps.api.models import ApiToken
from apps.findings.models import Finding
from apps.vendors.models import Vendor

from ._virtual_authenticator import VirtualAuthenticator
from .test_passkey_flow import _b64u_decode, _login, _register

if TYPE_CHECKING:
    from django.test import Client

_ORIGIN = "http://testserver"
_TOKEN_RE = re.compile(r"ztops_[0-9a-f]{12}_[A-Za-z0-9_-]{43}")


@pytest.mark.e2e
@pytest.mark.django_db
def test_mint_token_then_create_vendor_and_finding(client: Client) -> None:
    cache.clear()
    authenticator = VirtualAuthenticator()
    user, _ = _register(
        client,
        user_email="agent-vendors@example.com",
        user_display_name="Agent Vendors",
        authenticator=authenticator,
    )
    _login(client, authenticator=authenticator)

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

    form = {
        "name": "e2e vendors agent",
        "scopes": ["vendors:write", "findings:write"],
        "lifetime_days": "7",
    }
    created = client.post("/super/profile/api-tokens/", form)
    assert created.status_code == 200
    match = _TOKEN_RE.search(created.content.decode())
    assert match is not None
    raw = match.group(0)
    token = ApiToken.objects.get(user=user)
    assert raw.startswith(f"ztops_{token.prefix}_")

    auth = {"HTTP_AUTHORIZATION": f"Bearer {raw}"}

    # Create a vendor over the wire; slug is derived server-side.
    vendor_resp = client.post(
        "/api/v1/vendors/",
        data=json.dumps({"name": "Globex Over The Wire", "website": "https://globex.example"}),
        content_type="application/json",
        **auth,
    )
    assert vendor_resp.status_code == 201, vendor_resp.content
    vendor_data = vendor_resp.json()
    vendor_id = vendor_data["id"]
    assert vendor_data["slug"] == "globex-over-the-wire"
    assert Vendor.objects.filter(pk=vendor_id, created_by=user).exists()

    # Attach a finding to the just-created vendor.
    finding_resp = client.post(
        "/api/v1/findings/",
        data=json.dumps(
            {
                "title": "e2e finding against new vendor",
                "vendor": vendor_id,
                "channel": "other",
                "narrative": "raw markdown body",
            },
        ),
        content_type="application/json",
        **auth,
    )
    assert finding_resp.status_code == 201, finding_resp.content
    finding_id = finding_resp.json()["id"]
    assert Finding.objects.filter(pk=finding_id, vendor_id=vendor_id, reported_by=user).exists()
    cache.clear()
