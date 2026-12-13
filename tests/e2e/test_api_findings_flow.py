"""End-to-end: passkey sign-in -> step-up -> mint token -> create & read a
finding over the wire.

Extends the Phase A token flow to the Phase B finding endpoints, proving the
minted bearer token (scoped findings:read + findings:write) can create a
finding and read it back through ``/api/v1/`` with no session cookie.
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
def test_mint_token_then_create_and_read_finding(client: Client) -> None:
    cache.clear()
    authenticator = VirtualAuthenticator()
    user, _ = _register(
        client,
        user_email="agent-findings@example.com",
        user_display_name="Agent Findings",
        authenticator=authenticator,
    )
    _login(client, authenticator=authenticator)
    vendor = Vendor.objects.create(slug="globex", name="Globex")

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
        "name": "e2e findings agent",
        "scopes": ["findings:read", "findings:write"],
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

    # Create a finding over the wire.
    create_resp = client.post(
        "/api/v1/findings/",
        data=json.dumps(
            {
                "title": "e2e over the wire",
                "vendor": str(vendor.id),
                "channel": "other",
                "narrative": "raw markdown body",
                "references": ["https://example.com/advisory"],
            },
        ),
        content_type="application/json",
        **auth,
    )
    assert create_resp.status_code == 201, create_resp.content
    finding_id = create_resp.json()["id"]
    assert Finding.objects.filter(pk=finding_id, reported_by=user).exists()

    # Read it back.
    read_resp = client.get(f"/api/v1/findings/{finding_id}/", **auth)
    assert read_resp.status_code == 200
    data = read_resp.json()
    assert data["title"] == "e2e over the wire"
    assert data["narrative"] == "raw markdown body"
    assert data["reported_by"] == str(user.id)

    # List includes it.
    listed = client.get("/api/v1/findings/", **auth)
    assert listed.status_code == 200
    assert finding_id in {row["id"] for row in listed.json()["results"]}
    cache.clear()
