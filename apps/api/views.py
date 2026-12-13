"""API v1 views.

All API views subclass ``ApiView`` so they inherit the hardened defaults from
``settings.REST_FRAMEWORK`` (bearer auth only, JSON only, IsAuthenticated +
HasTokenScopes, per-token throttle) and ``Cache-Control: no-store``.

Authorization is two-layered on every view: the scope layer
(``required_scopes``) gates *which operation* a token may call; the per-object
layer (``Finding.can_user_view`` / ``can_user_edit``, applied here with the
token owner as the subject) gates *which object*. The two are ANDed — a scope
never widens per-object access. A finding the owner cannot view returns 404
(never 403) so the API does not leak the existence of findings under review.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.db.models.functions import Lower
from django.http import Http404
from PIL.Image import DecompressionBombError
from rest_framework import exceptions, status
from rest_framework.parsers import MultiPartParser
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.attachments.models import Attachment
from apps.attachments.views import InlineImageError, attach_inline_image
from apps.audit.models import AuditAction
from apps.findings.models import Finding, FindingNote
from apps.vendors.models import Vendor

from .pagination import FindingPagination, VendorPagination
from .serializers import (
    FindingNoteSerializer,
    FindingSerializer,
    FindingStatusSerializer,
    VendorSerializer,
)
from .services import audit_api

if TYPE_CHECKING:
    from rest_framework.request import Request


class ApiView(APIView):
    def finalize_response(
        self,
        request: Request,
        response: Any,
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        response = super().finalize_response(request, response, *args, **kwargs)
        # Responses carry user data; never let a shared or browser cache keep them.
        response["Cache-Control"] = "no-store"
        response["Pragma"] = "no-cache"
        return response


class MeView(ApiView):
    """Identity + token introspection. Any valid token may call it."""

    required_scopes = {"GET": frozenset()}

    def get(self, request: Request) -> Response:
        token = request.auth
        user = request.user
        return Response(
            {
                "user": {
                    "id": str(user.id),
                    "email": user.email,
                    "display_name": user.display_name,
                },
                "token": {
                    "id": str(token.id),
                    "name": token.name,
                    "prefix": token.prefix,
                    "scopes": list(token.scopes),
                    "created_at": token.created_at.isoformat(),
                    "expires_at": token.expires_at.isoformat(),
                },
            },
        )


class FindingApiView(ApiView):
    """Shared per-object access helpers for the finding endpoints."""

    def get_viewable_finding(self, request: Request, finding_id: str) -> Finding:
        """Return a finding the token owner may view, else 404.

        404 (not 403) on a non-viewable finding so the API never confirms the
        existence of a finding the owner cannot see (no enumeration of
        findings under review).
        """
        finding = (
            Finding.objects.select_related("vendor", "reported_by", "reviewed_by")
            .filter(pk=finding_id)
            .first()
        )
        if finding is None or not finding.can_user_view(request.user):
            raise Http404
        return finding

    @staticmethod
    def require_edit(request: Request, finding: Finding) -> None:
        """403 if the (viewable) finding is not editable by the token owner.

        The finding is already known to be viewable here, so a 403 leaks
        nothing new — it is the honest answer that the owner lacks write
        access, matching the UI's assigned-researchers/superadmin rule.
        """
        if not finding.can_user_edit(request.user):
            msg = "You do not have edit access to this finding."
            raise exceptions.PermissionDenied(msg)

    def _audit(
        self,
        request: Request,
        action: AuditAction,
        finding: Finding,
        metadata: dict[str, Any],
    ) -> None:
        audit_api(
            action=action,
            token=request.auth,
            actor=request.user,
            request=request._request,  # noqa: SLF001 — underlying HttpRequest for IP/UA
            target_kind="finding",
            target_id=str(finding.id),
            target_label=finding.internal_id,
            metadata=metadata,
        )


class FindingListCreateView(FindingApiView):
    """GET: list findings the owner can view. POST: create a finding."""

    required_scopes = {
        "GET": frozenset({"findings:read"}),
        "POST": frozenset({"findings:write"}),
    }

    def get(self, request: Request) -> Response:
        queryset = (
            Finding.viewable_by(request.user)
            .select_related("vendor", "reported_by", "reviewed_by")
            .order_by("-created_at")
        )
        paginator = FindingPagination()
        page = paginator.paginate_queryset(queryset, request, view=self)
        serializer = FindingSerializer(page, many=True, context={"request": request})
        return paginator.get_paginated_response(serializer.data)

    def post(self, request: Request) -> Response:
        serializer = FindingSerializer(data=request.data, context={"request": request})
        serializer.is_valid(raise_exception=True)
        finding = serializer.save()
        self._audit(
            request,
            AuditAction.FINDING_CREATED_API,
            finding,
            {"review_state": finding.review_state},
        )
        return Response(
            FindingSerializer(finding, context={"request": request}).data,
            status=status.HTTP_201_CREATED,
        )


class FindingDetailView(FindingApiView):
    """GET: finding detail. PATCH: partial update of content fields."""

    required_scopes = {
        "GET": frozenset({"findings:read"}),
        "PATCH": frozenset({"findings:write"}),
    }

    def get(self, request: Request, finding_id: str) -> Response:
        finding = self.get_viewable_finding(request, finding_id)
        return Response(FindingSerializer(finding, context={"request": request}).data)

    def patch(self, request: Request, finding_id: str) -> Response:
        finding = self.get_viewable_finding(request, finding_id)
        self.require_edit(request, finding)
        serializer = FindingSerializer(
            finding,
            data=request.data,
            partial=True,
            context={"request": request},
        )
        serializer.is_valid(raise_exception=True)
        changed = sorted(serializer.validated_data.keys())
        finding = serializer.save()
        self._audit(
            request,
            AuditAction.FINDING_UPDATED_API,
            finding,
            {"fields": changed},
        )
        return Response(FindingSerializer(finding, context={"request": request}).data)


class FindingStatusView(FindingApiView):
    """PATCH: change ``Finding.status`` only (never review_state)."""

    required_scopes = {"PATCH": frozenset({"findings:status"})}

    def patch(self, request: Request, finding_id: str) -> Response:
        finding = self.get_viewable_finding(request, finding_id)
        self.require_edit(request, finding)
        previous = finding.status
        serializer = FindingStatusSerializer(finding, data=request.data)
        serializer.is_valid(raise_exception=True)
        finding = serializer.save()
        self._audit(
            request,
            AuditAction.FINDING_STATUS_CHANGED_API,
            finding,
            {"from": previous, "to": finding.status},
        )
        return Response({"id": str(finding.id), "status": finding.status})


class FindingNoteCreateView(FindingApiView):
    """POST: append a note to a finding (owner must be able to edit it)."""

    required_scopes = {"POST": frozenset({"notes:write"})}

    def post(self, request: Request, finding_id: str) -> Response:
        finding = self.get_viewable_finding(request, finding_id)
        self.require_edit(request, finding)
        serializer = FindingNoteSerializer(data=request.data, context={"request": request})
        serializer.is_valid(raise_exception=True)
        note = FindingNote.objects.create(
            finding=finding,
            author=request.user,
            author_email=request.user.email,
            body=serializer.validated_data["body"],
        )
        self._audit(
            request,
            AuditAction.FINDING_NOTE_ADDED_API,
            finding,
            {"note_id": str(note.id)},
        )
        return Response(
            FindingNoteSerializer(note, context={"request": request}).data,
            status=status.HTTP_201_CREATED,
        )


class FindingImageUploadView(FindingApiView):
    """POST: upload an inline image (screenshot) to a finding.

    This is the ONLY multipart endpoint in the API. Every other endpoint is
    JSON-only (``settings.REST_FRAMEWORK['DEFAULT_PARSER_CLASSES']`` is
    ``JSONParser``); this view narrowly overrides ``parser_classes`` to accept
    ``multipart/form-data`` so an agent can send an image file. A non-multipart
    (e.g. JSON) body is rejected by DRF content negotiation (415). No cookies,
    session or CSRF are involved here — bearer auth only, same as every other
    endpoint — so the multipart deviation adds no CSRF surface.

    The bytes are never trusted: the existing inline-image pipeline
    (``apps.attachments.views.attach_inline_image`` -> ``reencode_image``) is
    reused unchanged. It enforces ``ATTACHMENTS_MAX_SIZE`` (100 MiB) and
    re-encodes with Pillow to a clean PNG/JPEG raster (stripping EXIF,
    polyglots and SVG scripts), then stores it content-addressed outside the
    static tree with ``is_inline_image=True`` / ``scan_status=SKIPPED``. The
    returned relative URL is the same-origin serve URL the UI uses; an agent
    embeds it in ``narrative``/``poc``/``remediation`` markdown via PATCH.

    Access is the two-layer finding gate, identical to PATCH/notes:
    ``get_viewable_finding`` (404 if the owner cannot view it) then
    ``require_edit`` (403 if the owner cannot edit it). A per-finding image cap
    (``API_MAX_IMAGES_PER_FINDING``) bounds abuse by an automated caller.
    """

    # Single-endpoint deviation from the API-wide JSON-only parser. Documented
    # in docs/api and the PR. Bearer-only, so no cookie/CSRF surface is added.
    parser_classes = (MultiPartParser,)
    required_scopes = {"POST": frozenset({"attachments:write"})}

    def post(self, request: Request, finding_id: str) -> Response:
        finding = self.get_viewable_finding(request, finding_id)
        self.require_edit(request, finding)

        # Cap check first (cheap COUNT) so an over-cap caller never triggers the
        # expensive Pillow decode/re-encode — the cap is a DoS bound, not just a
        # storage bound. 409 (not 400): the request is well-formed; it conflicts
        # with the finding's current state, and the caller can distinguish it.
        cap = int(settings.API_MAX_IMAGES_PER_FINDING)
        if Attachment.objects.filter(finding=finding, is_inline_image=True).count() >= cap:
            return Response(
                {"detail": f"This finding already has the maximum of {cap} inline images."},
                status=status.HTTP_409_CONFLICT,
            )

        upload_file = request.FILES.get("image")
        if upload_file is None:
            msg = "Attach the image as the multipart field 'image'."
            raise exceptions.ValidationError({"image": msg})

        try:
            attachment, url = attach_inline_image(finding, upload_file, request.user)
        except InlineImageError as exc:
            # too_large / not_an_image both map to a clean 400 with a stable,
            # non-leaky message; the raw bytes never reach the caller or a log.
            reason = exc.args[0]
            detail = (
                f"Image exceeds the maximum size of {settings.ATTACHMENTS_MAX_SIZE} bytes."
                if reason == "too_large"
                else "File is not a supported raster image (PNG/JPEG)."
            )
            raise exceptions.ValidationError({"image": detail}) from exc
        except DecompressionBombError as exc:
            # A tiny file can declare a huge canvas; Pillow's MAX_IMAGE_PIXELS
            # guard (inside reencode_image) raises before allocating, so no
            # memory is spent — but the error is not an InlineImageError. Map it
            # to a clean 400 here so this new automated-caller entry point fails
            # closed instead of surfacing a 500. The shared pipeline is untouched.
            raise exceptions.ValidationError(
                {"image": "Image dimensions are too large to process."},
            ) from exc

        self._audit(
            request,
            AuditAction.FINDING_IMAGE_UPLOADED_API,
            finding,
            {
                "attachment_id": str(attachment.id),
                "content_type": attachment.content_type,
                "size_bytes": attachment.size_bytes,
            },
        )
        return Response(
            {"id": str(attachment.id), "url": url},
            status=status.HTTP_201_CREATED,
        )


class VendorListCreateView(ApiView):
    """GET: list/search vendors. POST: create a vendor.

    Vendors are globally visible to any authenticated user in the UI, so there
    is no per-object view filter here — the scope layer is the only gate. The
    scope is still required (deny by default): ``vendors:read`` to list,
    ``vendors:write`` to create.
    """

    required_scopes = {
        "GET": frozenset({"vendors:read"}),
        "POST": frozenset({"vendors:write"}),
    }

    def get(self, request: Request) -> Response:
        # Lower("name") for a case-insensitive sort, matching the UI list.
        queryset = Vendor.objects.all().order_by(Lower("name"))
        search = request.query_params.get("search")
        if search:
            # Case-insensitive substring match on name OR slug so an agent can
            # resolve a program name to its UUID. ORM-parameterised; no raw SQL.
            queryset = queryset.filter(Q(name__icontains=search) | Q(slug__icontains=search))
        paginator = VendorPagination()
        page = paginator.paginate_queryset(queryset, request, view=self)
        serializer = VendorSerializer(page, many=True, context={"request": request})
        return paginator.get_paginated_response(serializer.data)

    def post(self, request: Request) -> Response:
        serializer = VendorSerializer(data=request.data, context={"request": request})
        serializer.is_valid(raise_exception=True)
        slug = serializer.validated_data["slug"]
        # Agent-recoverable duplicate handling: the slug is unique and derived
        # from the name, so two agents registering the same program collide.
        # Return 409 with the existing vendor's id/slug (not a 500 or opaque
        # 400) so the caller can reuse it, and never silently create a
        # near-duplicate. The pre-check is advisory; the atomic create +
        # IntegrityError catch closes the TOCTOU race under concurrency.
        conflict = self._slug_conflict(slug)
        if conflict is not None:
            return conflict
        try:
            with transaction.atomic():
                vendor = serializer.save()
        except IntegrityError:
            conflict = self._slug_conflict(slug)
            if conflict is not None:
                return conflict
            raise
        audit_api(
            action=AuditAction.VENDOR_CREATED_API,
            token=request.auth,
            actor=request.user,
            request=request._request,  # noqa: SLF001 — underlying HttpRequest for IP/UA
            target_kind="vendor",
            target_id=str(vendor.id),
            target_label=vendor.slug,
            metadata={"vendor_id": str(vendor.id), "slug": vendor.slug},
        )
        return Response(
            VendorSerializer(vendor, context={"request": request}).data,
            status=status.HTTP_201_CREATED,
        )

    @staticmethod
    def _slug_conflict(slug: str) -> Response | None:
        existing = Vendor.objects.filter(slug=slug).only("id", "slug").first()
        if existing is None:
            return None
        return Response(
            {
                "detail": "A vendor with this slug already exists.",
                "id": str(existing.id),
                "slug": existing.slug,
            },
            status=status.HTTP_409_CONFLICT,
        )


class VendorDetailView(ApiView):
    """GET: vendor detail. Any valid ``vendors:read`` token (vendors are global)."""

    required_scopes = {"GET": frozenset({"vendors:read"})}

    def get(self, request: Request, vendor_id: str) -> Response:
        vendor = Vendor.objects.filter(pk=vendor_id).first()
        if vendor is None:
            raise Http404
        return Response(VendorSerializer(vendor, context={"request": request}).data)
