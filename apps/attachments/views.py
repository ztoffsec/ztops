"""Views for inline images on a Finding.

Arbitrary file attachments were removed to shrink the upload attack
surface. The ONLY upload path is inline images embedded in markdown:
they are re-encoded server-side with Pillow (``apps.attachments.images``)
to strip polyglots/EXIF/SVG-script, then served ``inline`` with their
raster ``image/*`` type and ``nosniff`` from content-addressed, non-user-
controlled paths.

Permission rules mirror the Finding gating:
- Image upload → assigned researchers + superadmin (== Finding.can_user_edit)
- Image serve  → anyone who can view the finding (== Finding.can_user_view)
- Delete       → uploader of the attachment + superadmin
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import FileResponse, Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_POST, require_safe

from apps.findings.models import Finding

from .images import ImageRejected, reencode_image
from .models import Attachment, ScanStatus
from .storage import delete_blob, path_for, store_bytes

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponse

# Inline image serving is restricted to the raster types reencode_image emits.
_INLINE_IMAGE_TYPES = frozenset({"image/png", "image/jpeg"})


def _can_delete(att: Attachment, user: object) -> bool:
    if not getattr(user, "is_authenticated", False):
        return False
    if getattr(user, "is_superadmin", False):
        return True
    return att.uploaded_by_id == user.pk


class InlineImageError(ValueError):
    """Raised by attach_inline_image with a stable code in `.args[0]`."""


def attach_inline_image(
    finding: Finding, upload_file: object, user: object
) -> tuple[Attachment, str]:
    """Re-encode + store + create an inline-image Attachment on `finding`.

    Returns (attachment, serve_url). Raises InlineImageError("too_large" |
    "not_an_image") on rejection. Idempotent: if the same SHA already exists
    on the finding, the existing Attachment is returned.
    """
    if upload_file.size > settings.ATTACHMENTS_MAX_SIZE:
        raise InlineImageError("too_large")
    try:
        clean, content_type, ext = reencode_image(upload_file.read())
    except ImageRejected as e:
        raise InlineImageError("not_an_image") from e
    sha256, _path, size = store_bytes(clean, str(finding.id))
    att = Attachment.objects.filter(finding=finding, sha256_hash=sha256).first()
    if att is None:
        att = Attachment.objects.create(
            finding=finding,
            filename=f"image-{sha256[:8]}.{ext}",
            content_type=content_type,
            size_bytes=size,
            sha256_hash=sha256,
            storage_path=str(path_for(str(finding.id), sha256)),
            uploaded_by=user,
            uploaded_by_email=user.email,
            is_inline_image=True,
            scan_status=ScanStatus.SKIPPED,
        )
    return att, reverse("attachments:image", args=[str(finding.id), str(att.id)])


@login_required(login_url="/super/login/")
@csrf_protect
@require_POST
def upload_image(request: HttpRequest, finding_id: str) -> JsonResponse:
    """Re-encode a pasted/dropped image and attach it as an inline image.

    Returns JSON {url, filename} for the markdown editor to embed. The bytes
    are re-encoded server-side (apps.attachments.images) so a polyglot or
    SVG-with-script can never reach the inline serve endpoint.
    """
    finding = get_object_or_404(Finding, pk=finding_id)
    if not finding.can_user_edit(request.user):
        raise Http404

    upload_file = request.FILES.get("image")
    if not upload_file:
        return JsonResponse({"error": "no_file"}, status=400)
    try:
        att, url = attach_inline_image(finding, upload_file, request.user)
    except InlineImageError as e:
        return JsonResponse({"error": e.args[0]}, status=400)
    return JsonResponse({"url": url, "filename": att.filename})


@login_required(login_url="/super/login/")
@require_safe
def serve_image(request: HttpRequest, finding_id: str, attachment_id: str) -> HttpResponse:
    """Serve a re-encoded inline image with its image/* content type.

    Hard refuses anything that is not a re-encoded inline image, so a
    non-image row (e.g. a pre-purge legacy file attachment) can never be
    served inline and rendered by the browser. Same visibility gate as the
    finding (ZT-001).
    """
    att = get_object_or_404(Attachment, pk=attachment_id, finding_id=finding_id)
    if not att.is_inline_image or att.content_type not in _INLINE_IMAGE_TYPES:
        raise Http404
    if not att.finding.can_user_view(request.user):
        raise Http404
    target = path_for(str(att.finding_id), att.sha256_hash)
    if not target.exists():
        raise Http404
    response = FileResponse(target.open("rb"), content_type=att.content_type)
    # Inline (not attachment) so it renders; nosniff pins the declared type.
    response["X-Content-Type-Options"] = "nosniff"
    response["Content-Disposition"] = "inline"
    return response


@login_required(login_url="/super/login/")
@csrf_protect
@require_POST
def delete_attachment(
    request: HttpRequest,
    finding_id: str,
    attachment_id: str,
) -> HttpResponse:
    att = get_object_or_404(Attachment, pk=attachment_id, finding_id=finding_id)
    if not _can_delete(att, request.user):
        raise Http404
    sha = att.sha256_hash
    fid = str(att.finding_id)
    # Only delete the on-disk blob if no other Attachment row references it
    # (content-addressed dedup means the same sha could back another row).
    att.delete()
    if not Attachment.objects.filter(finding_id=fid, sha256_hash=sha).exists():
        delete_blob(fid, sha)
    messages.success(request, "Attachment removed.")
    # The artifacts tab is gone; return to the finding detail (overview).
    return redirect(f"/findings/{finding_id}/")
