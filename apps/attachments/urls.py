"""URL patterns for the Artifacts surface, mounted under /findings/."""

from __future__ import annotations

from django.urls import path

from . import views

app_name = "attachments"

urlpatterns = [
    # Inline images (markdown-embedded screenshots) are the ONLY upload path.
    # Arbitrary file attachments were removed to shrink the upload attack
    # surface — there is deliberately no generic upload/download route here.
    path("<uuid:finding_id>/image/upload/", views.upload_image, name="image_upload"),
    path(
        "<uuid:finding_id>/<uuid:attachment_id>/image/",
        views.serve_image,
        name="image",
    ),
    path(
        "<uuid:finding_id>/<uuid:attachment_id>/delete/",
        views.delete_attachment,
        name="delete",
    ),
]
