"""URL patterns for the agent API (`/api/v1/...`)."""

from __future__ import annotations

from django.urls import path

from . import views

app_name = "api"

urlpatterns = [
    path("me/", views.MeView.as_view(), name="me"),
    path("findings/", views.FindingListCreateView.as_view(), name="findings"),
    path("findings/<uuid:finding_id>/", views.FindingDetailView.as_view(), name="finding-detail"),
    path(
        "findings/<uuid:finding_id>/status/",
        views.FindingStatusView.as_view(),
        name="finding-status",
    ),
    path(
        "findings/<uuid:finding_id>/notes/",
        views.FindingNoteCreateView.as_view(),
        name="finding-notes",
    ),
    path(
        "findings/<uuid:finding_id>/images/",
        views.FindingImageUploadView.as_view(),
        name="finding-images",
    ),
    path("vendors/", views.VendorListCreateView.as_view(), name="vendors"),
    path("vendors/<uuid:vendor_id>/", views.VendorDetailView.as_view(), name="vendor-detail"),
]
