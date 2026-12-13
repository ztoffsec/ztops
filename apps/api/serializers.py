"""Serializers for the agent API finding endpoints.

Security posture:

- **Mass-assignment safe.** ``WRITABLE_FINDING_FIELDS`` is an explicit
  allow-list of the content fields a researcher legitimately owns. Server-set
  / workflow fields (``id``, ``internal_id``, ``reported_by``, ``status``,
  ``review_state``, ``reviewed_by``/``reviewed_at``, ``severity``,
  timestamps) are read-only, and ``StrictFieldsMixin`` rejects *any* input key
  that is not writable — so ``review_state`` or an unknown field is a 400, not
  a silent no-op. ``status`` has its own scope-gated endpoint and is never
  writable here.
- **References** reuse ``clean_reference_list`` (the UI's stored-XSS defence):
  http/https URLs with a host only.
- **Markdown fields** (``narrative``/``poc``/``remediation``) are stored and
  returned raw; sanitisation happens at render time in the UI.
- **reported_by** is always the token owner; **review_state** is derived from
  the owner's role exactly as the UI's ``finding_new`` does, so the review
  gate cannot be bypassed by creating findings over the API.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, ClassVar

from django.core.validators import URLValidator
from django.utils.text import slugify
from rest_framework import serializers

from apps.findings.forms import ReferenceValidationError, clean_reference_list
from apps.findings.models import Finding, FindingNote, ReviewState, Status
from apps.findings.views import _sync_affected_hosts
from apps.vendors.models import Vendor

if TYPE_CHECKING:
    from apps.accounts.models import User

# Mirrors ``Vendor.slug``'s SlugField max_length. The server-derived slug is
# truncated to this length so a long name can never overflow the column.
VENDOR_SLUG_MAX_LEN = 80

# Content fields a researcher owns and may set via findings:write. Mirrors the
# UI FindingForm's field list, minus `status` (its own findings:status
# endpoint) and `severity` (derived from CVSS on save, never set by hand).
WRITABLE_FINDING_FIELDS: frozenset[str] = frozenset(
    {
        "title",
        "vendor",
        "channel",
        "channel_program",
        "cve_id",
        "cvss_31_score",
        "cvss_31_vector",
        "cvss_4_score",
        "cvss_4_vector",
        "narrative",
        "poc",
        "remediation",
        "cwe_ids",
        "references",
        "affected_hosts",
        "disclosed_at",
        "acknowledged_at",
        "patched_at",
        "published_at",
    },
)

_UNSET = object()


class StrictFieldsMixin:
    """Reject request keys that are not in ``writable_fields``.

    DRF silently drops unknown and read-only input keys; this platform must
    instead fail closed so an attempt to set ``review_state``, ``reported_by``
    or an unknown field is a visible 400 rather than a silent ignore. Applies
    to create and partial update alike.
    """

    writable_fields: ClassVar[frozenset[str]] = frozenset()

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        initial = getattr(self, "initial_data", None)
        if isinstance(initial, dict):
            extra = set(initial) - self.writable_fields
            if extra:
                raise serializers.ValidationError(
                    {field: "This field cannot be set via the API." for field in sorted(extra)},
                )
        return super().validate(attrs)  # type: ignore[misc]


class FindingSerializer(StrictFieldsMixin, serializers.ModelSerializer):
    """Read + create/update content serializer for a Finding."""

    writable_fields = WRITABLE_FINDING_FIELDS

    vendor = serializers.PrimaryKeyRelatedField(queryset=Vendor.objects.all())
    vendor_name = serializers.CharField(source="vendor.name", read_only=True)
    reported_by = serializers.PrimaryKeyRelatedField(read_only=True)
    reviewed_by = serializers.PrimaryKeyRelatedField(read_only=True)
    # JSON list fields declared explicitly so they validate as lists of
    # strings (not arbitrary JSON) regardless of the model's JSONField.
    references = serializers.ListField(
        child=serializers.CharField(max_length=500, allow_blank=False),
        required=False,
    )
    cwe_ids = serializers.ListField(
        child=serializers.CharField(max_length=64, allow_blank=False),
        required=False,
    )
    # Write-only free-text host values; vendor-scoped on save (cross-vendor
    # isolation). Read representation is injected in to_representation.
    affected_hosts = serializers.ListField(
        child=serializers.CharField(max_length=500, allow_blank=False),
        required=False,
        write_only=True,
    )

    class Meta:
        model = Finding
        fields = (
            "id",
            "internal_id",
            "title",
            "vendor",
            "vendor_name",
            "channel",
            "channel_program",
            "cve_id",
            "reported_by",
            "reported_by_email",
            "status",
            "review_state",
            "reviewed_by",
            "reviewed_at",
            "severity",
            "cvss_31_score",
            "cvss_31_vector",
            "cvss_4_score",
            "cvss_4_vector",
            "narrative",
            "poc",
            "remediation",
            "cwe_ids",
            "references",
            "affected_hosts",
            "disclosed_at",
            "acknowledged_at",
            "patched_at",
            "published_at",
            "created_at",
            "updated_at",
        )
        read_only_fields = (  # noqa: RUF012 — DRF Meta convention
            "id",
            "internal_id",
            "reported_by",
            "reported_by_email",
            "status",
            "review_state",
            "reviewed_by",
            "reviewed_at",
            "severity",
            "created_at",
            "updated_at",
        )

    def validate_references(self, value: list[str]) -> list[str]:
        try:
            return clean_reference_list(value)
        except ReferenceValidationError as exc:
            raise serializers.ValidationError(str(exc)) from exc

    def to_representation(self, instance: Finding) -> dict[str, Any]:
        data = super().to_representation(instance)
        data["affected_hosts"] = list(
            instance.affected_hosts.order_by("value").values_list("value", flat=True),
        )
        return data

    def create(self, validated_data: dict[str, Any]) -> Finding:
        user: User = self.context["request"].user
        affected = validated_data.pop("affected_hosts", None)
        finding = Finding(**validated_data)
        # reported_by is always the token owner — never client-supplied.
        finding.reported_by = user
        finding.reported_by_email = user.email
        # Review gate, mirroring findings.views.finding_new: a non-review-
        # authority reporter's finding is born PENDING (invisible to the team
        # feed until approved); review authorities auto-approve their own.
        finding.review_state = (
            ReviewState.APPROVED.value if user.is_review_authority else ReviewState.PENDING.value
        )
        finding.save()
        if affected is not None:
            _sync_affected_hosts(finding, "\n".join(affected))
        return finding

    def update(self, instance: Finding, validated_data: dict[str, Any]) -> Finding:
        affected = validated_data.pop("affected_hosts", _UNSET)
        for field, value in validated_data.items():
            setattr(instance, field, value)
        instance.save()
        if affected is not _UNSET:
            _sync_affected_hosts(instance, "\n".join(affected))
        return instance


class FindingStatusSerializer(StrictFieldsMixin, serializers.Serializer):
    """Change ``Finding.status`` only — never ``review_state`` or review fields."""

    writable_fields = frozenset({"status"})

    status = serializers.ChoiceField(choices=Status.choices)

    def update(self, instance: Finding, validated_data: dict[str, Any]) -> Finding:
        instance.status = validated_data["status"]
        instance.save(update_fields=["status", "updated_at"])
        return instance

    def create(self, validated_data: dict[str, Any]) -> Finding:  # pragma: no cover
        msg = "Status serializer does not create."
        raise NotImplementedError(msg)


class FindingNoteSerializer(StrictFieldsMixin, serializers.ModelSerializer):
    """Append a note (findings UI rule: author must be able to edit the
    finding). Stored raw; sanitised at render time."""

    writable_fields = frozenset({"body"})

    class Meta:
        model = FindingNote
        fields = ("id", "body", "author_email", "created_at")
        read_only_fields = ("id", "author_email", "created_at")  # noqa: RUF012

    def validate_body(self, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            msg = "Note body is required."
            raise serializers.ValidationError(msg)
        return cleaned


def derive_vendor_slug(name: str) -> str:
    """Server-side slug from a vendor name (Django's canonical slugify).

    The slug is never client-settable: it is computed here and truncated to
    the column width. A trailing hyphen from truncation is stripped so the
    result is a clean slug. May return ``""`` for a name with no sluggable
    characters — callers must treat that as a validation error.
    """
    return slugify(name)[:VENDOR_SLUG_MAX_LEN].rstrip("-")


class VendorSerializer(StrictFieldsMixin, serializers.ModelSerializer):
    """Read + create serializer for a Vendor.

    Mass-assignment safe: ``writable_fields`` is the exact allow-list a
    researcher owns on create. ``slug`` is **derived server-side** from the
    name and is never accepted from the client — a client-supplied ``slug``
    (like ``created_by`` / ``id`` / timestamps) is rejected with 400 by
    ``StrictFieldsMixin``. ``created_by`` / ``created_by_email`` are set to the
    token owner in ``create``. ``created_by_email`` is exposed read-only,
    mirroring ``FindingSerializer.reported_by_email``.
    """

    writable_fields = frozenset({"name", "website", "description"})

    name = serializers.CharField(max_length=200)
    # URLField already applies a URLValidator; the extra http/https validator
    # narrows it so schemes like ftp (which the default would allow) are 400.
    website = serializers.URLField(
        max_length=300,
        required=False,
        allow_blank=True,
        validators=[URLValidator(schemes=["http", "https"])],
    )
    description = serializers.CharField(required=False, allow_blank=True)

    class Meta:
        model = Vendor
        fields = (
            "id",
            "slug",
            "name",
            "description",
            "website",
            "created_by_email",
            "created_at",
            "updated_at",
        )
        read_only_fields = (  # noqa: RUF012 — DRF Meta convention
            "id",
            "slug",
            "created_by_email",
            "created_at",
            "updated_at",
        )

    def validate(self, attrs: dict[str, Any]) -> dict[str, Any]:
        attrs = super().validate(attrs)
        slug = derive_vendor_slug(attrs.get("name", ""))
        if not slug:
            raise serializers.ValidationError(
                {"name": "Name must contain letters or digits to form a slug."},
            )
        attrs["slug"] = slug
        return attrs

    def create(self, validated_data: dict[str, Any]) -> Vendor:
        user: User = self.context["request"].user
        vendor = Vendor(
            name=validated_data["name"],
            slug=validated_data["slug"],
            description=validated_data.get("description", ""),
            website=validated_data.get("website", ""),
            # Owner attribution is server-set — never client-supplied.
            created_by=user,
            created_by_email=user.email,
        )
        vendor.save()
        return vendor
