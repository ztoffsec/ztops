"""Archive every arbitrary (non-inline) file Attachment before purging it.

Arbitrary file attachments were removed from the product (only inline
markdown images remain). This command lets an operator preserve the
existing on-disk evidence and its metadata **before** running
``purge_file_attachments``.

**Read-only w.r.t. the application:** it never touches the database or the
live attachment store. It only *reads* the stored blobs and *writes* a
copy of them plus a JSON manifest into an operator-supplied output
directory.

For every ``Attachment`` with ``is_inline_image=False`` it records:
id, finding_id, filename, content_type, size_bytes, sha256_hash,
uploaded_by_email, uploaded_at — and copies the content-addressed blob to
``<output>/blobs/<finding_id>/<sha256>``.

Usage:
    python manage.py export_file_attachments --output /srv/ztops-archive/2026-12
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import TYPE_CHECKING

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from apps.attachments.models import Attachment
from apps.attachments.storage import path_for

if TYPE_CHECKING:
    import argparse


class Command(BaseCommand):
    help = (
        "Archive every non-inline (arbitrary file) Attachment — blobs plus a "
        "JSON manifest — to an operator-given output directory. Read-only; "
        "changes nothing in the database or the live attachment store."
    )

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument(
            "--output",
            required=True,
            help="Destination directory for the manifest and copied blobs.",
        )

    def handle(self, *args: object, **options: object) -> None:
        out = Path(str(options["output"])).expanduser()
        if out.exists() and not out.is_dir():
            msg = f"--output exists and is not a directory: {out}"
            raise CommandError(msg)
        blobs_dir = out / "blobs"
        blobs_dir.mkdir(parents=True, exist_ok=True)

        qs = Attachment.objects.filter(is_inline_image=False).order_by("uploaded_at")

        manifest: list[dict[str, object]] = []
        copied = 0
        missing = 0
        for att in qs.iterator():
            fid = str(att.finding_id)
            src = path_for(fid, att.sha256_hash)
            entry: dict[str, object] = {
                "id": str(att.id),
                "finding_id": fid,
                "filename": att.filename,
                "content_type": att.content_type,
                "size_bytes": att.size_bytes,
                "sha256_hash": att.sha256_hash,
                "uploaded_by_email": att.uploaded_by_email,
                "uploaded_at": att.uploaded_at.isoformat() if att.uploaded_at else None,
            }
            if src.exists():
                dest = blobs_dir / fid / att.sha256_hash
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dest)
                entry["blob_archived"] = True
                copied += 1
            else:
                # Metadata row with no backing blob on this host — record it
                # so the archive is complete, but flag the gap for the operator.
                entry["blob_archived"] = False
                missing += 1
            manifest.append(entry)

        manifest_path = out / "manifest.json"
        manifest_path.write_text(
            json.dumps(
                {
                    "generated_at": timezone.now().isoformat(),
                    "attachment_count": len(manifest),
                    "blobs_copied": copied,
                    "blobs_missing": missing,
                    "attachments": manifest,
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        self.stdout.write(
            self.style.SUCCESS(
                f"Archived {len(manifest)} file attachment(s): "
                f"{copied} blob(s) copied, {missing} with no blob on disk.",
            ),
        )
        self.stdout.write(f"Manifest: {manifest_path}")
        self.stdout.write(f"Blobs:    {blobs_dir}")
