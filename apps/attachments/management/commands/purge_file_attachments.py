"""Delete arbitrary (non-inline) file Attachments and their on-disk blobs.

Companion to ``export_file_attachments``. Arbitrary file attachments were
removed from the product; this command destroys the leftover data. **Run it
only after exporting**, as a deliberate operator step — it is intentionally
NOT part of any migration, so deploying the code never destroys data.

Safety properties:

- **Dry run by default.** Without ``--confirm`` it only reports counts and
  changes nothing.
- **Inline images are never touched** — it operates strictly on
  ``is_inline_image=False`` rows.
- **Dedup-aware.** The store is content-addressed: a blob is removed only
  when no remaining ``Attachment`` row (inline OR not) references the same
  ``(finding_id, sha256_hash)``. A blob shared with an inline image stays.
- **Idempotent.** Re-running after a successful purge is a no-op.

Usage:
    python manage.py purge_file_attachments            # dry run (reports only)
    python manage.py purge_file_attachments --confirm  # destructive
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from django.core.management.base import BaseCommand
from django.db import transaction

from apps.attachments.models import Attachment
from apps.attachments.storage import delete_blob

if TYPE_CHECKING:
    import argparse


class Command(BaseCommand):
    help = (
        "Delete non-inline (arbitrary file) Attachment rows and their on-disk "
        "blobs. Destructive — requires --confirm; otherwise a dry run. Never "
        "touches inline images; respects content-addressed dedup."
    )

    def add_arguments(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument(
            "--confirm",
            action="store_true",
            help="Actually delete. Without this flag the command is a dry run.",
        )

    def handle(self, *args: object, **options: object) -> None:
        confirm = bool(options["confirm"])

        qs = Attachment.objects.filter(is_inline_image=False)
        total = qs.count()
        if total == 0:
            self.stdout.write(
                self.style.SUCCESS("No file attachments to purge. Nothing to do."),
            )
            return

        # Unique content-addressed blobs backing the rows we would delete.
        unique_pairs = {(str(fid), sha) for fid, sha in qs.values_list("finding_id", "sha256_hash")}
        # A blob is retained if an inline image row shares the same (finding, sha).
        retained = {
            (fid, sha)
            for (fid, sha) in unique_pairs
            if Attachment.objects.filter(
                finding_id=fid,
                sha256_hash=sha,
                is_inline_image=True,
            ).exists()
        }
        to_delete_blobs = unique_pairs - retained

        if not confirm:
            self.stdout.write(
                self.style.WARNING(
                    f"DRY RUN: would delete {total} file attachment row(s); "
                    f"{len(to_delete_blobs)} blob(s) would be removed, "
                    f"{len(retained)} retained (shared with an inline image). "
                    "Re-run with --confirm to delete.",
                ),
            )
            return

        with transaction.atomic():
            deleted_rows, _ = qs.delete()

        # Remove blobs only when no remaining row references them (inline rows
        # that share the same bytes keep their blob).
        removed_blobs = 0
        for fid, sha in unique_pairs:
            if not Attachment.objects.filter(finding_id=fid, sha256_hash=sha).exists():
                delete_blob(fid, sha)
                removed_blobs += 1

        self.stdout.write(
            self.style.SUCCESS(
                f"Purged {deleted_rows} file attachment row(s); "
                f"removed {removed_blobs} blob(s), kept {len(retained)} "
                "shared with inline images.",
            ),
        )
