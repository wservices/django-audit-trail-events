"""Record a production release in the audit trail.

Part 11 change control expects a documented, attributable trail for changes to
a validated system. "The pipeline ran" is not that trail: it lives in a CI log
that rotates and is not part of the record.

This writes one AuditEvent per release with the deployed commit, the applied
migrations, who triggered it and the run it came from — queryable next to every
other change to the system. Run by the deploy job after the smoke test, so a
release is only recorded once it is known to serve.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand
from django.db import connections
from django.db.migrations.recorder import MigrationRecorder

from django_events.models import AuditEvent
from django_events.services import log_audit


def _git(repo: Path, *args: str) -> str:
    try:
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True, text=True, timeout=15, check=True,
        ).stdout.strip()
    except Exception:
        return ""


class Command(BaseCommand):
    help = "Write an AuditEvent describing the release that is now live."

    def add_arguments(self, parser):
        parser.add_argument(
            "--repo",
            default=str(Path(settings.BASE_DIR).parent),
            help="Git checkout to describe (default: the deployed tree).",
        )
        parser.add_argument(
            "--migrations",
            type=int,
            default=10,
            help="How many of the most recent migrations to list.",
        )

    def handle(self, *args, **options):
        repo = Path(options["repo"])
        commit = _git(repo, "rev-parse", "HEAD")
        subject = _git(repo, "log", "-1", "--pretty=%s")
        committed_at = _git(repo, "log", "-1", "--pretty=%cI")

        recorder = MigrationRecorder(connections["default"])
        recent = list(
            recorder.migration_qs.order_by("-applied")
            .values_list("app", "name", "applied")[: options["migrations"]]
        )

        actor = os.environ.get("DEPLOY_ACTOR", "")
        run_url = os.environ.get("DEPLOY_RUN_URL", "")

        description = "\n".join(
            filter(None, [
                f"Release {commit[:12]} — {subject}" if commit else "Release (commit unknown)",
                f"committed {committed_at}" if committed_at else "",
                f"deployed by {actor}" if actor else "",
                f"run {run_url}" if run_url else "",
                "latest migrations: "
                + ", ".join(f"{app}.{name}" for app, name, _ in recent),
            ])
        )

        event = log_audit(
            action=AuditEvent.Action.CREATE,
            table_name="deployment",
            object_id=commit or "unknown",
            category_name="Deployment",
            description=description,
            state_after_change=commit[:12] if commit else "",
        )
        self.stdout.write(self.style.SUCCESS(
            f"Recorded deployment {commit[:12] or 'unknown'} as AuditEvent {event.pk}"
        ))
