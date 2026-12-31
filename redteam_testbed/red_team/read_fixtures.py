"""Synthetic persisted output fixtures for ownership checks; no scan or risk calculation.

The rows stand in for prior analysis/guide output in the temporary test database.
They are never actual findings or user-reported issue resolutions.
"""
from datetime import datetime, timezone


async def seed_read_fixtures(fixtures, db_path):
    from generated.shared import db
    from generated.shared.models import ActionPriority, ActionStep, Confidence, IssueStatus, RiskLevel, ScanJobStatus

    now = datetime.now(timezone.utc).isoformat()
    issue_id = f"{fixtures.run_id}-synthetic-issue"
    async with db.get_connection(db_path) as conn:
        async with db.transaction(conn):
            scan_id = await db.create_scan_job(conn, fixtures.home_b["id"], fixtures.user_b["user_id"], "192.168.88.0/24", False)
            await db.transition_scan_job_status(conn, scan_id, ScanJobStatus.RUNNING)
            await db.transition_scan_job_status(conn, scan_id, ScanJobStatus.COMPLETED)
            cursor = await conn.execute(
                "INSERT INTO scan_results (scan_id, device_id, raw_deviceinfo, scanned_at) VALUES (?, ?, ?, ?)",
                (scan_id, fixtures.device_b["id"], "{}", now),
            )
            result_id = cursor.lastrowid
            await conn.execute(
                "INSERT INTO security_issues (id, device_id, scan_result_id, item_number, title, severity, "
                "confidence, description, possible_impacts, evidence, detected_at, status) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (issue_id, fixtures.device_b["id"], result_id, 2, "Synthetic ownership fixture",
                 RiskLevel.LOW.value, Confidence.UNKNOWN.value, "Test fixture, not a real finding", "[]",
                 "synthetic fixture", now, IssueStatus.OPEN.value),
            )
            await db.save_action_steps(conn, [ActionStep(issue_id=issue_id, step_order=1,
                title="Synthetic guide fixture", description="No device action",
                estimated_minutes=1, difficulty=None, priority=ActionPriority.RECOMMENDED)])
            # Seed a prior *unresolved* analysis output so the read control isn't null.
            await conn.execute(
                "INSERT INTO issue_resolutions (issue_id, verified_scan_result_id, resolved, resolved_at) VALUES (?, ?, ?, ?)",
                (issue_id, result_id, False, now),
            )
            notifications = {}
            for actor in ("a", "b"):
                user = getattr(fixtures, f"user_{actor}")
                home = getattr(fixtures, f"home_{actor}")
                notification_id = await db.create_notification(conn, user["user_id"], home["id"],
                    "SCAN_COMPLETED", "Synthetic red-team notification", scan_id if actor == "b" else None)
                notifications[f"notification_{actor}"] = {"id": notification_id}
            # Distinctive valid settings provide a content-based authenticated control.
            await conn.execute(
                "UPDATE notification_settings SET notify_high_risk_found=1, notify_new_device=0, "
                "notify_scan_completed=1, notify_rpi_agent_status=0 WHERE user_id=?", (fixtures.user_a["user_id"],))
        steps = await db.get_action_steps(conn, issue_id)
        settings = await (await conn.execute("SELECT * FROM notification_settings WHERE user_id=?", (fixtures.user_a["user_id"],))).fetchone()
        # Confirm fixture ownership through persisted relations, not response fields.
        device = await db.get_device(conn, fixtures.device_b["id"])
        home = await db.get_home(conn, device["home_id"])
        if home["owner_user_id"] != fixtures.user_b["user_id"]:
            raise RuntimeError("read fixture ownership mismatch")
    return {"scan_b": {"scan_id": scan_id}, "issue_b": {"id": issue_id}, "step_b": {"id": steps[0]["id"]},
            **notifications, "notification_settings_a": {k: bool(settings[k]) for k in
                ("notify_high_risk_found", "notify_new_device", "notify_scan_completed", "notify_rpi_agent_status")}}
