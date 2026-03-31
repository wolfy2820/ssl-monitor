"""Monitoring engine — SQLite watchlist, scheduled checks, webhook/email alerts."""

from __future__ import annotations

import asyncio
import json
import logging
import smtplib
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Optional

import aiosqlite
import httpx

from checker import calculate_alert_level, check_ssl
from models import AlertLevel, MonitoredDomain, WebhookType

logger = logging.getLogger("ssl-monitor.monitor")

# ── Database Path ────────────────────────────────────────────────────────────

DB_PATH = "ssl_monitor.db"

# ── Schema ───────────────────────────────────────────────────────────────────

CREATE_TABLES_SQL = """
CREATE TABLE IF NOT EXISTS monitored_domains (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    domain          TEXT    NOT NULL,
    port            INTEGER NOT NULL DEFAULT 443,
    alert_thresholds TEXT   NOT NULL DEFAULT '30,14,7,3,1',
    webhook_url     TEXT,
    webhook_type    TEXT    NOT NULL DEFAULT 'generic',
    email           TEXT,
    last_checked    TEXT,
    last_grade      TEXT,
    days_until_expiry INTEGER,
    created_at      TEXT    NOT NULL,
    is_active       INTEGER NOT NULL DEFAULT 1,
    UNIQUE(domain, port)
);

CREATE TABLE IF NOT EXISTS check_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_id       INTEGER NOT NULL,
    checked_at      TEXT    NOT NULL,
    grade           TEXT,
    days_until_expiry INTEGER,
    valid           INTEGER,
    error           TEXT,
    full_result     TEXT,
    FOREIGN KEY (domain_id) REFERENCES monitored_domains(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS alert_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_id       INTEGER NOT NULL,
    alert_level     TEXT    NOT NULL,
    message         TEXT    NOT NULL,
    sent_at         TEXT    NOT NULL,
    channel         TEXT,
    success         INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY (domain_id) REFERENCES monitored_domains(id) ON DELETE CASCADE
);
"""


# ══════════════════════════════════════════════════════════════════════════════
# Database Helpers
# ══════════════════════════════════════════════════════════════════════════════

async def init_db(db_path: str = DB_PATH) -> None:
    """Initialize the SQLite database with required tables."""
    async with aiosqlite.connect(db_path) as db:
        await db.executescript(CREATE_TABLES_SQL)
        await db.commit()
    logger.info("Database initialized at %s", db_path)


async def add_domain(
    domain: str,
    port: int = 443,
    alert_thresholds: Optional[list[int]] = None,
    webhook_url: Optional[str] = None,
    webhook_type: str = "generic",
    email: Optional[str] = None,
    db_path: str = DB_PATH,
) -> MonitoredDomain:
    """Add a domain to the monitoring watchlist."""
    thresholds = alert_thresholds or [30, 14, 7, 3, 1]
    thresholds_str = ",".join(str(t) for t in sorted(thresholds, reverse=True))
    now = datetime.now(timezone.utc).isoformat()

    async with aiosqlite.connect(db_path) as db:
        db.row_factory = aiosqlite.Row
        # Upsert — if domain+port exists, update config
        await db.execute(
            """
            INSERT INTO monitored_domains (domain, port, alert_thresholds, webhook_url, webhook_type, email, created_at, is_active)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1)
            ON CONFLICT(domain, port) DO UPDATE SET
                alert_thresholds = excluded.alert_thresholds,
                webhook_url = excluded.webhook_url,
                webhook_type = excluded.webhook_type,
                email = excluded.email,
                is_active = 1
            """,
            (domain, port, thresholds_str, webhook_url, webhook_type, email, now),
        )
        await db.commit()

        cursor = await db.execute(
            "SELECT * FROM monitored_domains WHERE domain = ? AND port = ?",
            (domain, port),
        )
        row = await cursor.fetchone()

    return _row_to_monitored_domain(row)


async def list_domains(db_path: str = DB_PATH) -> list[MonitoredDomain]:
    """List all active monitored domains."""
    async with aiosqlite.connect(db_path) as db:
        db.row_factory = aiosqlite.Row
        cursor = await db.execute(
            "SELECT * FROM monitored_domains WHERE is_active = 1 ORDER BY domain"
        )
        rows = await cursor.fetchall()
    return [_row_to_monitored_domain(r) for r in rows]


async def remove_domain(domain: str, db_path: str = DB_PATH) -> bool:
    """Soft-delete a domain from the watchlist. Returns True if found."""
    async with aiosqlite.connect(db_path) as db:
        cursor = await db.execute(
            "UPDATE monitored_domains SET is_active = 0 WHERE domain = ? AND is_active = 1",
            (domain,),
        )
        await db.commit()
        return cursor.rowcount > 0


async def get_monitored_count(db_path: str = DB_PATH) -> int:
    """Return the count of active monitored domains."""
    async with aiosqlite.connect(db_path) as db:
        cursor = await db.execute(
            "SELECT COUNT(*) FROM monitored_domains WHERE is_active = 1"
        )
        row = await cursor.fetchone()
        return row[0] if row else 0


async def record_check(
    domain_id: int,
    grade: Optional[str],
    days_until_expiry: Optional[int],
    valid: bool,
    error: Optional[str],
    full_result: Optional[str],
    db_path: str = DB_PATH,
) -> None:
    """Record a check result in history and update the domain's last-check fields."""
    now = datetime.now(timezone.utc).isoformat()
    async with aiosqlite.connect(db_path) as db:
        await db.execute(
            """
            INSERT INTO check_history (domain_id, checked_at, grade, days_until_expiry, valid, error, full_result)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (domain_id, now, grade, days_until_expiry, int(valid), error, full_result),
        )
        await db.execute(
            """
            UPDATE monitored_domains
            SET last_checked = ?, last_grade = ?, days_until_expiry = ?
            WHERE id = ?
            """,
            (now, grade, days_until_expiry, domain_id),
        )
        await db.commit()


async def record_alert(
    domain_id: int,
    alert_level: str,
    message: str,
    channel: str,
    success: bool,
    db_path: str = DB_PATH,
) -> None:
    """Record an alert dispatch in history."""
    now = datetime.now(timezone.utc).isoformat()
    async with aiosqlite.connect(db_path) as db:
        await db.execute(
            """
            INSERT INTO alert_history (domain_id, alert_level, message, sent_at, channel, success)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (domain_id, alert_level, message, now, channel, int(success)),
        )
        await db.commit()


def _row_to_monitored_domain(row: Any) -> MonitoredDomain:
    """Convert a database row to a MonitoredDomain model."""
    thresholds_str = row["alert_thresholds"] or "30,14,7,3,1"
    thresholds = [int(t) for t in thresholds_str.split(",") if t.strip()]
    return MonitoredDomain(
        id=row["id"],
        domain=row["domain"],
        port=row["port"],
        alert_thresholds=thresholds,
        webhook_url=row["webhook_url"],
        webhook_type=WebhookType(row["webhook_type"]) if row["webhook_type"] else WebhookType.GENERIC,
        email=row["email"],
        last_checked=row["last_checked"],
        last_grade=row["last_grade"],
        days_until_expiry=row["days_until_expiry"],
        created_at=row["created_at"],
        is_active=bool(row["is_active"]),
    )


# ══════════════════════════════════════════════════════════════════════════════
# Notification Dispatchers
# ══════════════════════════════════════════════════════════════════════════════

async def send_slack_webhook(url: str, domain: str, message: str, alert_level: AlertLevel) -> bool:
    """Send an alert to a Slack incoming webhook."""
    color_map = {
        AlertLevel.INFO: "#36a64f",
        AlertLevel.WARNING: "#daa038",
        AlertLevel.CRITICAL: "#cc0000",
        AlertLevel.EXPIRED: "#8b0000",
    }
    payload = {
        "attachments": [
            {
                "color": color_map.get(alert_level, "#cccccc"),
                "title": f"SSL Monitor Alert — {domain}",
                "text": message,
                "footer": "ssl-monitor v1.0.0",
                "ts": int(datetime.now(timezone.utc).timestamp()),
            }
        ]
    }
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(url, json=payload)
            return resp.status_code == 200
    except Exception as exc:
        logger.error("Slack webhook failed for %s: %s", domain, exc)
        return False


async def send_discord_webhook(url: str, domain: str, message: str, alert_level: AlertLevel) -> bool:
    """Send an alert to a Discord webhook."""
    color_map = {
        AlertLevel.INFO: 0x36A64F,
        AlertLevel.WARNING: 0xDAA038,
        AlertLevel.CRITICAL: 0xCC0000,
        AlertLevel.EXPIRED: 0x8B0000,
    }
    payload = {
        "embeds": [
            {
                "title": f"SSL Monitor Alert — {domain}",
                "description": message,
                "color": color_map.get(alert_level, 0xCCCCCC),
                "footer": {"text": "ssl-monitor v1.0.0"},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        ]
    }
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(url, json=payload)
            return resp.status_code in (200, 204)
    except Exception as exc:
        logger.error("Discord webhook failed for %s: %s", domain, exc)
        return False


async def send_generic_webhook(url: str, domain: str, message: str, alert_level: AlertLevel) -> bool:
    """Send an alert to a generic HTTP webhook endpoint."""
    payload = {
        "event": "ssl_alert",
        "domain": domain,
        "level": alert_level.value,
        "message": message,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(url, json=payload)
            return 200 <= resp.status_code < 300
    except Exception as exc:
        logger.error("Generic webhook failed for %s: %s", domain, exc)
        return False


def send_email_alert(
    smtp_host: str,
    smtp_port: int,
    smtp_user: str,
    smtp_password: str,
    from_addr: str,
    to_addr: str,
    domain: str,
    message: str,
    alert_level: AlertLevel,
) -> bool:
    """Send an alert via SMTP email."""
    subject_prefix = {
        AlertLevel.INFO: "[INFO]",
        AlertLevel.WARNING: "[WARNING]",
        AlertLevel.CRITICAL: "[CRITICAL]",
        AlertLevel.EXPIRED: "[EXPIRED]",
    }
    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"{subject_prefix.get(alert_level, '[ALERT]')} SSL Monitor — {domain}"
    msg["From"] = from_addr
    msg["To"] = to_addr

    html_body = f"""
    <html>
    <body style="font-family: Arial, sans-serif; padding: 20px;">
        <h2 style="color: #333;">SSL Certificate Alert</h2>
        <p><strong>Domain:</strong> {domain}</p>
        <p><strong>Level:</strong> {alert_level.value.upper()}</p>
        <p>{message}</p>
        <hr>
        <p style="color: #999; font-size: 12px;">ssl-monitor v1.0.0</p>
    </body>
    </html>
    """
    msg.attach(MIMEText(message, "plain"))
    msg.attach(MIMEText(html_body, "html"))

    try:
        with smtplib.SMTP(smtp_host, smtp_port) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            if smtp_user and smtp_password:
                server.login(smtp_user, smtp_password)
            server.sendmail(from_addr, [to_addr], msg.as_string())
        return True
    except Exception as exc:
        logger.error("Email alert failed for %s to %s: %s", domain, to_addr, exc)
        return False


async def dispatch_alert(
    monitored: MonitoredDomain,
    message: str,
    alert_level: AlertLevel,
    smtp_config: Optional[dict[str, Any]] = None,
) -> None:
    """Route an alert to the configured notification channel."""
    domain = monitored.domain
    success = False
    channel = monitored.webhook_type.value

    if monitored.webhook_url:
        if monitored.webhook_type == WebhookType.SLACK:
            success = await send_slack_webhook(monitored.webhook_url, domain, message, alert_level)
        elif monitored.webhook_type == WebhookType.DISCORD:
            success = await send_discord_webhook(monitored.webhook_url, domain, message, alert_level)
        else:
            success = await send_generic_webhook(monitored.webhook_url, domain, message, alert_level)

    if monitored.email and smtp_config:
        channel = "email"
        success = send_email_alert(
            smtp_host=smtp_config.get("host", ""),
            smtp_port=smtp_config.get("port", 587),
            smtp_user=smtp_config.get("user", ""),
            smtp_password=smtp_config.get("password", ""),
            from_addr=smtp_config.get("from", ""),
            to_addr=monitored.email,
            domain=domain,
            message=message,
            alert_level=alert_level,
        )

    await record_alert(monitored.id, alert_level.value, message, channel, success)
    logger.info(
        "Alert dispatched for %s [%s via %s] success=%s",
        domain, alert_level.value, channel, success,
    )


# ══════════════════════════════════════════════════════════════════════════════
# Scheduled Monitoring Loop
# ══════════════════════════════════════════════════════════════════════════════

async def run_monitoring_cycle(
    smtp_config: Optional[dict[str, Any]] = None,
    db_path: str = DB_PATH,
) -> dict[str, Any]:
    """
    Execute a full monitoring cycle:
        1. Fetch all active monitored domains
        2. Check each domain's SSL certificate
        3. Record results in history
        4. Dispatch alerts for domains crossing alert thresholds
    Returns a summary dict.
    """
    domains = await list_domains(db_path)
    logger.info("Monitoring cycle started — %d domains to check", len(domains))

    summary: dict[str, Any] = {
        "checked": 0,
        "alerts_sent": 0,
        "errors": 0,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    for monitored in domains:
        try:
            result = await check_ssl(monitored.domain, monitored.port)
            full_json = result.model_dump_json()

            await record_check(
                domain_id=monitored.id,
                grade=result.grade.value,
                days_until_expiry=result.days_until_expiry,
                valid=result.valid,
                error=result.error,
                full_result=full_json,
                db_path=db_path,
            )
            summary["checked"] += 1

            # Check if we need to alert
            if result.days_until_expiry is not None:
                alert_level = calculate_alert_level(result.days_until_expiry)
                should_alert = False

                for threshold in monitored.alert_thresholds:
                    if result.days_until_expiry <= threshold:
                        should_alert = True
                        break

                if result.expired:
                    should_alert = True

                if should_alert:
                    if result.expired:
                        msg = (
                            f"EXPIRED: SSL certificate for {monitored.domain} "
                            f"has expired. Grade: {result.grade.value}. "
                            f"Immediate renewal required."
                        )
                    else:
                        msg = (
                            f"SSL certificate for {monitored.domain} expires in "
                            f"{result.days_until_expiry} days. "
                            f"Grade: {result.grade.value}."
                        )

                    await dispatch_alert(monitored, msg, alert_level, smtp_config)
                    summary["alerts_sent"] += 1

            # Alert on grade changes
            if (
                monitored.last_grade
                and result.grade.value != monitored.last_grade
            ):
                msg = (
                    f"Grade changed for {monitored.domain}: "
                    f"{monitored.last_grade} -> {result.grade.value}"
                )
                await dispatch_alert(monitored, msg, AlertLevel.WARNING, smtp_config)
                summary["alerts_sent"] += 1

        except Exception as exc:
            logger.error("Monitoring check failed for %s: %s", monitored.domain, exc)
            summary["errors"] += 1

    logger.info(
        "Monitoring cycle complete — checked=%d, alerts=%d, errors=%d",
        summary["checked"], summary["alerts_sent"], summary["errors"],
    )
    return summary
