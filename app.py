"""SSL Monitor — FastAPI application.

Certificate monitoring and analysis API with scheduled checks,
webhook notifications, and comprehensive TLS grading.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Path, status
from fastapi.middleware.cors import CORSMiddleware

from checker import check_ssl
from models import (
    BulkCheckRequest,
    BulkCheckResponse,
    DomainCheckRequest,
    ErrorResponse,
    HealthResponse,
    MonitorAddRequest,
    MonitorDeleteResponse,
    MonitorListResponse,
    SSLCheckResult,
)
from monitor import (
    DB_PATH,
    add_domain,
    get_monitored_count,
    init_db,
    list_domains,
    remove_domain,
    run_monitoring_cycle,
)

# ── Configuration ────────────────────────────────────────────────────────────

load_dotenv()

LOG_LEVEL = os.getenv("LOG_LEVEL", "info").upper()
CHECK_INTERVAL = int(os.getenv("CHECK_INTERVAL_MINUTES", "60"))
MAX_BULK = int(os.getenv("MAX_BULK_DOMAINS", "50"))
REQUEST_TIMEOUT = int(os.getenv("REQUEST_TIMEOUT", "10"))

SMTP_CONFIG: dict[str, Any] = {
    "host": os.getenv("SMTP_HOST", ""),
    "port": int(os.getenv("SMTP_PORT", "587")),
    "user": os.getenv("SMTP_USER", ""),
    "password": os.getenv("SMTP_PASSWORD", ""),
    "from": os.getenv("SMTP_FROM", ""),
}

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("ssl-monitor.app")

# ── Startup / Shutdown ───────────────────────────────────────────────────────

START_TIME: float = 0.0
LAST_CHECK_RUN: str | None = None
_monitor_task: asyncio.Task | None = None


async def _monitoring_loop() -> None:
    """Background loop that runs monitoring cycles on the configured interval."""
    global LAST_CHECK_RUN
    while True:
        try:
            smtp = SMTP_CONFIG if SMTP_CONFIG.get("host") else None
            summary = await run_monitoring_cycle(smtp_config=smtp)
            LAST_CHECK_RUN = summary.get("timestamp")
            logger.info("Monitoring cycle complete: %s", summary)
        except Exception as exc:
            logger.error("Monitoring cycle error: %s", exc)
        await asyncio.sleep(CHECK_INTERVAL * 60)


@asynccontextmanager
async def lifespan(application: FastAPI):
    """Application lifespan — init DB, start monitoring loop."""
    global START_TIME, _monitor_task
    START_TIME = time.time()
    await init_db()
    _monitor_task = asyncio.create_task(_monitoring_loop())
    logger.info("SSL Monitor started — check interval %d minutes", CHECK_INTERVAL)
    yield
    if _monitor_task:
        _monitor_task.cancel()
        try:
            await _monitor_task
        except asyncio.CancelledError:
            pass
    logger.info("SSL Monitor shutting down")


# ── FastAPI App ──────────────────────────────────────────────────────────────

app = FastAPI(
    title="SSL Monitor",
    description="Certificate monitoring and analysis API",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Routes ───────────────────────────────────────────────────────────────────


@app.get("/v1/health", response_model=HealthResponse, tags=["Health"])
async def health_check():
    """Service health and uptime status."""
    count = await get_monitored_count()
    return HealthResponse(
        status="healthy",
        version="1.0.0",
        uptime_seconds=round(time.time() - START_TIME, 2),
        monitored_domains=count,
        last_check_run=LAST_CHECK_RUN,
    )


@app.post(
    "/v1/check",
    response_model=SSLCheckResult,
    tags=["SSL Check"],
    responses={400: {"model": ErrorResponse}},
)
async def check_single_domain(req: DomainCheckRequest):
    """
    Perform a comprehensive SSL/TLS analysis on a single domain.

    Returns certificate details, chain validation, protocol support,
    cipher grades, vulnerability indicators, and an overall A+ to F grade.
    """
    try:
        result = await check_ssl(req.domain, req.port, timeout=REQUEST_TIMEOUT)
        return result
    except Exception as exc:
        logger.error("Check failed for %s: %s", req.domain, exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"SSL check failed for {req.domain}: {str(exc)}",
        )


@app.post(
    "/v1/check/bulk",
    response_model=BulkCheckResponse,
    tags=["SSL Check"],
    responses={400: {"model": ErrorResponse}},
)
async def check_bulk_domains(req: BulkCheckRequest):
    """
    Check up to 50 domains in parallel.

    Returns results for all domains, including those that failed.
    """
    if len(req.domains) > MAX_BULK:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Maximum {MAX_BULK} domains per bulk request",
        )

    tasks = [check_ssl(d.domain, d.port, timeout=REQUEST_TIMEOUT) for d in req.domains]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    final_results: list[SSLCheckResult] = []
    successful = 0
    failed = 0

    for i, result in enumerate(results):
        if isinstance(result, Exception):
            failed += 1
            final_results.append(
                SSLCheckResult(
                    domain=req.domains[i].domain,
                    port=req.domains[i].port,
                    checked_at="",
                    error=str(result),
                )
            )
        else:
            successful += 1
            final_results.append(result)

    return BulkCheckResponse(
        total=len(req.domains),
        successful=successful,
        failed=failed,
        results=final_results,
    )


@app.post(
    "/v1/monitor",
    response_model=dict,
    tags=["Monitoring"],
    status_code=status.HTTP_201_CREATED,
)
async def add_monitor(req: MonitorAddRequest):
    """
    Add a domain to the monitoring watchlist.

    The service will periodically check this domain's SSL certificate
    and send alerts via the configured notification channel when the
    certificate is approaching expiry or when the grade changes.
    """
    monitored = await add_domain(
        domain=req.domain,
        port=req.port,
        alert_thresholds=req.alert_thresholds,
        webhook_url=req.webhook_url,
        webhook_type=req.webhook_type.value,
        email=req.email,
    )
    return {
        "success": True,
        "message": f"Domain {req.domain} added to monitoring watchlist",
        "domain": monitored.model_dump(),
    }


@app.get(
    "/v1/monitor/list",
    response_model=MonitorListResponse,
    tags=["Monitoring"],
)
async def list_monitored():
    """List all actively monitored domains with their latest status."""
    domains = await list_domains()
    return MonitorListResponse(total=len(domains), domains=domains)


@app.delete(
    "/v1/monitor/{domain}",
    response_model=MonitorDeleteResponse,
    tags=["Monitoring"],
)
async def delete_monitor(domain: str = Path(..., description="Domain to remove from watchlist")):
    """Remove a domain from the monitoring watchlist."""
    found = await remove_domain(domain)
    if not found:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Domain {domain} not found in watchlist",
        )
    return MonitorDeleteResponse(
        success=True,
        domain=domain,
        message=f"Domain {domain} removed from monitoring watchlist",
    )


# ── Entry Point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn

    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8443"))
    uvicorn.run("app:app", host=host, port=port, reload=True, log_level=LOG_LEVEL.lower())
