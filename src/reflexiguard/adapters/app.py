"""Single FastAPI application factory integrating GitHub webhooks and read-only dashboard."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI

from reflexiguard.adapters.dashboard import create_dashboard_router
from reflexiguard.adapters.dashboard_api import create_dashboard_api_router
from reflexiguard.adapters.webhook import WebhookReviewService, create_webhook_router
from reflexiguard.analysis.scanners import DeterministicScanner
from reflexiguard.cache.store import SQLiteStore
from reflexiguard.config.settings import Settings
from reflexiguard.github.client import GitHubClient
from reflexiguard.llm.provider import LLMProvider
from reflexiguard.obs.logging import StructuredLogger
from reflexiguard.resources.manager import ResourceManager
from reflexiguard.resources.scheduler import PriorityTaskScheduler


def create_app(
    *,
    settings: Settings | None = None,
    store: SQLiteStore | None = None,
    resources: ResourceManager | None = None,
    scheduler: PriorityTaskScheduler | None = None,
    client_factory: Callable[[], GitHubClient] | None = None,
    llm_provider: LLMProvider | None = None,
    scanners: list[DeterministicScanner] | None = None,
    logger: StructuredLogger | None = None,
    report_dir: Path | None = None,
) -> FastAPI:
    """Create the single FastAPI service hosting GitHub webhooks and read-only monitoring."""
    cfg = settings or Settings()
    owns_store = store is None
    active_store = store or SQLiteStore(cfg.storage.db_path)
    try:
        active_resources = resources or ResourceManager(settings=cfg.resources)
        active_scheduler = scheduler or PriorityTaskScheduler(
            llm_slots=cfg.resources.llm_slots,
            max_queue_size=cfg.resources.llm_queue_maxsize,
        )
        service = WebhookReviewService(
            settings=cfg,
            store=active_store,
            resources=active_resources,
            scheduler=active_scheduler,
            client_factory=client_factory,
            llm_provider=llm_provider,
            scanners=scanners,
            logger=logger,
            report_dir=report_dir,
        )
    except Exception:
        if owns_store:
            active_store.close()
        raise

    @asynccontextmanager
    async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
        await service.start()
        try:
            yield
        finally:
            await service.stop()
            if owns_store:
                active_store.close()

    fastapi_app = FastAPI(
        title="ReflexiGuard V2 Service",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=_lifespan,
    )
    fastapi_app.state.settings = cfg
    fastapi_app.state.store = active_store
    fastapi_app.state.resources = active_resources
    fastapi_app.state.scheduler = active_scheduler
    fastapi_app.state.webhook_service = service
    fastapi_app.state.llm_provider = llm_provider

    fastapi_app.include_router(create_webhook_router())
    fastapi_app.include_router(create_dashboard_api_router())
    fastapi_app.include_router(create_dashboard_router())
    return fastapi_app


__all__ = ["create_app"]
