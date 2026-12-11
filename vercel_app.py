"""Vercel ASGI entrypoint for ReflexiGuard V2."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

from fastapi import FastAPI

_ROOT = Path(__file__).resolve().parent
_SRC_DIR = _ROOT / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from reflexiguard.adapters.app import create_app  # noqa: E402
from reflexiguard.config.settings import Settings  # noqa: E402


def create_vercel_app() -> FastAPI:
    """Create the FastAPI application configured for serverless execution."""
    base = Settings()
    is_vercel = os.environ.get("VERCEL") == "1"
    db_path = (
        Path(tempfile.gettempdir()) / "reflexiguard" / "reflexiguard.db"
        if is_vercel
        else base.storage.db_path
    )
    vercel_host = (
        os.environ.get("VERCEL_PROJECT_PRODUCTION_URL", "").strip()
        or os.environ.get("VERCEL_URL", "").strip()
    )
    server_cfg = (
        base.server.model_copy(update={"host": vercel_host, "port": 443})
        if is_vercel and vercel_host
        else base.server
    )
    cfg = base.model_copy(
        update={
            "storage": base.storage.model_copy(update={"db_path": db_path}),
            "server": server_cfg,
        }
    )
    return create_app(settings=cfg)


app = create_vercel_app()
