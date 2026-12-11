"""FastAPI application factory."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from aif.api.routes import admin, feeds, frameworks, site
from aif.config import get_settings

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    logger.info("aif starting up (env=%s, llm=%s)", settings.environment, settings.llm_extraction_enabled)
    yield
    logger.info("aif shutting down")


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title="AI Adversary Intel Feed (aif)",
        description=(
            "Open source threat intelligence for agentic offensive frameworks and AI-attack tooling. "
            "Raw indicator values require an API key. "
            "See /access to request access."
        ),
        version="0.1.0",
        docs_url="/api/docs" if not settings.is_production else None,
        redoc_url="/api/redoc" if not settings.is_production else None,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["GET"],
        allow_headers=["Authorization", "X-API-Key"],
    )

    # Authenticated API routes
    app.include_router(feeds.router)
    app.include_router(frameworks.router)
    app.include_router(admin.router)

    # Public site routes
    app.include_router(site.router)

    # Static assets
    app.mount("/static", StaticFiles(directory="site/static"), name="static")

    return app


app = create_app()
