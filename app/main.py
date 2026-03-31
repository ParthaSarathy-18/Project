"""FastAPI application factory and startup wiring."""

import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.router import api_router
from app.core.background_monitor import get_background_monitor
from app.core.logging import setup_logging
from config.settings import get_settings

logger = logging.getLogger(__name__)


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""

    settings = get_settings()
    setup_logging(settings.log_level)

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        debug=settings.debug,
    )

    # Configure CORS for frontend - allow localhost variants for development
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:5174",
            "http://127.0.0.1:5174",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost",
            "http://127.0.0.1",
        ],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(api_router, prefix="/api/v1")

    @app.on_event("startup")
    async def startup_event() -> None:
        """Initialize background monitoring on app startup."""
        logger.info("Application startup event triggered")
        try:
            monitor = get_background_monitor()
            monitor.start()
            logger.info("Background monitor started successfully")
        except Exception as exc:
            logger.error(f"Failed to start background monitor: {exc}")

    @app.on_event("shutdown")
    async def shutdown_event() -> None:
        """Clean up background monitoring on app shutdown."""
        logger.info("Application shutdown event triggered")
        try:
            monitor = get_background_monitor()
            monitor.stop()
            logger.info("Background monitor stopped successfully")
        except Exception as exc:
            logger.error(f"Error stopping background monitor: {exc}")

    return app
