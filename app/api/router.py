"""Central API router registration."""

from fastapi import APIRouter

from app.api.v1.attack import router as attack_router
from app.api.v1.health import router as health_router
from app.api.v1.risk import router as risk_router

api_router = APIRouter()
api_router.include_router(health_router)
api_router.include_router(risk_router)
api_router.include_router(attack_router, prefix="/attack")
