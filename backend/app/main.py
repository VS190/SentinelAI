
from fastapi import FastAPI
from datetime import datetime, timezone
from pathlib import Path

from fastapi.staticfiles import StaticFiles

from app.api.assessments import router as assessment_router


app = FastAPI(
    title="SentinelAI",
    description="AI Agent Security Assessment Framework",
    version="0.2.0",
)


app.include_router(assessment_router)


FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"


@app.get("/")
def root():
    return {
        "name": "SentinelAI",
        "description": "AI Agent Security Assessment Framework",
        "version": "0.2.0",
        "status": "running",
    }


@app.get("/api/health")
def health():
    return {
        "status": "healthy",
        "service": "SentinelAI Backend",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


if FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
