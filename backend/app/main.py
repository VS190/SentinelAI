
import logging
import os
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse

from app.api.assessments import router as assessment_router
from app.config import ALLOWED_CORS_ORIGINS, PUBLIC_DEMO_MODE


logging.basicConfig(
    level=os.getenv("ARTEMIS_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("artemis")


app = FastAPI(
    title="ARTEMIS",
    description="AI Agent Security Assessment Framework",
    version="0.2.0",
)

if ALLOWED_CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=ALLOWED_CORS_ORIGINS,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )

app.include_router(assessment_router)


FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"

RATE_WINDOW_SECONDS = 60
RATE_LIMITS = {
    "/api/assessments": 5,
    "/download": 20,
}
rate_buckets: dict[str, deque[float]] = defaultdict(deque)


@app.middleware("http")
async def rate_limit_and_error_safety(request: Request, call_next):
    client = request.client.host if request.client else "unknown"
    path = request.url.path
    limit = None

    if request.method == "POST" and path == "/api/assessments":
        limit = RATE_LIMITS["/api/assessments"]
    elif request.method == "GET" and path.endswith("/download"):
        limit = RATE_LIMITS["/download"]

    if limit is not None:
        now = time.monotonic()
        bucket_key = f"{client}:{path}"
        bucket = rate_buckets[bucket_key]
        while bucket and now - bucket[0] > RATE_WINDOW_SECONDS:
            bucket.popleft()
        if len(bucket) >= limit:
            logger.warning("Rate limit exceeded for %s on %s", client, path)
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many requests. Please try again later."},
            )
        bucket.append(now)

    try:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response
    except Exception:
        logger.exception("Unhandled request failure")
        return JSONResponse(
            status_code=500,
            content={"detail": "An unexpected server error occurred."},
        )

@app.get("/api/health")
def health():
    return {
        "status": "healthy",
        "service": "ARTEMIS Backend",
        "mode": "public-demo" if PUBLIC_DEMO_MODE else "local",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


if FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
