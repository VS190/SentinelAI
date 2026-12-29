import os
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]

PUBLIC_DEMO_MODE = os.getenv("ARTEMIS_PUBLIC_DEMO_MODE", "false").lower() in {
    "1",
    "true",
    "yes",
}
LIVE_ASSESSMENTS_ENABLED = (
    os.getenv("ARTEMIS_ENABLE_LIVE_ASSESSMENTS", "false").lower()
    in {"1", "true", "yes"}
)
ALLOWED_CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv("ARTEMIS_ALLOWED_ORIGINS", "").split(",")
    if origin.strip()
]
