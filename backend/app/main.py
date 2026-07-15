import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app.api.routes import router
from app.core.config import get_settings
from app.core.logging import configure_logging, request_logging_middleware
from app.db.seed import seed_controls
from app.db.session import Base, SessionLocal, engine


settings = get_settings()


@asynccontextmanager
async def lifespan(_: FastAPI):
    configure_logging()
    if settings.environment == "production" and settings.secret_key == "dev-change-me":  # nosec B105  # startup guard against default key, not a runtime secret comparison
        raise RuntimeError("SECRET_KEY must be set in production.")
    if settings.auto_create_tables:
        Base.metadata.create_all(bind=engine)
    if settings.auto_seed_controls:
        try:
            with SessionLocal() as db:
                seed_controls(db)
        except SQLAlchemyError as exc:
            logging.getLogger(__name__).warning("control seed skipped: %s", exc)
    yield


app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    lifespan=lifespan,
    responses={400: {"description": "Structured API error"}},
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
)
app.middleware("http")(request_logging_middleware)
app.include_router(router)


@app.exception_handler(HTTPException)
async def structured_http_exception_handler(_, exc: HTTPException):
    if isinstance(exc.detail, dict) and {"error_code", "message"} <= set(exc.detail):
        payload = exc.detail
    else:
        payload = {"error_code": "HTTP_ERROR", "message": str(exc.detail)}
    return JSONResponse(status_code=exc.status_code, content=payload)


from fastapi.encoders import jsonable_encoder

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content={
            "error_code": "SCHEMA_VALIDATION_FAILED",
            "message": "Request validation failed.",
            "details": jsonable_encoder(exc.errors()),
        },
    )


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": settings.app_name}

