from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Ransomware Readiness Assessment Tool"
    environment: str = "development"
    database_url: str = "sqlite:///./rrat.db"
    secret_key: str = "dev-change-me"
    access_token_expire_minutes: int = 30
    allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    auto_create_tables: bool = True
    auto_seed_controls: bool = True
    scan_uploads_per_minute: int = 10

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @property
    def cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()

