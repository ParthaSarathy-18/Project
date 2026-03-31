"""Database session and initialization management."""

from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.database.models import Base
from config.settings import get_settings


class DatabaseManager:
    """Manage database engine and session lifecycle."""

    def __init__(self, database_url: str | None = None) -> None:
        """Initialize database manager.

        Args:
            database_url: Optional database URL. Defaults to value from settings.
        """

        settings = get_settings()
        self.database_url = database_url or settings.database_url
        self._ensure_sqlite_directory()
        self.engine = create_engine(
            self.database_url,
            connect_args={"check_same_thread": False} if "sqlite" in self.database_url else {},
        )
        self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)

    def _ensure_sqlite_directory(self) -> None:
        """Create SQLite parent directory when using a file-based SQLite URL."""

        sqlite_prefix = "sqlite:///./"
        if not self.database_url.startswith(sqlite_prefix):
            return
        relative_path = self.database_url.removeprefix(sqlite_prefix)
        db_path = Path(relative_path)
        if db_path.parent:
            db_path.parent.mkdir(parents=True, exist_ok=True)

    def create_tables(self) -> None:
        """Create all tables defined in models if they don't exist."""

        Base.metadata.create_all(bind=self.engine)

    def get_session(self) -> Session:
        """Return a new database session."""

        return self.SessionLocal()


_db_manager: DatabaseManager | None = None


def get_db_manager() -> DatabaseManager:
    """Return the global database manager instance."""

    global _db_manager
    if _db_manager is None:
        _db_manager = DatabaseManager()
        _db_manager.create_tables()
    return _db_manager


def get_db_session() -> Session:
    """Return a new database session from the global manager."""

    return get_db_manager().get_session()
