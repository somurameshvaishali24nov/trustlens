from io import StringIO
from pathlib import Path

from alembic import command
from alembic.config import Config

from app.core.config import settings


ALEMBIC_DIR = Path(__file__).resolve().parents[1] / "alembic"


def _render_upgrade_sql() -> tuple[Config, str]:
    """Render the full upgrade as SQL without connecting to a database."""

    output = StringIO()
    config = Config(output_buffer=output)
    config.set_main_option("script_location", str(ALEMBIC_DIR))

    command.upgrade(config, "head", sql=True)

    return config, output.getvalue()


def test_migrations_use_application_database_url(monkeypatch):
    url = "postgresql+psycopg://user:p%40ss@db.example:5432/trustlens"
    monkeypatch.setattr(settings, "DATABASE_URL", url)

    config, _ = _render_upgrade_sql()

    assert config.get_main_option("sqlalchemy.url") == url


def test_vector_extension_is_created_before_vector_column():
    _, sql = _render_upgrade_sql()

    extension = sql.index("CREATE EXTENSION IF NOT EXISTS vector")

    assert extension < sql.index("VECTOR(768)")
