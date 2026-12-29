
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    DATABASE_URL: str

    URLHAUS_AUTH_KEY: str | None = None

    # Phone reputation; "none" reports reputation as unavailable.
    PHONE_REPUTATION_PROVIDER: str = "none"

    # Ollama
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3.2:1b"
    OLLAMA_EMBEDDING_MODEL: str = "nomic-embed-text"
    OLLAMA_EMBEDDING_DIMENSIONS: int = 768
    OLLAMA_TIMEOUT: float = 120.0
    OLLAMA_KEEP_ALIVE: str = "10m"
    OLLAMA_TEMPERATURE: float = 0.1
    OLLAMA_NUM_CTX: int = 2048
    OLLAMA_NUM_PREDICT: int = 1000
    # CPU threads for generation; 0 lets Ollama decide.
    OLLAMA_NUM_THREAD: int = 0

    # Docling document processing service
    DOCLING_BASE_URL: str = "http://localhost:8001"
    DOCLING_TIMEOUT: float = 300.0

    # ChromaDB
    CHROMA_HOST: str = "localhost"
    CHROMA_PORT: int = 8002
    CHROMA_COLLECTION_NAME: str = "trustlens_knowledge"
    CHROMA_TIMEOUT: float = 30.0

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
    )


settings = Settings()
