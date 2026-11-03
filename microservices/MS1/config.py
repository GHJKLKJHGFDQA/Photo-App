from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # Kafka
    kafka_bootstrap_servers: str = "kafka:9092"
    kafka_consumer_group: str = "face-service"
    topic_image_uploaded: str = "image.uploaded"
    topic_face_detected: str = "face.detected"

    # PostgreSQL + pgvector
    postgres_dsn: str = "postgresql://postgres:postgres@postgres:5432/photos"

    # MinIO (stockage objet)
    minio_endpoint: str = "minio:9000"
    minio_access_key: str = "minioadmin"
    minio_secret_key: str = "minioadmin"
    minio_secure: bool = False
    minio_bucket: str = "photos"

    # Modèle de reconnaissance faciale
    face_model_name: str = "Facenet512"       # embedding à 512 dimensions
    face_detector_backend: str = "retinaface"  # détecteur utilisé par DeepFace
    match_similarity_threshold: float = 0.68   # seuil "même personne", à ajuster empiriquement

    class Config:
        env_file = ".env"


settings = Settings()
