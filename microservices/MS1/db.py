import psycopg2
from psycopg2.extras import RealDictCursor
from pgvector.psycopg2 import register_vector

from config import settings


def get_connection():
    conn = psycopg2.connect(settings.postgres_dsn)
    register_vector(conn)  # permet d'envoyer/recevoir des embeddings comme des listes Python
    return conn


def find_closest_person(conn, embedding, limit=5):
    """
    Retourne les visages existants les plus proches de cet embedding,
    triés par similarité cosinus décroissante (via l'index pgvector).
    """
    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            """
            SELECT person_id, 1 - (embedding <=> %s) AS similarity
            FROM faces
            WHERE person_id IS NOT NULL
            ORDER BY embedding <=> %s
            LIMIT %s
            """,
            (embedding, embedding, limit),
        )
        return cur.fetchall()


def create_person(conn, display_name=None):
    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            "INSERT INTO persons (display_name) VALUES (%s) RETURNING id",
            (display_name,),
        )
        person_id = cur.fetchone()["id"]
        conn.commit()
        return person_id


def insert_face(conn, image_id, person_id, embedding, bbox, detection_confidence, match_confidence):
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO faces (
                image_id, person_id, embedding,
                bbox_x, bbox_y, bbox_w, bbox_h,
                detection_confidence, match_confidence
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                image_id, person_id, embedding,
                bbox["x"], bbox["y"], bbox["w"], bbox["h"],
                detection_confidence, match_confidence,
            ),
        )
        face_id = cur.fetchone()[0]
        conn.commit()
        return face_id
