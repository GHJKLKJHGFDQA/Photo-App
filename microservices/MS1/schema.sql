CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS "pgcrypto";  -- pour gen_random_uuid()

CREATE TABLE IF NOT EXISTS persons (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    display_name TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS faces (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    image_id UUID NOT NULL,
    person_id UUID REFERENCES persons(id),
    embedding VECTOR(512) NOT NULL,        -- Facenet512 -> 512 dimensions
    bbox_x INT NOT NULL,
    bbox_y INT NOT NULL,
    bbox_w INT NOT NULL,
    bbox_h INT NOT NULL,
    detection_confidence FLOAT,
    match_confidence FLOAT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Index approximatif pour accélérer la recherche de similarité (cosinus)
CREATE INDEX IF NOT EXISTS faces_embedding_idx
    ON faces USING ivfflat (embedding vector_cosine_ops)
    WITH (lists = 100);

CREATE INDEX IF NOT EXISTS faces_person_idx ON faces (person_id);
CREATE INDEX IF NOT EXISTS faces_image_idx ON faces (image_id);
