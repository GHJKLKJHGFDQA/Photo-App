import tempfile

from deepface import DeepFace

from config import settings


def extract_faces(image_bytes: bytes):
    """
    Détecte tous les visages d'une image (RetinaFace) et calcule leur
    embedding (FaceNet) en une seule passe grâce à DeepFace.

    Retourne une liste de dicts : embedding, bbox, confiance de détection.
    Une image sans visage retourne une liste vide.
    """
    with tempfile.NamedTemporaryFile(suffix=".jpg") as tmp:
        tmp.write(image_bytes)
        tmp.flush()

        results = DeepFace.represent(
            img_path=tmp.name,
            model_name=settings.face_model_name,
            detector_backend=settings.face_detector_backend,
            enforce_detection=False,  # ne plante pas si aucun visage trouvé
            align=True,               # aligne le visage avant encoding -> meilleure précision
        )

    faces = []
    for r in results:
        area = r["facial_area"]
        # DeepFace peut retourner une "détection" vide (image sans visage) avec confiance 0
        if r.get("face_confidence", 0) == 0 and area.get("w", 0) == 0:
            continue
        faces.append({
            "embedding": r["embedding"],
            "bbox": {"x": area["x"], "y": area["y"], "w": area["w"], "h": area["h"]},
            "detection_confidence": r.get("face_confidence", 0.0),
        })
    return faces
