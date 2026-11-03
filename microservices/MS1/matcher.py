from config import settings
from db import find_closest_person, create_person


def match_or_create_person(conn, embedding):
    """
    Compare cet embedding aux visages déjà en base.
    - Si le plus proche dépasse le seuil de similarité -> on assigne la même personne.
    - Sinon -> on crée une nouvelle personne (premier visage connu pour elle).

    Retourne (person_id, match_confidence, is_new_person).
    """
    candidates = find_closest_person(conn, embedding)

    if candidates and candidates[0]["similarity"] >= settings.match_similarity_threshold:
        best = candidates[0]
        return best["person_id"], best["similarity"], False

    new_person_id = create_person(conn)
    return new_person_id, 1.0, True
