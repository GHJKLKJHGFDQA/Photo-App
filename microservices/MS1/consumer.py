import json

from confluent_kafka import Consumer, Producer

from config import settings
from db import get_connection, insert_face
from storage import download_image
from face_pipeline import extract_faces
from matcher import match_or_create_person


def build_consumer():
    return Consumer({
        "bootstrap.servers": settings.kafka_bootstrap_servers,
        "group.id": settings.kafka_consumer_group,
        "auto.offset.reset": "earliest",
        "enable.auto.commit": False,  # on commit nous-mêmes, après succès du traitement
    })


def build_producer():
    return Producer({"bootstrap.servers": settings.kafka_bootstrap_servers})


def process_message(conn, producer, payload):
    image_id = payload["image_id"]
    object_key = payload["object_key"]

    image_bytes = download_image(object_key)
    faces = extract_faces(image_bytes)

    detected = []
    for face in faces:
        person_id, match_confidence, is_new = match_or_create_person(conn, face["embedding"])
        insert_face(
            conn,
            image_id=image_id,
            person_id=person_id,
            embedding=face["embedding"],
            bbox=face["bbox"],
            detection_confidence=face["detection_confidence"],
            match_confidence=match_confidence,
        )
        detected.append({"person_id": str(person_id), "new_person": is_new})

    producer.produce(
        settings.topic_face_detected,
        json.dumps({"image_id": image_id, "faces": detected}).encode("utf-8"),
    )
    producer.flush()

    print(f"[face-service] image {image_id}: {len(detected)} visage(s) traité(s)")


def run(stop_event=None):
    """
    Boucle principale du consumer. Si stop_event est fourni (threading.Event),
    la boucle s'arrête proprement quand il est levé -> permet de faire tourner
    ce consumer dans un thread à côté d'un serveur FastAPI.
    """
    consumer = build_consumer()
    producer = build_producer()
    conn = get_connection()

    consumer.subscribe([settings.topic_image_uploaded])
    print("[face-service] en écoute sur le topic:", settings.topic_image_uploaded)

    try:
        while not (stop_event and stop_event.is_set()):
            msg = consumer.poll(1.0)
            if msg is None:
                continue
            if msg.error():
                print("[face-service] erreur Kafka:", msg.error())
                continue

            payload = json.loads(msg.value().decode("utf-8"))
            try:
                process_message(conn, producer, payload)
                consumer.commit(msg)  # on avance le curseur seulement si tout s'est bien passé
            except Exception as exc:
                # le message n'est pas "commit" -> il sera relu au prochain redémarrage
                print(f"[face-service] échec sur image {payload.get('image_id')}: {exc}")
    finally:
        consumer.close()
        conn.close()
