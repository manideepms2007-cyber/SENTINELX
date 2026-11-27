import os
import uuid
from datetime import UTC, datetime

import pg8000.dbapi
import pytest
import redis
from neo4j import GraphDatabase
from pymongo import MongoClient
from pymongo.errors import WriteError
from sentinelx_security.db_clients import PolyglotDbConfig

INTEGRATION_ENABLED = os.getenv("SENTINELX_DB_INTEGRATION", "").lower() == "true"


@pytest.mark.skipif(not INTEGRATION_ENABLED, reason="Set SENTINELX_DB_INTEGRATION=true to run")
def test_python_polyglot_db_connectivity_and_validation() -> None:
    cfg = PolyglotDbConfig.from_env()
    suffix = uuid.uuid4().hex[:8]

    # 1. PostgreSQL read/check via pure-Python pg8000 driver
    conn = pg8000.dbapi.connect(
        host=cfg.postgres_host,
        port=cfg.postgres_port,
        database=cfg.postgres_db,
        user=cfg.postgres_user,
        password=cfg.postgres_password,
    )
    try:
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM roles")
        assert cur.fetchone()[0] >= 4
        cur.close()
    finally:
        conn.close()

    # 2. MongoDB strict schema validation & CRUD across collections
    mongo_client = MongoClient(cfg.mongo_uri)
    try:
        db = mongo_client[cfg.mongo_db]
        # Invalid document must fail strict $jsonSchema validator
        with pytest.raises(WriteError):
            db.scanner_outputs.insert_one({"scan_id": 1, "scanner": "UNKNOWN_SCANNER"})

        doc = {
            "scan_id": f"py-scan-{suffix}",
            "project_id": f"py-proj-{suffix}",
            "asset_id": f"py-asset-{suffix}",
            "scanner": "NMAP",
            "schema_version": "1.0",
            "raw_payload": {"open_ports": [3000]},
            "payload_sha256": "b" * 64,
            "collected_at": datetime.now(UTC),
        }
        inserted = db.scanner_outputs.insert_one(doc)
        assert db.scanner_outputs.find_one({"_id": inserted.inserted_id}) is not None
        db.scanner_outputs.delete_one({"_id": inserted.inserted_id})

        log_doc = {
            "service": "security-engine",
            "level": "INFO",
            "correlation_id": f"corr-{suffix}",
            "message": "Phase 2 MongoDB log verification",
            "context": {"test": True},
            "timestamp": datetime.now(UTC),
        }
        log_res = db.application_logs.insert_one(log_doc)
        db.application_logs.delete_one({"_id": log_res.inserted_id})

        meta_doc = {
            "scan_id": f"py-scan-{suffix}",
            "scanner": "NMAP",
            "target_host": "localhost",
            "profile": "SAFE",
            "exit_code": 0,
            "duration_ms": 120,
            "created_at": datetime.now(UTC),
        }
        meta_res = db.scan_metadata.insert_one(meta_doc)
        db.scan_metadata.delete_one({"_id": meta_res.inserted_id})

        assess_doc = {
            "assessment_id": f"assess-{suffix}",
            "project_id": f"py-proj-{suffix}",
            "scan_id": f"py-scan-{suffix}",
            "title": "Phase 2 MongoDB Assessment Validation",
            "findings": [],
            "status": "DRAFT",
            "created_at": datetime.now(UTC),
        }
        assess_res = db.security_assessment_documents.insert_one(assess_doc)
        db.security_assessment_documents.delete_one({"_id": assess_res.inserted_id})
    finally:
        mongo_client.close()

    # 3. Redis ping + TTL state CRUD
    r = redis.Redis(
        host=cfg.redis_host,
        port=cfg.redis_port,
        password=cfg.redis_password,
        decode_responses=True,
    )
    assert r.ping() is True
    state_key = f"sentinelx:scan:state:py-{suffix}"
    r.hset(state_key, mapping={"status": "RUNNING", "progressPct": "50"})
    r.expire(state_key, 60)
    assert r.hget(state_key, "status") == "RUNNING"
    r.delete(state_key)

    # 4. Neo4j connectivity + SecurityEvent relationship CRUD
    driver = GraphDatabase.driver(cfg.neo4j_uri, auth=(cfg.neo4j_user, cfg.neo4j_password))
    try:
        with driver.session() as session:
            val = session.run("RETURN 1 AS ok").single()["ok"]
            assert val == 1
            session.run(
                "MERGE (e:SecurityEvent {eventId: $eid}) SET e.severity = 'INFO' DELETE e",
                eid=f"evt-{suffix}",
            )
    finally:
        driver.close()
