"""Polyglot database configuration and evidence/state persistence helpers."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class PolyglotDbConfig:
    """Connection settings resolved from environment variables."""

    postgres_host: str
    postgres_port: int
    postgres_db: str
    postgres_user: str
    postgres_password: str
    mongo_uri: str
    mongo_db: str
    redis_host: str
    redis_port: int
    redis_password: str
    neo4j_uri: str
    neo4j_user: str
    neo4j_password: str

    @classmethod
    def from_env(cls) -> PolyglotDbConfig:
        mongo_host = os.getenv("MONGO_HOST", "127.0.0.1")
        mongo_port = os.getenv("MONGO_PORT", "27017")
        mongo_user = os.getenv("MONGO_INITDB_ROOT_USERNAME", "sentinelx_mongo")
        mongo_pass = os.getenv("MONGO_INITDB_ROOT_PASSWORD", "sentinelx_mongo_pass")
        mongo_db = os.getenv("MONGO_DB", "sentinelx_evidence")
        neo4j_host = os.getenv("NEO4J_HOST", "127.0.0.1")
        neo4j_port = os.getenv("NEO4J_BOLT_PORT", "7687")

        return cls(
            postgres_host=os.getenv("POSTGRES_HOST", "127.0.0.1"),
            postgres_port=int(os.getenv("POSTGRES_PORT", "5432")),
            postgres_db=os.getenv("POSTGRES_DB", "sentinelx"),
            postgres_user=os.getenv("POSTGRES_USER", "sentinelx_app"),
            postgres_password=os.getenv("POSTGRES_PASSWORD", "sentinelx_dev_pass"),
            mongo_uri=f"mongodb://{mongo_user}:{mongo_pass}@{mongo_host}:{mongo_port}/?authSource=admin",
            mongo_db=mongo_db,
            redis_host=os.getenv("REDIS_HOST", "127.0.0.1"),
            redis_port=int(os.getenv("REDIS_PORT", "6379")),
            redis_password=os.getenv("REDIS_PASSWORD", "sentinelx_redis_pass"),
            neo4j_uri=f"bolt://{neo4j_host}:{neo4j_port}",
            neo4j_user=os.getenv("NEO4J_USER", "neo4j"),
            neo4j_password=os.getenv("NEO4J_PASSWORD", "sentinelx_neo4j_pass"),
        )
