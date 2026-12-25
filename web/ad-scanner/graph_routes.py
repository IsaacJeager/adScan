import os
from pathlib import Path
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from graph.ingest import load_graph_export
from graph.neo4j_client import Neo4jGraphClient

router = APIRouter(prefix="/api/graph", tags=["graph"])
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"


class IngestRequest(BaseModel):
    filename: str


def _client() -> Neo4jGraphClient:
    return Neo4jGraphClient(
        uri=os.getenv("NEO4J_URI", "bolt://127.0.0.1:7687"),
        user=os.getenv("NEO4J_USER", "neo4j"),
        password=os.getenv("NEO4J_PASSWORD", "ChangeMeInEnv123!"),
    )


@router.post("/ingest")
def ingest_graph(req: IngestRequest) -> dict:
    target = (DATA_DIR / req.filename).resolve()
    if not target.is_relative_to(DATA_DIR.resolve()) or not target.is_file():
        raise HTTPException(status_code=400, detail="Invalid export file path")

    payload = load_graph_export(target)
    client = _client()
    try:
        client.ensure_constraints()
        client.upsert_graph(payload["nodes"], payload["edges"])
    finally:
        client.close()

    return {
        "status": "ok",
        "file": req.filename,
        "nodes_loaded": len(payload["nodes"]),
        "edges_loaded": len(payload["edges"]),
    }


@router.get("/paths")
def get_attack_paths(max_hops: int = 6, limit: int = 25) -> dict:
    query = """
    MATCH p = shortestPath(
      (src:ADObject)-[:ATTACK_EDGE*1..6]->(dst:ADObject {high_value: true})
    )
    WHERE src <> dst AND length(p) <= $max_hops
    RETURN src.name AS source,
           dst.name AS target,
           length(p) AS hops,
           [n IN nodes(p) | n.name] AS nodes,
           [r IN relationships(p) | r.type] AS edges,
           reduce(w = 0.0, r IN relationships(p) | w + coalesce(r.weight, 1.0)) AS risk_score
    ORDER BY risk_score DESC, hops ASC
    LIMIT $limit
    """
    client = _client()
    try:
        with client.driver.session() as session:
            paths = session.run(query, max_hops=max_hops, limit=limit).data()
    finally:
        client.close()

    return {"count": len(paths), "paths": paths}
