from typing import Any
from neo4j import GraphDatabase


class Neo4jGraphClient:
    def __init__(self, uri: str, user: str, password: str) -> None:
        self.driver = GraphDatabase.driver(uri, auth=(user, password))

    def close(self) -> None:
        self.driver.close()

    def ensure_constraints(self) -> None:
        query = (
            "CREATE CONSTRAINT ad_object_id IF NOT EXISTS "
            "FOR (n:ADObject) REQUIRE n.id IS UNIQUE"
        )
        with self.driver.session() as session:
            session.run(query)

    def upsert_graph(self, nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> None:
        node_query = """
        UNWIND $nodes AS n
        MERGE (node:ADObject {id: n.id})
        SET node.name = n.name,
            node.domain = n.domain,
            node.high_value = n.high_value,
            node.enabled = n.enabled,
            node.has_spn = n.has_spn
        WITH node, n
        FOREACH (_ IN CASE WHEN n.label = 'ADUser' THEN [1] ELSE [] END | SET node:ADUser)
        FOREACH (_ IN CASE WHEN n.label = 'ADGroup' THEN [1] ELSE [] END | SET node:ADGroup)
        FOREACH (_ IN CASE WHEN n.label = 'ADComputer' THEN [1] ELSE [] END | SET node:ADComputer)
        FOREACH (_ IN CASE WHEN n.label = 'ADDomain' THEN [1] ELSE [] END | SET node:ADDomain)
        """
        edge_query = """
        UNWIND $edges AS e
        MATCH (src:ADObject {id: e.src})
        MATCH (dst:ADObject {id: e.dst})
        MERGE (src)-[r:ATTACK_EDGE {type: e.type}]->(dst)
        SET r.weight = e.weight
        """
        with self.driver.session() as session:
            if nodes:
                session.run(node_query, nodes=nodes)
            if edges:
                session.run(edge_query, edges=edges)
