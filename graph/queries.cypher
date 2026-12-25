MATCH p = shortestPath(
  (src:ADObject)-[:ATTACK_EDGE*1..6]->(dst:ADObject {high_value: true})
)
WHERE src <> dst
RETURN src.name AS source,
       dst.name AS target,
       length(p) AS hops,
       [n IN nodes(p) | n.name] AS path_nodes,
       [r IN relationships(p) | r.type] AS path_edges
ORDER BY hops ASC
LIMIT 25;

MATCH p = (svc:ADUser)-[:ATTACK_EDGE*1..4]->(dst:ADObject {high_value: true})
WHERE toLower(svc.name) CONTAINS 'tomcat' OR svc.has_spn = true
RETURN svc.name AS service_account,
       dst.name AS target,
       [r IN relationships(p) | r.type] AS edges
LIMIT 20;
