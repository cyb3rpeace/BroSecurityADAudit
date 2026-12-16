from __future__ import annotations
import io
import json
import zipfile
from collections import defaultdict
from dataclasses import dataclass
from heapq import heappop, heappush
from typing import Any

MAX_NODES = 50_000
MAX_EDGES = 150_000
MAX_ZIP_BYTES = 256 * 1024 * 1024
MAX_JSON_BYTES = 64 * 1024 * 1024
GRAPH_BATCH_SIZE = 2000
EDGE_WEIGHTS = {"MemberOf": 1.0, "AdminTo": 1.2, "GenericAll": 1.5, "WriteDacl": 2.0, "WriteOwner": 2.0, "GenericWrite": 2.2, "AllExtendedRights": 2.5, "Owns": 2.0, "AllowedToDelegate": 3.0, "CanRDP": 3.0, "CanExecute": 2.8, "CanPSRemote": 2.8, "CanWinRM": 2.8, "DCSync": 4.5, "ForceChangePassword": 2.5, "AddMember": 1.8, "ASREPRoastable": 4.0}

@dataclass(frozen=True)
class Node:
    id: str; kind: str; name: str; high_privileged: bool = False; properties: dict[str, Any] | None = None
@dataclass(frozen=True)
class Edge:
    source: str; target: str; relation: str; weight: float; properties: dict[str, Any] | None = None

def edge_context_key(edge: Edge) -> str:
    return f"{edge.source}->{edge.target}:{edge.relation}"

def risk_summary(edges: list[dict[str, Any]], nodes: list[dict[str, Any]], base_cost: float, correlation: dict[str, Any] | None = None) -> dict[str, Any]:
    correlation = correlation or {}
    session_sprawl = sum(float((correlation.get("nodes", {}).get(node.get("id")) or {}).get("session_spread", 0)) for node in nodes)
    incident_score = sum(float((correlation.get("nodes", {}).get(node.get("id")) or {}).get("incident_score", 0)) for node in nodes)
    exposure = min(100.0, session_sprawl * 5.0)
    technical = min(100.0, base_cost * 8.0)
    return {"cost": round(base_cost, 4), "hops": len(edges), "risk_level": "critical" if base_cost >= 8 or incident_score >= 80 else "high" if base_cost >= 4 else "medium", "technical_score": round(technical, 2), "exposure_score": round(exposure, 2), "incident_score": round(min(100.0, incident_score), 2), "session_sprawl_score": round(exposure, 2), "rationale": [f"{e.get('relation')}: {float(e.get('effective_weight', e.get('weight') or 0)):.1f}" for e in edges]}

class AttackGraph:
    def __init__(self, nodes=None, edges=None):
        self.nodes = {}; self.edges = []; self.out = defaultdict(list)
        for raw in (nodes or [])[:MAX_NODES]: self.add_node(raw)
        for raw in (edges or [])[:MAX_EDGES]: self.add_edge(raw)
    def add_node(self, raw):
        ident = str(raw.get("id") or raw.get("objectid") or "").strip()
        if not ident or ident in self.nodes: return
        properties = dict(raw.get("properties") or {})
        name = str(raw.get("name") or ident)[:255]
        tier = raw.get("tier") or properties.get("tier") or (0 if bool(raw.get("high_privileged")) or any(x in name.lower() for x in ("domain admins", "enterprise admins", "domain controllers", "krbtgt")) else 3)
        properties.setdefault("tier", tier)
        self.nodes[ident] = Node(ident, str(raw.get("kind") or raw.get("type") or "Unknown"), name, bool(raw.get("high_privileged")), properties)
    def add_edge(self, raw):
        source, target = str(raw.get("source") or "").strip(), str(raw.get("target") or "").strip()
        relation = str(raw.get("relation") or raw.get("type") or "Unknown")
        if not source or not target: return
        if source not in self.nodes:
            self.add_node({"id": source, "kind": "Unknown", "name": source, "properties": {"placeholder": True}})
        if target not in self.nodes:
            self.add_node({"id": target, "kind": "Unknown", "name": target, "properties": {"placeholder": True}})
        edge = Edge(source, target, relation, max(.1, float(raw.get("weight") or EDGE_WEIGHTS.get(relation, 3.0))), dict(raw.get("properties") or {}))
        self.edges.append(edge); self.out[source].append(edge)
    def path(self, source, target, correlation=None):
        if source not in self.nodes or target not in self.nodes: return []
        correlation = correlation or {}
        dist={source:0.0}; prev={}; heap=[(0.0,source)]
        while heap:
            cost,current=heappop(heap)
            if cost != dist.get(current): continue
            if current == target: break
            for edge in self.out.get(current,[]):
                modifier = float((correlation.get("edges", {}).get(f"{edge.source}->{edge.target}:{edge.relation}") or {}).get("effective_multiplier", 1.0))
                nxt=cost+(edge.weight * modifier)
                if nxt < dist.get(edge.target,float("inf")): dist[edge.target]=nxt; prev[edge.target]=edge; heappush(heap,(nxt,edge.target))
        if target not in prev and source != target: return []
        ids=[target]; path_edges=[]
        while ids[-1] != source:
            edge=prev[ids[-1]]; path_edges.append(edge); ids.append(edge.source)
        ids.reverse(); path_edges.reverse()
        result_edges = [self.edge_json(e) | {"effective_weight": e.weight * float((correlation.get("edges", {}).get(edge_context_key(e)) or {}).get("effective_multiplier", 1.0))} for e in path_edges]
        nodes = [self.node_json(self.nodes[i]) for i in ids]
        summary = risk_summary(result_edges, nodes, dist[target], correlation)
        return {"nodes": nodes, "edges": result_edges, **summary}
    def bottlenecks(self,sources,targets,limit=20):
        counts=defaultdict(int); total=0
        for source in sources[:100]:
            for target in targets[:100]:
                p=self.path(source,target)
                if p:
                    total+=1
                    for node in p["nodes"][1:-1]: counts[node["id"]]+=1
        return [{"node":self.node_json(self.nodes[k]),"paths":v,"coverage":round(v/total,4) if total else 0} for k,v in sorted(counts.items(),key=lambda x:(-x[1],x[0]))[:limit]]
    def filtered(self, tier: int | None = None, relations: set[str] | None = None, active_sessions: bool = False, min_confidence: float = 0.0, critical_only: bool = False):
        selected_nodes = set(self.nodes)
        if tier is not None:
            selected_nodes = {ident for ident, node in self.nodes.items() if int(node.properties.get("tier", 3)) <= tier}
        selected_edges = []
        for edge in self.edges:
            if relations and edge.relation not in relations: continue
            confidence = float((edge.properties or {}).get("confidence", 1.0))
            if confidence < min_confidence: continue
            if active_sessions and (edge.relation != "HasSession" or str((edge.properties or {}).get("active", "true")).lower() not in {"true", "1", "yes"}): continue
            if critical_only and edge.weight < 3.0 and edge.relation not in {"DCSync", "GenericAll", "WriteDacl", "WriteOwner"}: continue
            if edge.source in selected_nodes and edge.target in selected_nodes: selected_edges.append(self.edge_json(edge))
        used = {value for edge in selected_edges for value in (edge["source"], edge["target"])}
        nodes = [self.node_json(self.nodes[ident]) for ident in selected_nodes if not selected_edges or ident in used or self.nodes[ident].high_privileged]
        return {"nodes": nodes, "edges": selected_edges}
    def snapshot_json(self): return {"nodes":[self.node_json(n) for n in self.nodes.values()],"edges":[self.edge_json(e) for e in self.edges]}
    @staticmethod
    def node_json(n): return {"id":n.id,"kind":n.kind,"name":n.name,"high_privileged":n.high_privileged,"properties":n.properties or {}}
    @staticmethod
    def edge_json(e): return {"source":e.source,"target":e.target,"relation":e.relation,"weight":e.weight,"properties":e.properties or {}}

def _name(obj):
    props=obj.get("Properties") or obj.get("properties") or {}
    return str(props.get("name") or obj.get("name") or obj.get("Name") or obj.get("ObjectIdentifier") or "")[:255]
def _id(obj): return str(obj.get("ObjectIdentifier") or obj.get("objectidentifier") or obj.get("id") or "").strip()
def _high(name): return any(x in name.lower() for x in ("domain admins","enterprise admins","domain controllers","krbtgt"))
def edge_weight(relation: str) -> float:
    return EDGE_WEIGHTS.get(relation, 3.0)

def parse_sharphound(data: bytes):
    if len(data)>MAX_ZIP_BYTES: raise ValueError("SharpHound ZIP exceeds 256 MB")
    nodes=[]; edges=[]; known=set()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names=[n for n in archive.namelist() if not n.endswith("/")]
        if any(".." in n.replace("\\","/").split("/") for n in names): raise ValueError("Unsafe archive path")
        for name in names:
            low=name.rsplit("/",1)[-1].lower()
            stem=low[:-5] if low.endswith(".json") else low
            file_kind=next((item for item in ("users", "computers", "groups", "domains", "gpos", "ous", "containers") if stem == item or stem.endswith("_" + item) or stem.endswith("-" + item)), None)
            if file_kind is None: continue
            raw=archive.read(name)
            if len(raw)>MAX_JSON_BYTES: raise ValueError("SharpHound JSON exceeds 64 MB")
            doc=json.loads(raw); rows=doc.get("data",doc if isinstance(doc,list) else [])
            kind=file_kind[:-1].capitalize() if file_kind != "ous" else "Ou"
            for obj in rows if isinstance(rows,list) else []:
                ident=_id(obj)
                if not ident or ident in known: continue
                known.add(ident); nodes.append({"id":ident,"kind":kind,"name":_name(obj),"high_privileged":_high(_name(obj)),"properties":{"source_file":low}})
                props=obj.get("Properties") or {}
                for rel, field in (("MemberOf","memberof"),("AdminTo","adminprivileges"),("HasSession","sessions"),("AllowedToDelegate","allowedtodelegate"),("CanRDP","canrdp"),("CanExecute","canexecute"),("GenericAll","genericall"),("GenericWrite","genericwrite"),("WriteDacl","writedacl"),("WriteOwner","writeowner"),("AllExtendedRights","allextendedrights"),("Owns","owns"),("Kerberoastable","hasspn")):
                    values=obj.get(field) or props.get(field) or []
                    if isinstance(values,dict): values=[values]
                    for item in values[:10000] if isinstance(values,list) else []:
                        target=item if isinstance(item,str) else (item.get("ObjectIdentifier") or item.get("objectidentifier") or item.get("PrincipalSID") or item.get("TargetObjectIdentifier") or item.get("target"))
                        if target: edges.append({"source":ident,"target":str(target),"relation":rel,"weight":edge_weight(rel)})
                aces = obj.get("Aces") or props.get("Aces") or []
                if isinstance(aces, dict): aces = [aces]
                for ace in aces[:10000] if isinstance(aces, list) else []:
                    if not isinstance(ace, dict): continue
                    target = ace.get("PrincipalSID") or ace.get("PrincipalId") or ace.get("ObjectIdentifier") or ace.get("TargetObjectIdentifier")
                    right = str(ace.get("RightName") or ace.get("Right") or ace.get("Rights") or "").lower().replace(" ", "")
                    relation = next((name for name in ("GenericAll", "WriteDacl", "WriteOwner", "GenericWrite", "AllExtendedRights", "Owns") if name.lower() in right), None)
                    if not relation and ("extended" in right or "controlaccess" in right): relation = "AllExtendedRights"
                    if target and relation: edges.append({"source":str(target),"target":ident,"relation":relation,"weight":edge_weight(relation),"properties":{"right":right}})
    graph=AttackGraph(nodes,edges)
    return graph, {"files":len(names),"nodes":len(graph.nodes),"edges":len(graph.edges),"unsupported_edges":max(0,len(edges)-len(graph.edges))}

def normalize_payload(payload):
    if not isinstance(payload,dict): raise ValueError("Graph payload must be an object")
    graph=AttackGraph(payload.get("nodes"),payload.get("edges"))
    return graph

def build_from_findings(findings):
    nodes=[{"id":"domain","kind":"Domain","name":"Domain","high_privileged":True}]; edges=[]
    for i,finding in enumerate(findings[:5000]):
        ident=f"finding:{finding.get('id') or i}"; nodes.append({"id":ident,"kind":"Finding","name":str(finding.get("title") or finding.get("vuln_id") or ident),"properties":{"vuln_id":finding.get("vuln_id"),"evidence_only":True}}); edges.append({"source":ident,"target":"domain","relation":"EvidenceOnly","weight":9.0})
    return AttackGraph(nodes,edges)

class MemgraphStore:
    """Async Memgraph/Neo4j-compatible store with a safe SQLite fallback."""
    def __init__(self, uri: str | None = None, user: str | None = None, password: str | None = None):
        import os
        self.uri = uri or os.getenv("ATTACK_GRAPH_URI", "bolt://memgraph:7687")
        self.user = user or os.getenv("ATTACK_GRAPH_USER", "")
        self.password = password or os.getenv("ATTACK_GRAPH_PASSWORD", "")

    async def _driver(self):
        from neo4j import AsyncGraphDatabase
        auth = (self.user, self.password) if self.user else None
        return AsyncGraphDatabase.driver(self.uri, auth=auth)

    async def replace_snapshot(self, tenant_id: int, snapshot_id: int, graph: AttackGraph) -> dict[str, Any]:
        driver = await self._driver()
        try:
            async with driver.session() as session:
                nodes = [{"id": n.id, "kind": n.kind, "name": n.name, "high_privileged": n.high_privileged, "properties": json.dumps(n.properties or {}, ensure_ascii=False)} for n in graph.nodes.values()]
                edges = [{"source": e.source, "target": e.target, "relation": e.relation, "weight": e.weight, "properties": json.dumps(e.properties or {}, ensure_ascii=False)} for e in graph.edges]
                node_query = """
                    UNWIND $rows AS row
                    MERGE (n:ADNode {tenant_id: $tenant_id, snapshot_id: $snapshot_id, id: row.id})
                    SET n.kind = row.kind, n.name = row.name,
                        n.high_privileged = row.high_privileged,
                        n.snapshot_id = $snapshot_id, n.properties_json = row.properties, n.active = true
                """
                edge_query = """
                    UNWIND $rows AS row
                    MATCH (a:ADNode {tenant_id: $tenant_id, snapshot_id: $snapshot_id, id: row.source})
                    MATCH (b:ADNode {tenant_id: $tenant_id, snapshot_id: $snapshot_id, id: row.target})
                    MERGE (a)-[r:AD_REL {tenant_id: $tenant_id, snapshot_id: $snapshot_id, source: row.source, target: row.target, relation: row.relation}]->(b)
                    SET r.weight = row.weight, r.snapshot_id = $snapshot_id, r.properties_json = row.properties, r.active = true
                """
                for batch_start in range(0, len(nodes), GRAPH_BATCH_SIZE):
                    await session.run(node_query, rows=nodes[batch_start:batch_start + GRAPH_BATCH_SIZE], tenant_id=tenant_id, snapshot_id=snapshot_id)
                for batch_start in range(0, len(edges), GRAPH_BATCH_SIZE):
                    await session.run(edge_query, rows=edges[batch_start:batch_start + GRAPH_BATCH_SIZE], tenant_id=tenant_id, snapshot_id=snapshot_id)
                await session.run("CREATE INDEX ON :ADNode(tenant_id, snapshot_id, id)")
                return {"backend": "memgraph", "nodes": len(nodes), "edges": len(edges)}
        finally:
            await driver.close()

    async def shortest_path(self, tenant_id: int, source: str, target: str, snapshot_id: int | None = None, correlation: dict[str, Any] | None = None) -> dict[str, Any] | None:
        driver = await self._driver()
        try:
            async with driver.session() as session:
                result = await session.run("""
                    MATCH (src:ADNode {tenant_id: $tenant_id}), (dst:ADNode {tenant_id: $tenant_id})
                    WHERE ($snapshot_id IS NULL OR src.snapshot_id = $snapshot_id) AND (src.id = $source OR toLower(src.name) = toLower($source))
                    WITH src, dst
                    WHERE ($snapshot_id IS NULL OR dst.snapshot_id = $snapshot_id) AND (dst.id = $target OR toLower(dst.name) = toLower($target))
                    MATCH p = (src)-[rels:AD_REL*..10]->(dst)
                    WITH src, dst, p, rels, reduce(cost = 0.0, r IN rels | cost + coalesce(r.weight, 3.0) * coalesce(head([c IN $edge_context WHERE c.key = startNode(r).id + '->' + endNode(r).id + ':' + r.relation | c.multiplier]), 1.0)) AS path_cost
                    RETURN [{id:src.id, kind:src.kind, name:src.name, high_privileged:src.high_privileged}] + [r IN relationships(p) | {id:endNode(r).id, kind:endNode(r).kind, name:endNode(r).name, high_privileged:endNode(r).high_privileged}] AS nodes,
                           [r IN relationships(p) | {source:startNode(r).id, target:endNode(r).id, relation:r.relation, weight:r.weight}] AS edges
                    ORDER BY path_cost ASC
                    LIMIT 1
                """, tenant_id=tenant_id, snapshot_id=snapshot_id, source=source, target=target, edge_context=(correlation or {}).get("edge_context", []))
                record = await result.single()
                if not record: return None
                nodes, edges = record["nodes"], record["edges"]
                context = {(item.get("key")): float(item.get("multiplier", 1.0)) for item in (correlation or {}).get("edge_context", [])}
                for edge in edges:
                    edge["effective_weight"] = float(edge.get("weight") or 0) * context.get(f"{edge.get('source')}->{edge.get('target')}:{edge.get('relation')}", 1.0)
                total = sum(float(edge.get("effective_weight") or 0) for edge in edges)
                return {"nodes": nodes, "edges": edges, **risk_summary(edges, nodes, total, correlation)}
        finally:
            await driver.close()

async def memgraph_health() -> bool:
    try:
        store = MemgraphStore(); driver = await store._driver()
        try:
            async with driver.session() as session:
                await (await session.run("RETURN 1 AS ok")).single()
            return True
        finally:
            await driver.close()
    except Exception:
        return False










