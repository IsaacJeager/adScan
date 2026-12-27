from __future__ import annotations

import html
from typing import Any, Dict, List, Set, Tuple

CRITICAL_RED = {"GENERIC_ALL", "WRITEDACL", "WRITE_OWNER", "OWNS", "DCSYNC", "FORCE_CHANGE_PASSWORD", "ADD_MEMBER", "ADD_KEY_CREDENTIAL_LINK", "ALLOWED_TO_ACT", "GPO_ABUSE", "CAN_ENROLL_ESC1", "CAN_ENROLL_ESC2", "CAN_ENROLL_ESC3", "CAN_MODIFY_TEMPLATE_ESC4", "CAN_ENROLL_ESC9", "CAN_ENROLL_ESC15", "ADCS_ESCALATES_TO_DOMAIN"}
ATTACK_ORANGE = {"CAN_ASREP_ROAST", "CAN_KERBEROAST", "UNCONSTRAINED_DELEGATION", "ALLOWED_TO_DELEGATE"}

KNOWN_GROUP_RIDS = {"-512", "-513", "-514", "-515", "-516", "-518", "-519", "-520", "-544", "-548", "-551"}
KNOWN_GROUP_WORDS = ("admins", "operators", "controllers", "users", "guests", "computers", "group")


def _node_kind(node: Dict[str, Any]) -> str:
    labels = {str(l).lower() for l in (node.get("labels") or [])}
    nid = str(node.get("id", ""))
    label = str(node.get("label", ""))
    label_low = label.lower()

    if nid.startswith("entrypoint:"):
        return "Entrypoint"
    if nid.startswith("adcs_template:") or "certificatetemplate" in labels:
        return "ADCS"
    if "addomain" in labels or "domain" in labels:
        return "Domain"
    if "adcomputer" in labels or "computer" in labels:
        return "Computer"
    if "adgroup" in labels or "group" in labels:
        return "Group"
    if "aduser" in labels or "user" in labels:
        return "User"

    # Резервная эвристика, если в Neo4j осталась только общая метка ADObject
    if nid.startswith("S-1-5-21-") and nid.count("-") == 6:
        return "Domain"
    if nid.startswith("S-1-5-32-") or any(nid.endswith(r) for r in KNOWN_GROUP_RIDS):
        return "Group"
    if any(w in label_low for w in KNOWN_GROUP_WORDS):
        return "Group"
    if label.endswith("$") or (label.count(".") >= 2 and not label_low.startswith("[")):
        return "Computer"
    if label.count(".") == 1 and not label_low.startswith("[") and " " not in label:
        return "Domain"
    return "User"


def _select_relevant_subgraph(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    include_all: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str]:
    domain_name = "diplom.local"
    domain_ids: Set[str] = set()
    for n in nodes:
        if _node_kind(n) == "Domain":
            domain_ids.add(n["id"])
            domain_name = str(n.get("label") or domain_name)

    if include_all:
        kept_nodes = [n for n in nodes if n["id"] not in domain_ids]
        kept_ids = {n["id"] for n in kept_nodes}
        kept_edges = [e for e in edges if e["from_id"] in kept_ids and e["to_id"] in kept_ids]
        return kept_nodes, kept_edges, domain_name

    keep_ids: Set[str] = set()
    for n in nodes:
        if n["id"] in domain_ids:
            continue
        kind = _node_kind(n)
        if kind in ("Computer", "Entrypoint", "ADCS") or n.get("high_value"):
            keep_ids.add(n["id"])

    for e in edges:
        if e.get("relation") != "MEMBER_OF":
            keep_ids.add(e["from_id"])
            keep_ids.add(e["to_id"])

    keep_ids -= domain_ids
    kept_nodes = [n for n in nodes if n["id"] in keep_ids][:30]
    kept_id_set = {n["id"] for n in kept_nodes}
    kept_edges = [e for e in edges if e["from_id"] in kept_id_set and e["to_id"] in kept_id_set]
    return kept_nodes, kept_edges, domain_name


def _compute_layout(nodes: List[Dict[str, Any]]) -> Tuple[Dict[str, Tuple[int, int, str]], int, int]:
    """Раскладывает узлы по 3 зонам в стиле GOAD с 2-колоночной сеткой при большом числе элементов."""
    left_nodes = [n for n in nodes if _node_kind(n) in ("Entrypoint", "User")]
    center_nodes = [n for n in nodes if _node_kind(n) in ("Computer", "ADCS")]
    right_nodes = [n for n in nodes if _node_kind(n) == "Group"]

    left_nodes.sort(key=lambda n: (0 if _node_kind(n) == "Entrypoint" else 1, 0 if n.get("high_value") else 1, n["label"]))
    center_nodes.sort(key=lambda n: (0 if n.get("high_value") else 1, n["label"]))
    right_nodes.sort(key=lambda n: (0 if n.get("high_value") else 1, n["label"]))

    left_rows = (len(left_nodes) + 1) // 2 if len(left_nodes) > 5 else max(len(left_nodes), 1)
    right_rows = (len(right_nodes) + 1) // 2 if len(right_nodes) > 5 else max(len(right_nodes), 1)
    center_rows = max(len(center_nodes), 1)
    max_rows = max(left_rows, right_rows, center_rows, 4)

    width = 1440
    height = max(760, 210 + max_rows * 115)
    coords: Dict[str, Tuple[int, int, str]] = {}

    def place_zone(items: List[Dict[str, Any]], x_cols: List[int], top: int, bottom: int):
        if not items:
            return
        use_two = len(items) > 5 and len(x_cols) == 2
        cols = x_cols if use_two else [sum(x_cols) // len(x_cols)]
        rows = (len(items) + len(cols) - 1) // len(cols)
        step_y = (bottom - top) / max(rows, 1)
        for idx, n in enumerate(items):
            r = idx // len(cols)
            c = idx % len(cols)
            x = cols[c]
            y = int(top + step_y * r + step_y / 2)
            coords[n["id"]] = (x, y, _node_kind(n))

    place_zone(left_nodes, [155, 325], 150, height - 110)
    place_zone(center_nodes, [720], 280, height - 170)
    place_zone(right_nodes, [1085, 1285], 150, height - 110)

    return coords, width, height


def _edge_style(rel: str) -> Tuple[str, str, str]:
    if rel in CRITICAL_RED:
        return "#dc2626", "", "arrow-red"
    if rel in ATTACK_ORANGE:
        return "#ea580c", "6,4", "arrow-orange"
    return "#2563eb", "", "arrow-blue"


def _svg_icon(kind: str, x: int, y: int, high_value: bool) -> str:
    sw = "3" if high_value else "2"
    if kind == "Computer":
        fill = "#fee2e2" if high_value else "#dbeafe"
        stroke = "#b91c1c" if high_value else "#1d4ed8"
        border = "#f59e0b" if high_value else stroke
        return (
            f'<g transform="translate({x - 26},{y - 28})" filter="url(#shadow)">'
            f'<rect x="4" y="2" width="44" height="52" rx="5" fill="{fill}" stroke="{border}" stroke-width="{sw}"/>'
            f'<line x1="12" y1="15" x2="40" y2="15" stroke="{stroke}" stroke-width="2"/>'
            f'<line x1="12" y1="24" x2="40" y2="24" stroke="{stroke}" stroke-width="2"/>'
            f'<circle cx="36" cy="42" r="4.5" fill="{stroke}"/>'
            f'</g>'
        )
    if kind == "Group":
        stroke = "#b91c1c" if high_value else "#475569"
        border = "#f59e0b" if high_value else stroke
        fill = "#fee2e2" if high_value else "#f1f5f9"
        return (
            f'<g transform="translate({x - 24},{y - 22})" filter="url(#shadow)">'
            f'<circle cx="16" cy="12" r="7" fill="{fill}" stroke="{border}" stroke-width="{sw}"/>'
            f'<path d="M5,34 C5,24 27,24 27,34 Z" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
            f'<circle cx="32" cy="14" r="6" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
            f'<path d="M23,34 C23,26 42,26 42,34 Z" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
            f'</g>'
        )
    if kind == "Entrypoint":
        return (
            f'<g transform="translate({x - 22},{y - 22})" filter="url(#shadow)">'
            f'<polygon points="22,3 42,38 2,38" fill="#ffedd5" stroke="#ea580c" stroke-width="2.5"/>'
            f'<text x="22" y="31" text-anchor="middle" font-size="16" font-weight="700" fill="#c2410c">!</text>'
            f'</g>'
        )
    stroke = "#b91c1c" if high_value else "#1e293b"
    border = "#f59e0b" if high_value else stroke
    fill = "#fee2e2" if high_value else "#ffffff"
    return (
        f'<g transform="translate({x - 20},{y - 22})" filter="url(#shadow)">'
        f'<circle cx="20" cy="12" r="8" fill="{fill}" stroke="{border}" stroke-width="{sw}"/>'
        f'<path d="M6,36 C6,24 34,24 34,36 Z" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
        f'</g>'
    )


def generate_goad_svg(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    include_all: bool = False,
) -> str:
    kept_nodes, kept_edges, domain = _select_relevant_subgraph(nodes, edges, include_all=include_all)
    coords, width, height = _compute_layout(kept_nodes)
    nodes_by_id = {n["id"]: n for n in kept_nodes}

    tri_top = 110
    tri_bot = height - 95
    tri_left = 480
    tri_right = 960
    tri_mid = 720

    svg_parts: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" style="background:#ffffff;font-family:system-ui,-apple-system,sans-serif;">',
        "<defs>",
        '<filter id="shadow" x="-15%" y="-15%" width="130%" height="130%"><feDropShadow dx="0" dy="2" stdDeviation="2" flood-opacity="0.12"/></filter>',
        '<marker id="arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#dc2626"/></marker>',
        '<marker id="arrow-orange" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#ea580c"/></marker>',
        '<marker id="arrow-blue" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#2563eb"/></marker>',
        "</defs>",
        # Внешняя пунктирная рамка
        f'<rect x="22" y="22" width="{width - 44}" height="{height - 44}" rx="32" fill="#ffffff" stroke="#3b82f6" stroke-width="2.5" stroke-dasharray="10,7"/>',
        f'<text x="52" y="54" font-size="17" font-weight="700" fill="#1e40af">adScan Active Directory Topology — {html.escape(domain)}</text>',
        # Левая зона: Users & Entrypoints
        f'<rect x="48" y="95" width="380" height="{height - 170}" rx="24" fill="#fff7ed" fill-opacity="0.5" stroke="#f97316" stroke-width="2" stroke-dasharray="8,5"/>',
        '<text x="238" y="122" text-anchor="middle" font-size="13" font-weight="700" fill="#c2410c">Users &amp; Entrypoints</text>',
        # Правая зона: Groups & Tier Zero
        f'<rect x="995" y="95" width="395" height="{height - 170}" rx="24" fill="#f0fdf4" fill-opacity="0.55" stroke="#16a34a" stroke-width="2" stroke-dasharray="8,5"/>',
        '<text x="1192" y="122" text-anchor="middle" font-size="13" font-weight="700" fill="#15803d">Domain Groups &amp; Tier Zero</text>',
        # Центральная пирамида домена
        f'<polygon points="{tri_mid},{tri_top} {tri_left},{tri_bot} {tri_right},{tri_bot}" fill="#f8fafc" stroke="#334155" stroke-width="2"/>',
        f'<text x="{tri_mid}" y="{tri_bot + 26}" text-anchor="middle" font-size="16" font-weight="700" fill="#0f172a">{html.escape(domain)}</text>',
    ]

    # Дуговые рёбра (чтобы связи внутри одной колонки не пересекали иконки)
    for idx, e in enumerate(kept_edges):
        src = coords.get(e["from_id"])
        dst = coords.get(e["to_id"])
        if not src or not dst:
            continue
        x1, y1, _ = src
        x2, y2, _ = dst
        dx, dy = x2 - x1, y2 - y1
        dist = max((dx * dx + dy * dy) ** 0.5, 1.0)
        sx, sy = x1 + dx / dist * 28, y1 + dy / dist * 28
        ex, ey = x2 - dx / dist * 32, y2 - dy / dist * 32

        if abs(x1 - x2) < 35:
            # Огибаем колонку дугой сбоку
            arc_dir = -1 if x1 < width / 2 else 1
            cx = (sx + ex) / 2 + arc_dir * (95 + (idx % 3) * 24)
            cy = (sy + ey) / 2
        else:
            # Лёгкая дуга между колонками
            cx = (sx + ex) / 2
            cy = (sy + ey) / 2 - 22 + (idx % 3) * 18

        color, dash, marker = _edge_style(str(e.get("relation", "")))
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        svg_parts.append(
            f'<path d="M {sx:.1f},{sy:.1f} Q {cx:.1f},{cy:.1f} {ex:.1f},{ey:.1f}" '
            f'fill="none" stroke="{color}" stroke-width="1.8"{dash_attr} marker-end="url(#{marker})"/>'
        )
        # Точка подписи на вершине кривой Безье (t = 0.5)
        mx = 0.25 * sx + 0.5 * cx + 0.25 * ex
        my = 0.25 * sy + 0.5 * cy + 0.25 * ey
        rel_txt = html.escape(str(e.get("relation", "")))
        tw = len(rel_txt) * 6.0 + 10
        svg_parts.append(
            f'<rect x="{mx - tw / 2:.1f}" y="{my - 10:.1f}" width="{tw:.1f}" height="15" rx="4" fill="#ffffff" stroke="{color}" stroke-width="0.6" fill-opacity="0.95"/>'
            f'<text x="{mx:.1f}" y="{my + 1:.1f}" text-anchor="middle" font-size="9.5" font-weight="600" fill="{color}">{rel_txt}</text>'
        )

    # Узлы
    for nid, (x, y, kind) in coords.items():
        n = nodes_by_id[nid]
        hv = bool(n.get("high_value"))
        svg_parts.append(_svg_icon(kind, x, y, hv))
        label = html.escape(str(n.get("label", nid)))
        svg_parts.append(
            f'<text x="{x}" y="{y + 38}" text-anchor="middle" font-size="12" font-weight="600" fill="#0f172a">{label}</text>'
        )
        sub_tags = []
        if hv:
            sub_tags.append("Domain Controller" if kind == "Computer" else "Tier Zero")
        if n.get("has_spn"):
            sub_tags.append("SPN")
        if sub_tags:
            svg_parts.append(
                f'<text x="{x}" y="{y + 52}" text-anchor="middle" font-size="10" font-weight="700" fill="#dc2626">{html.escape(" · ".join(sub_tags))}</text>'
            )

    # Легенда
    ly = height - 42
    svg_parts.append(
        f'<g font-size="11" fill="#334155">'
        f'<line x1="56" y1="{ly}" x2="84" y2="{ly}" stroke="#dc2626" stroke-width="2" marker-end="url(#arrow-red)"/>'
        f'<text x="92" y="{ly + 4}">ACL / Admin Escalation (GenericAll, WriteDacl, DCSync)</text>'
        f'<line x1="435" y1="{ly}" x2="463" y2="{ly}" stroke="#ea580c" stroke-width="2" stroke-dasharray="6,4" marker-end="url(#arrow-orange)"/>'
        f'<text x="471" y="{ly + 4}">Kerberos / Delegation Risk (AS-REP, Kerberoast)</text>'
        f'<line x1="785" y1="{ly}" x2="813" y2="{ly}" stroke="#2563eb" stroke-width="2" marker-end="url(#arrow-blue)"/>'
        f'<text x="821" y="{ly + 4}">Membership / Access (MEMBER_OF, RDP)</text>'
        f'</g>'
    )
    svg_parts.append("</svg>")
    return "\n".join(svg_parts)


def generate_drawio_xml(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    include_all: bool = False,
) -> str:
    kept_nodes, kept_edges, domain = _select_relevant_subgraph(nodes, edges, include_all=include_all)
    coords, width, height = _compute_layout(kept_nodes)
    nodes_by_id = {n["id"]: n for n in kept_nodes}

    cells: List[str] = [
        '<mxCell id="0"/>',
        '<mxCell id="1" parent="0"/>',
        f'<mxCell id="zone_main" value="adScan Topology ({html.escape(domain)})" style="rounded=1;whiteSpace=wrap;html=1;dashed=1;dashPattern=8 6;strokeColor=#3b82f6;strokeWidth=2;fillColor=none;verticalAlign=top;fontStyle=1;fontColor=#1e40af;" vertex="1" parent="1"><mxGeometry x="20" y="20" width="{width - 40}" height="{height - 40}" as="geometry"/></mxCell>',
        f'<mxCell id="zone_users" value="Users &amp; Entrypoints" style="rounded=1;whiteSpace=wrap;html=1;dashed=1;strokeColor=#f97316;strokeWidth=2;fillColor=#fff7ed;opacity=50;verticalAlign=top;fontStyle=1;fontColor=#c2410c;" vertex="1" parent="1"><mxGeometry x="48" y="95" width="380" height="{height - 170}" as="geometry"/></mxCell>',
        f'<mxCell id="domain_tri" value="{html.escape(domain)}" style="triangle;whiteSpace=wrap;html=1;direction=north;fillColor=#f8fafc;strokeColor=#334155;strokeWidth=2;verticalAlign=bottom;fontStyle=1;" vertex="1" parent="1"><mxGeometry x="480" y="110" width="480" height="{height - 205}" as="geometry"/></mxCell>',
        f'<mxCell id="zone_tz" value="Domain Groups &amp; Tier Zero" style="rounded=1;whiteSpace=wrap;html=1;dashed=1;strokeColor=#16a34a;strokeWidth=2;fillColor=#f0fdf4;opacity=55;verticalAlign=top;fontStyle=1;fontColor=#15803d;" vertex="1" parent="1"><mxGeometry x="995" y="95" width="395" height="{height - 170}" as="geometry"/></mxCell>',
    ]

    id_map: Dict[str, str] = {}
    cid = 10
    for nid, (x, y, kind) in coords.items():
        n = nodes_by_id[nid]
        hv = bool(n.get("high_value"))
        cell_id = f"n{cid}"
        cid += 1
        id_map[nid] = cell_id

        label = html.escape(str(n.get("label", nid)))
        if hv:
            label += "&#10;[Domain Controller]" if kind == "Computer" else "&#10;[Tier Zero]"

        if kind == "Computer":
            style = "rounded=1;whiteSpace=wrap;html=1;fillColor=#fee2e2;strokeColor=#b91c1c;strokeWidth=3;fontStyle=1;" if hv else "rounded=1;whiteSpace=wrap;html=1;fillColor=#dbeafe;strokeColor=#1d4ed8;strokeWidth=2;fontStyle=1;"
            w, h = 175, 58
        elif kind == "Group":
            style = "shape=hexagon;perimeter=hexagonPerimeter2;whiteSpace=wrap;html=1;fillColor=#fee2e2;strokeColor=#dc2626;strokeWidth=3;fontStyle=1;" if hv else "shape=hexagon;perimeter=hexagonPerimeter2;whiteSpace=wrap;html=1;fillColor=#f3e8ff;strokeColor=#7e22ce;strokeWidth=2;"
            w, h = 155, 52
        elif kind == "Entrypoint":
            style = "shape=rhombus;whiteSpace=wrap;html=1;fillColor=#ffedd5;strokeColor=#ea580c;strokeWidth=2;fontStyle=1;"
            w, h = 165, 56
        else:
            style = "shape=umlActor;verticalLabelPosition=bottom;verticalAlign=top;html=1;outlineConnect=0;fillColor=#fee2e2;strokeColor=#dc2626;" if hv else "shape=umlActor;verticalLabelPosition=bottom;verticalAlign=top;html=1;outlineConnect=0;fillColor=#ffffff;strokeColor=#1e293b;"
            w, h = 34, 60

        cells.append(
            f'<mxCell id="{cell_id}" value="{label}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x - w // 2}" y="{y - h // 2}" width="{w}" height="{h}" as="geometry"/></mxCell>'
        )

    for e in kept_edges:
        s_id = id_map.get(e["from_id"])
        t_id = id_map.get(e["to_id"])
        if not s_id or not t_id:
            continue
        rel = html.escape(str(e.get("relation", "")))
        color, dash, _ = _edge_style(str(e.get("relation", "")))
        dashed = "dashed=1;" if dash else ""
        cells.append(
            f'<mxCell id="e{cid}" value="{rel}" style="edgeStyle=orthogonalEdgeStyle;curved=1;endArrow=classic;html=1;strokeColor={color};strokeWidth=2;{dashed}fontColor={color};fontSize=10;labelBackgroundColor=#ffffff;" edge="1" parent="1" source="{s_id}" target="{t_id}">'
            f'<mxGeometry relative="1" as="geometry"/></mxCell>'
        )
        cid += 1

    body = "\n      ".join(cells)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<mxfile host="adScan" agent="adScan-generator" version="24.0.0">\n'
        f'  <diagram id="adscan-goad" name="{html.escape(domain)}">\n'
        f'    <mxGraphModel dx="1480" dy="820" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="{width}" pageHeight="{height}">\n'
        f'      <root>\n      {body}\n      </root>\n'
        '    </mxGraphModel>\n'
        '  </diagram>\n'
        '</mxfile>\n'
    )
