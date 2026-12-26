from __future__ import annotations

import html
from typing import Any, Dict, List, Set, Tuple

RISK_RELATIONS = {
    "GENERIC_ALL",
    "WRITEDACL",
    "WRITE_OWNER",
    "OWNS",
    "DCSYNC",
    "CAN_ASREP_ROAST",
    "CAN_KERBEROAST",
    "UNCONSTRAINED_DELEGATION",
    "ALLOWED_TO_DELEGATION",
    "ALLOWED_TO_DELEGATE",
    "CAN_RDP",
}

CRITICAL_RED = {"GENERIC_ALL", "WRITEDACL", "WRITE_OWNER", "OWNS", "DCSYNC"}
ATTACK_ORANGE = {"CAN_ASREP_ROAST", "CAN_KERBEROAST", "UNCONSTRAINED_DELEGATION", "ALLOWED_TO_DELEGATE"}


def _node_kind(node: Dict[str, Any]) -> str:
    labels = set(node.get("labels") or [])
    nid = str(node.get("id", ""))
    if nid.startswith("entrypoint:"):
        return "Entrypoint"
    if "ADDomain" in labels:
        return "Domain"
    if "ADComputer" in labels:
        return "Computer"
    if "ADGroup" in labels:
        return "Group"
    return "User"


def _select_relevant_subgraph(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    include_all: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str]:
    domain_name = "diplom.local"
    for n in nodes:
        if _node_kind(n) == "Domain":
            domain_name = str(n.get("label") or domain_name)
            break

    if include_all:
        kept_nodes = [n for n in nodes if _node_kind(n) != "Domain"]
        kept_ids = {n["id"] for n in kept_nodes}
        kept_edges = [e for e in edges if e["from_id"] in kept_ids and e["to_id"] in kept_ids]
        return kept_nodes, kept_edges, domain_name

    # Оставляем: все компьютеры, ключевые Tier Zero, и всех участников рисковых связей
    keep_ids: Set[str] = set()
    for n in nodes:
        kind = _node_kind(n)
        if kind == "Domain":
            continue
        if kind in ("Computer", "Entrypoint") or n.get("high_value"):
            keep_ids.add(n["id"])

    for e in edges:
        if e.get("relation") != "MEMBER_OF":
            keep_ids.add(e["from_id"])
            keep_ids.add(e["to_id"])

    # Убираем сам корневой Domain из вершин (он рисуется как треугольник-пирамида)
    domain_ids = {n["id"] for n in nodes if _node_kind(n) == "Domain"}
    keep_ids -= domain_ids

    # Ограничиваем число отображаемых узлов для чистоты схемы
    kept_nodes = [n for n in nodes if n["id"] in keep_ids][:28]
    kept_id_set = {n["id"] for n in kept_nodes}
    kept_edges = [
        e for e in edges
        if e["from_id"] in kept_id_set and e["to_id"] in kept_id_set
    ]
    return kept_nodes, kept_edges, domain_name


def _compute_layout(nodes: List[Dict[str, Any]]) -> Tuple[Dict[str, Tuple[int, int, str]], int, int]:
    """
    Раскладывает объекты в стиле GOAD:
    - Компьютеры / DC внутри центральной пирамиды домена
    - Пользователи и Entrypoints слева
    - Группы и Tier Zero группы справа
    """
    left_nodes = [n for n in nodes if _node_kind(n) in ("Entrypoint", "User")]
    center_nodes = [n for n in nodes if _node_kind(n) == "Computer"]
    right_nodes = [n for n in nodes if _node_kind(n) == "Group"]

    # Сортируем: Tier Zero выше
    left_nodes.sort(key=lambda n: (0 if _node_kind(n) == "Entrypoint" else 1, 0 if n.get("high_value") else 1, n["label"]))
    center_nodes.sort(key=lambda n: (0 if n.get("high_value") else 1, n["label"]))
    right_nodes.sort(key=lambda n: (0 if n.get("high_value") else 1, n["label"]))

    max_rows = max(len(left_nodes), len(center_nodes), len(right_nodes), 4)
    width = 1360
    height = max(780, 220 + max_rows * 95)

    coords: Dict[str, Tuple[int, int, str]] = {}

    def place_column(items: List[Dict[str, Any]], x: int, top: int, bottom: int):
        if not items:
            return
        step = (bottom - top) / max(len(items), 1)
        for idx, n in enumerate(items):
            y = int(top + step * idx + step / 2)
            coords[n["id"]] = (x, y, _node_kind(n))

    place_column(left_nodes, 210, 140, height - 120)
    place_column(center_nodes, 680, 250, height - 170)
    place_column(right_nodes, 1130, 140, height - 120)

    return coords, width, height


def _edge_style(rel: str) -> Tuple[str, str, str]:
    """Возвращает (цвет, dasharray, marker_id)."""
    if rel in CRITICAL_RED:
        return "#dc2626", "", "arrow-red"
    if rel in ATTACK_ORANGE:
        return "#ea580c", "6,4", "arrow-orange"
    return "#2563eb", "", "arrow-blue"


def _svg_icon(kind: str, x: int, y: int, high_value: bool) -> str:
    sw = "3" if high_value else "2"
    if kind == "Computer":
        fill = "#dbeafe" if not high_value else "#fee2e2"
        stroke = "#1d4ed8" if not high_value else "#b91c1c"
        border_stroke = "#f59e0b" if high_value else stroke
        return (
            f'<g transform="translate({x - 24},{y - 26})">'
            f'<rect x="4" y="2" width="40" height="48" rx="4" fill="{fill}" stroke="{border_stroke}" stroke-width="{sw}"/>'
            f'<line x1="12" y1="14" x2="36" y2="14" stroke="{stroke}" stroke-width="2"/>'
            f'<line x1="12" y1="22" x2="36" y2="22" stroke="{stroke}" stroke-width="2"/>'
            f'<circle cx="33" cy="39" r="4" fill="{stroke}"/>'
            f'</g>'
        )
    if kind == "Group":
        stroke = "#b91c1c" if high_value else "#475569"
        fill = "#fee2e2" if high_value else "#f1f5f9"
        return (
            f'<g transform="translate({x - 24},{y - 22})">'
            f'<circle cx="16" cy="12" r="7" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
            f'<path d="M5,34 C5,24 27,24 27,34 Z" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
            f'<circle cx="32" cy="14" r="6" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
            f'<path d="M23,34 C23,26 42,26 42,34 Z" fill="{fill}" stroke="{stroke}" stroke-width="2"/>'
            f'</g>'
        )
    if kind == "Entrypoint":
        return (
            f'<g transform="translate({x - 22},{y - 22})">'
            f'<polygon points="22,3 42,38 2,38" fill="#ffedd5" stroke="#ea580c" stroke-width="2.5"/>'
            f'<text x="22" y="31" text-anchor="middle" font-size="16" font-weight="700" fill="#c2410c">!</text>'
            f'</g>'
        )
    # User
    stroke = "#b91c1c" if high_value else "#1e293b"
    border_stroke = "#f59e0b" if high_value else stroke
    fill = "#fee2e2" if high_value else "#ffffff"
    return (
        f'<g transform="translate({x - 20},{y - 22})">'
        f'<circle cx="20" cy="12" r="8" fill="{fill}" stroke="{border_stroke}" stroke-width="{sw}"/>'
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

    tri_top = 105
    tri_bot = height - 95
    tri_left = 430
    tri_right = 930
    tri_mid = 680

    svg_parts: List[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" style="background:#ffffff;font-family:system-ui,-apple-system,sans-serif;">',
        "<defs>",
        '<marker id="arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#dc2626"/></marker>',
        '<marker id="arrow-orange" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#ea580c"/></marker>',
        '<marker id="arrow-blue" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#2563eb"/></marker>',
        "</defs>",
        # Внешняя пунктирная рамка стенда (как GOAD)
        f'<rect x="24" y="24" width="{width - 48}" height="{height - 48}" rx="34" fill="#ffffff" stroke="#3b82f6" stroke-width="2.5" stroke-dasharray="10,7"/>',
        f'<text x="54" y="54" font-size="16" font-weight="700" fill="#1e40af">adScan Active Directory Topology — {html.escape(domain)}</text>',
        # Пунктирная зона Attack Surface (слева)
        f'<rect x="55" y="95" width="315" height="{height - 175}" rx="24" fill="#fff7ed" fill-opacity="0.45" stroke="#f97316" stroke-width="2" stroke-dasharray="8,5"/>',
        '<text x="212" y="122" text-anchor="middle" font-size="13" font-weight="700" fill="#c2410c">Users &amp; Entrypoints</text>',
        # Пунктирная зона Tier Zero / Groups (справа)
        f'<rect x="975" y="95" width="320" height="{height - 175}" rx="24" fill="#f0fdf4" fill-opacity="0.5" stroke="#16a34a" stroke-width="2" stroke-dasharray="8,5"/>',
        '<text x="1135" y="122" text-anchor="middle" font-size="13" font-weight="700" fill="#15803d">Domain Groups &amp; Tier Zero</text>',
        # Центральный треугольник домена (AD Domain Pyramid)
        f'<polygon points="{tri_mid},{tri_top} {tri_left},{tri_bot} {tri_right},{tri_bot}" fill="#f8fafc" stroke="#334155" stroke-width="2"/>',
        f'<text x="{tri_mid}" y="{tri_bot + 26}" text-anchor="middle" font-size="15" font-weight="700" fill="#0f172a">{html.escape(domain)}</text>',
    ]

    # Рёбра
    for e in kept_edges:
        src = coords.get(e["from_id"])
        dst = coords.get(e["to_id"])
        if not src or not dst:
            continue
        x1, y1, _ = src
        x2, y2, _ = dst
        # Смещение от центра иконок
        dx, dy = x2 - x1, y2 - y1
        dist = max((dx * dx + dy * dy) ** 0.5, 1.0)
        sx, sy = x1 + dx / dist * 28, y1 + dy / dist * 28
        ex, ey = x2 - dx / dist * 32, y2 - dy / dist * 32

        color, dash, marker = _edge_style(str(e.get("relation", "")))
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        svg_parts.append(
            f'<line x1="{sx:.1f}" y1="{sy:.1f}" x2="{ex:.1f}" y2="{ey:.1f}" '
            f'stroke="{color}" stroke-width="1.8"{dash_attr} marker-end="url(#{marker})"/>'
        )
        mx, my = (sx + ex) / 2, (sy + ey) / 2 - 5
        rel_txt = html.escape(str(e.get("relation", "")))
        svg_parts.append(
            f'<rect x="{mx - len(rel_txt) * 3.1 - 4:.1f}" y="{my - 10:.1f}" '
            f'width="{len(rel_txt) * 6.2 + 8:.1f}" height="14" rx="3" fill="#ffffff" fill-opacity="0.88"/>'
            f'<text x="{mx:.1f}" y="{my:.1f}" text-anchor="middle" font-size="10" font-weight="600" fill="{color}">{rel_txt}</text>'
        )

    # Узлы
    for nid, (x, y, kind) in coords.items():
        n = nodes_by_id[nid]
        hv = bool(n.get("high_value"))
        svg_parts.append(_svg_icon(kind, x, y, hv))
        label = html.escape(str(n.get("label", nid)))
        svg_parts.append(
            f'<text x="{x}" y="{y + 34}" text-anchor="middle" font-size="12" font-weight="600" fill="#0f172a">{label}</text>'
        )
        sub_tags = []
        if hv:
            sub_tags.append("Tier Zero")
        if n.get("has_spn"):
            sub_tags.append("SPN")
        if sub_tags:
            svg_parts.append(
                f'<text x="{x}" y="{y + 48}" text-anchor="middle" font-size="10" font-weight="700" fill="#dc2626">{html.escape(" · ".join(sub_tags))}</text>'
            )

    # Легенда внизу
    ly = height - 42
    svg_parts.append(
        f'<g font-size="11" fill="#334155">'
        f'<line x1="56" y1="{ly}" x2="84" y2="{ly}" stroke="#dc2626" stroke-width="2" marker-end="url(#arrow-red)"/>'
        f'<text x="92" y="{ly + 4}">ACL / Admin Escalation (GenericAll, WriteDacl, DCSync)</text>'
        f'<line x1="415" y1="{ly}" x2="443" y2="{ly}" stroke="#ea580c" stroke-width="2" stroke-dasharray="6,4" marker-end="url(#arrow-orange)"/>'
        f'<text x="451" y="{ly + 4}">Kerberos / Delegation Risk (AS-REP, Kerberoast)</text>'
        f'<line x1="745" y1="{ly}" x2="773" y2="{ly}" stroke="#2563eb" stroke-width="2" marker-end="url(#arrow-blue)"/>'
        f'<text x="781" y="{ly + 4}">Membership / Access (MEMBER_OF, RDP)</text>'
        f'</g>'
    )
    svg_parts.append("</svg>")
    return "\n".join(svg_parts)


def generate_drawio_xml(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    include_all: bool = False,
) -> str:
    """Генерирует валидный .drawio (diagrams.net) XML-файл с той же GOAD-компоновкой."""
    kept_nodes, kept_edges, domain = _select_relevant_subgraph(nodes, edges, include_all=include_all)
    coords, width, height = _compute_layout(kept_nodes)
    nodes_by_id = {n["id"]: n for n in kept_nodes}

    cells: List[str] = [
        '<mxCell id="0"/>',
        '<mxCell id="1" parent="0"/>',
        # Внешняя рамка
        f'<mxCell id="zone_main" value="adScan Topology ({html.escape(domain)})" style="rounded=1;whiteSpace=wrap;html=1;dashed=1;dashPattern=8 6;strokeColor=#3b82f6;strokeWidth=2;fillColor=none;verticalAlign=top;fontStyle=1;fontColor=#1e40af;" vertex="1" parent="1"><mxGeometry x="20" y="20" width="{width - 40}" height="{height - 40}" as="geometry"/></mxCell>',
        # Треугольник домена
        f'<mxCell id="domain_tri" value="{html.escape(domain)}" style="triangle;whiteSpace=wrap;html=1;direction=north;fillColor=#f8fafc;strokeColor=#334155;strokeWidth=2;verticalAlign=bottom;fontStyle=1;" vertex="1" parent="1"><mxGeometry x="430" y="100" width="500" height="{height - 200}" as="geometry"/></mxCell>',
        # Зона Tier Zero / Groups
        f'<mxCell id="zone_tz" value="Groups &amp; Tier Zero" style="rounded=1;whiteSpace=wrap;html=1;dashed=1;strokeColor=#16a34a;strokeWidth=2;fillColor=#f0fdf4;opacity=50;verticalAlign=top;fontStyle=1;fontColor=#15803d;" vertex="1" parent="1"><mxGeometry x="975" y="95" width="320" height="{height - 175}" as="geometry"/></mxCell>',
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
            label += "&#10;[Tier Zero]"

        if kind == "Computer":
            style = "rounded=1;whiteSpace=wrap;html=1;fillColor=#dbeafe;strokeColor=#1d4ed8;strokeWidth=2;fontStyle=1;"
            if hv:
                style = "rounded=1;whiteSpace=wrap;html=1;fillColor=#fee2e2;strokeColor=#b91c1c;strokeWidth=3;fontStyle=1;"
            w, h = 150, 56
        elif kind == "Group":
            style = "shape=hexagon;perimeter=hexagonPerimeter2;whiteSpace=wrap;html=1;fillColor=#f3e8ff;strokeColor=#7e22ce;strokeWidth=2;"
            if hv:
                style = "shape=hexagon;perimeter=hexagonPerimeter2;whiteSpace=wrap;html=1;fillColor=#fee2e2;strokeColor=#dc2626;strokeWidth=3;fontStyle=1;"
            w, h = 150, 50
        elif kind == "Entrypoint":
            style = "shape=rhombus;whiteSpace=wrap;html=1;fillColor=#ffedd5;strokeColor=#ea580c;strokeWidth=2;fontStyle=1;"
            w, h = 160, 56
        else:
            style = "shape=umlActor;verticalLabelPosition=bottom;verticalAlign=top;html=1;outlineConnect=0;fillColor=#ffffff;strokeColor=#1e293b;"
            if hv:
                style = "shape=umlActor;verticalLabelPosition=bottom;verticalAlign=top;html=1;outlineConnect=0;fillColor=#fee2e2;strokeColor=#dc2626;"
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
            f'<mxCell id="e{cid}" value="{rel}" style="endArrow=classic;html=1;strokeColor={color};strokeWidth=2;{dashed}fontColor={color};fontSize=10;labelBackgroundColor=#ffffff;" edge="1" parent="1" source="{s_id}" target="{t_id}">'
            f'<mxGeometry relative="1" as="geometry"/></mxCell>'
        )
        cid += 1

    body = "\n      ".join(cells)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<mxfile host="adScan" agent="adScan-generator" version="24.0.0">\n'
        f'  <diagram id="adscan-goad" name="{html.escape(domain)}">\n'
        f'    <mxGraphModel dx="1420" dy="820" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="{width}" pageHeight="{height}">\n'
        f'      <root>\n      {body}\n      </root>\n'
        '    </mxGraphModel>\n'
        '  </diagram>\n'
        '</mxfile>\n'
    )
