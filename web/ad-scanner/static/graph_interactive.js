(function () {
  if (!window.vis || !window.vis.Network) {
    console.warn("[adScan] vis-network не найден для подключения инспектора");
    return;
  }

  let activeNet = null;
  let origNodes = new Map();
  let origEdges = new Map();
  let isHighlighted = false;

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function snapshotOriginals(net) {
    origNodes = new Map();
    origEdges = new Map();
    const nDS = net.body.data.nodes;
    const eDS = net.body.data.edges;
    nDS.forEach((n) => {
      origNodes.set(n.id, {
        id: n.id,
        color: n.color,
        font: n.font,
        borderWidth: n.borderWidth,
        opacity: n.opacity ?? 1,
      });
    });
    eDS.forEach((e) => {
      origEdges.set(e.id, {
        id: e.id,
        color: e.color,
        width: e.width,
        font: e.font,
      });
    });
    isHighlighted = false;
  }

  function resetHighlight() {
    if (!activeNet || !isHighlighted) return;
    const nDS = activeNet.body.data.nodes;
    const eDS = activeNet.body.data.edges;
    nDS.update(Array.from(origNodes.values()));
    eDS.update(Array.from(origEdges.values()));
    isHighlighted = false;
    setBanner("Подсветка сброшена. Кликните по узлу на графе или по строке в таблице ниже.");
  }

  function ensureInspectorUI(container) {
    let box = document.getElementById("adscan-node-inspector");
    if (box) return box;

    box = document.createElement("div");
    box.id = "adscan-node-inspector";
    box.style.cssText =
      "margin:10px 0 16px;padding:12px 14px;border-radius:8px;border:1px solid #334155;" +
      "background:#0f172a;color:#e2e8f0;font-size:13px;line-height:1.45;";
    box.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:6px;">
        <span style="font-weight:700;color:#38bdf8;">Инспектор узла &amp; Подсветка путей</span>
        <div style="display:flex;gap:8px;">
          <button type="button" id="adscan-reset-hl" style="padding:4px 10px;border-radius:5px;border:1px solid #475569;background:#1e293b;color:#e2e8f0;cursor:pointer;font-size:12px;">Сбросить подсветку</button>
          <button type="button" id="adscan-fit-all" style="padding:4px 10px;border-radius:5px;border:1px solid #475569;background:#1e293b;color:#e2e8f0;cursor:pointer;font-size:12px;">Показать весь граф</button>
        </div>
      </div>
      <div id="adscan-inspector-body" style="color:#94a3b8;">
        Кликните по любому узлу на графе или по строке в таблицах (Пути атаки, Choke Points, Blast Radius), чтобы подсветить цепочку.
      </div>
    `;
    container.insertAdjacentElement("afterend", box);

    document.getElementById("adscan-reset-hl").addEventListener("click", resetHighlight);
    document.getElementById("adscan-fit-all").addEventListener("click", () => {
      if (activeNet) activeNet.fit({ animation: { duration: 400 } });
    });

    // Подсветка курсора на кликабельных строках таблиц
    if (!document.getElementById("adscan-interactive-style")) {
      const st = document.createElement("style");
      st.id = "adscan-interactive-style";
      st.textContent =
        "#neo4j-graph-panel tbody tr { cursor: pointer; transition: background 0.15s; }" +
        "#neo4j-graph-panel tbody tr:hover { background: rgba(56, 189, 248, 0.12); }";
      document.head.appendChild(st);
    }

    return box;
  }

  function setBanner(htmlContent) {
    const body = document.getElementById("adscan-inspector-body");
    if (body) body.innerHTML = htmlContent;
  }

  function highlightSubset(focusNodeIds, focusEdgeIds, primaryIds, bannerHtml) {
    if (!activeNet) return;
    const nDS = activeNet.body.data.nodes;
    const eDS = activeNet.body.data.edges;
    const nodeSet = new Set(focusNodeIds);
    const edgeSet = new Set(focusEdgeIds);
    const primSet = new Set(primaryIds || []);

    const nodeUpdates = [];
    nDS.forEach((n) => {
      const orig = origNodes.get(n.id) || {};
      if (nodeSet.has(n.id)) {
        const isPrimary = primSet.has(n.id);
        nodeUpdates.push({
          id: n.id,
          opacity: 1,
          borderWidth: isPrimary ? 4 : 3,
          color: isPrimary
            ? { background: "#dc2626", border: "#fbbf24" }
            : { background: "#1d4ed8", border: "#38bdf8" },
          font: { color: "#ffffff", size: 13 },
        });
      } else {
        nodeUpdates.push({
          id: n.id,
          opacity: 0.18,
          borderWidth: 1,
          color: { background: "#1e293b", border: "#334155" },
          font: { color: "rgba(148,163,184,0.28)" },
        });
      }
    });

    const edgeUpdates = [];
    eDS.forEach((e) => {
      if (edgeSet.has(e.id)) {
        edgeUpdates.push({
          id: e.id,
          width: 3.5,
          color: { color: "#ef4444", highlight: "#f87171" },
          font: { color: "#fca5a5", size: 11, strokeWidth: 2, strokeColor: "#0f172a" },
        });
      } else {
        edgeUpdates.push({
          id: e.id,
          width: 1,
          color: { color: "rgba(100,116,139,0.14)" },
          font: { color: "rgba(148,163,184,0.12)" },
        });
      }
    });

    nDS.update(nodeUpdates);
    eDS.update(edgeUpdates);
    isHighlighted = true;
    if (bannerHtml) setBanner(bannerHtml);

    if (focusNodeIds.length > 0) {
      activeNet.fit({ nodes: focusNodeIds, animation: { duration: 450 } });
    }
  }

  function getLabelToIdMap() {
    const map = new Map();
    if (!activeNet) return map;
    activeNet.body.data.nodes.forEach((n) => {
      const cleanLabel = String(n.label || n.id).split("\n")[0].trim();
      map.set(cleanLabel.toLowerCase(), n.id);
      map.set(String(n.id).toLowerCase(), n.id);
    });
    return map;
  }

  function inspectNode(nodeId) {
    if (!activeNet) return;
    const nDS = activeNet.body.data.nodes;
    const eDS = activeNet.body.data.edges;
    const node = nDS.get(nodeId);
    if (!node) return;

    const incoming = [];
    const outgoing = [];
    const neighborIds = [nodeId];
    const relEdgeIds = [];

    eDS.forEach((e) => {
      if (e.from === nodeId) {
        const target = nDS.get(e.to);
        outgoing.push(`${esc(e.label || "EDGE")} &rarr; <b>${esc(target ? target.label : e.to)}</b>`);
        neighborIds.push(e.to);
        relEdgeIds.push(e.id);
      } else if (e.to === nodeId) {
        const src = nDS.get(e.from);
        incoming.push(`<b>${esc(src ? src.label : e.from)}</b> &rarr; ${esc(e.label || "EDGE")}`);
        neighborIds.push(e.from);
        relEdgeIds.push(e.id);
      }
    });

    const titleText = esc(node.title || "");
    const html = `
      <div style="margin-bottom:6px;">
        <span style="font-size:14px;font-weight:700;color:#f8fafc;">${esc(node.label || node.id)}</span>
        <span style="margin-left:8px;font-size:11px;color:#94a3b8;font-family:monospace;">ID: ${esc(node.id)}</span>
        ${titleText ? `<div style="font-size:12px;color:#cbd5e1;margin-top:2px;">${titleText}</div>` : ""}
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;">
        <div>
          <div style="color:#94a3b8;font-size:11px;text-transform:uppercase;margin-bottom:3px;">Исходящие связи (${outgoing.length})</div>
          <div style="font-size:12px;">${outgoing.length ? outgoing.slice(0, 8).join("<br>") : "<span style='color:#64748b;'>Нет</span>"}</div>
        </div>
        <div>
          <div style="color:#94a3b8;font-size:11px;text-transform:uppercase;margin-bottom:3px;">Входящие связи (${incoming.length})</div>
          <div style="font-size:12px;">${incoming.length ? incoming.slice(0, 8).join("<br>") : "<span style='color:#64748b;'>Нет</span>"}</div>
        </div>
      </div>
    `;
    highlightSubset(neighborIds, relEdgeIds, [nodeId], html);
  }

  function highlightBlastFromNode(nodeName) {
    if (!activeNet) return;
    const map = getLabelToIdMap();
    const startId = map.get(nodeName.toLowerCase());
    if (!startId) return;

    const eDS = activeNet.body.data.edges;
    const adj = new Map();
    eDS.forEach((e) => {
      if (!adj.has(e.from)) adj.set(e.from, []);
      adj.get(e.from).push(e);
    });

    const visited = new Set([startId]);
    const edgeIds = [];
    const queue = [startId];
    while (queue.length > 0) {
      const curr = queue.shift();
      for (const edge of adj.get(curr) || []) {
        edgeIds.push(edge.id);
        if (!visited.has(edge.to)) {
          visited.add(edge.to);
          queue.push(edge.to);
        }
      }
    }

    highlightSubset(
      Array.from(visited),
      edgeIds,
      [startId],
      `<b>Blast Radius для «${esc(nodeName)}»</b>: достижимо узлов — <b>${visited.size - 1}</b>, задействовано связей — <b>${edgeIds.length}</b>.`
    );
  }

  function highlightChainByLabels(labels, titlePrefix) {
    if (!activeNet || labels.length < 2) return false;
    const map = getLabelToIdMap();
    const ids = labels.map((l) => map.get(l.toLowerCase())).filter(Boolean);
    if (ids.length < 2) return false;

    const eDS = activeNet.body.data.edges;
    const edgeIds = [];
    for (let i = 0; i < ids.length - 1; i++) {
      const u = ids[i];
      const v = ids[i + 1];
      eDS.forEach((e) => {
        if (e.from === u && e.to === v) edgeIds.push(e.id);
      });
    }

    highlightSubset(
      ids,
      edgeIds,
      [ids[0], ids[ids.length - 1]],
      `<b>${esc(titlePrefix)}:</b> ${labels.map(esc).join(" &rarr; ")}`
    );
    return true;
  }

  function attachTableDelegation() {
    const panel = document.getElementById("neo4j-graph-panel");
    if (!panel || panel.dataset.interactiveBound === "1") return;
    panel.dataset.interactiveBound = "1";

    panel.addEventListener("click", (ev) => {
      if (ev.target.closest("button, a, select, input")) return;
      const tr = ev.target.closest("tbody tr");
      if (!tr || !activeNet) return;

      const tbody = tr.parentElement;
      const cells = Array.from(tr.querySelectorAll("td")).map((td) => td.textContent.trim());
      if (cells.length < 2) return;

      // 1. Таблица Blast Radius
      if (tbody && tbody.id === "graph-blast-body") {
        highlightBlastFromNode(cells[0]);
        return;
      }

      // 2. Строка Choke Point (если есть кнопка .whatif-edge-btn)
      const edgeBtn = tr.querySelector(".whatif-edge-btn");
      if (edgeBtn) {
        highlightChainByLabels(
          [edgeBtn.dataset.from, edgeBtn.dataset.to],
          `Choke Point (${edgeBtn.dataset.rel})`
        );
        return;
      }

      // 3. Таблица путей атаки: ищем ячейку со стрелками -> или →
      const chainCell = cells.find((c) => c.includes("→") || c.includes("->"));
      if (chainCell) {
        const parts = chainCell
          .split(/→|->/)
          .map((s) => s.replace(/\[[^\]]+\]/g, "").trim())
          .filter(Boolean);
        // Также проверяем источник/цель из первых колонок на случай короткого формата
        if (!highlightChainByLabels(parts, "Путь атаки")) {
          highlightChainByLabels([cells[0], cells[1]], "Путь атаки");
        }
      }
    });
  }

  // Перехватываем создание vis.Network, чтобы автоматически подключаться после каждого скана
  const OriginalNetwork = window.vis.Network;
  window.vis.Network = function (container, data, options) {
    const net = new OriginalNetwork(container, data, options);
    activeNet = net;
    snapshotOriginals(net);
    ensureInspectorUI(container);
    attachTableDelegation();

    net.on("click", (params) => {
      if (params.nodes && params.nodes.length > 0) {
        inspectNode(params.nodes[0]);
      } else {
        resetHighlight();
      }
    });

    return net;
  };
  window.vis.Network.prototype = OriginalNetwork.prototype;
})();
