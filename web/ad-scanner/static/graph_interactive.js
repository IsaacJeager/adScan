(function () {
  if (!window.vis || !window.vis.Network) {
    console.warn("[adScan] vis-network не найден для подключения инспектора");
    return;
  }

  let activeNet = null;
  let origNodes = new Map();
  let origEdges = new Map();
  let isHighlighted = false;
  let fullChainMode = true;
  let lastSelectedNodeId = null;

  const GROUP_WORDS = /(admins|operators|controllers|users|guests|computers|group|access|owners)/i;
  const GROUP_RIDS = /-(512|513|514|515|516|518|519|520|544|548|551|553|571|572)$/;

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function isTierZeroNode(node) {
    if (!node) return false;
    if (node._raw && node._raw.high_value) return true;
    const orig = origNodes.get(node.id);
    if (orig && orig._raw && orig._raw.high_value) return true;
    if (/tier zero:\s*да/i.test(String(node.title || ""))) return true;
    const colorObj = (orig && orig.color) || node.color;
    const bg = colorObj && (typeof colorObj === "string" ? colorObj : colorObj.background);
    return bg === "#ef4444" || bg === "#dc2626" || bg === "#b91c1c";
  }

  function inferKind(node) {
    const id = String(node.id || "");
    const label = String(node.label || "");
    const labels = (node._raw && Array.isArray(node._raw.labels)) ? node._raw.labels : [];
    if (id.startsWith("entrypoint:") || id === "unauth_net" || label.startsWith("[Unauthenticated")) return "Entrypoint";
    if (id.startsWith("adcs_template:")) return "ADCS";
    if (labels.includes("ADDomain")) return "Domain";
    if (labels.includes("ADComputer") || label.endsWith("$") || (label.includes(".") && !label.startsWith("["))) return "Computer";
    if (labels.includes("ADGroup") || id.startsWith("S-1-5-32-") || GROUP_RIDS.test(id) || GROUP_WORDS.test(label)) return "Group";
    return "User";
  }

  function applyLegendColors(net) {
    const nDS = net.body.data.nodes;
    const updates = [];
    nDS.forEach((n) => {
      if (isTierZeroNode(n) || String(n.id || "").startsWith("entrypoint:") || String(n.id || "") === "unauth_net") return;
      const kind = inferKind(n);
      if (kind === "Group") {
        updates.push({
          id: n.id,
          color: {
            background: "#9333ea",
            border: "#c084fc",
            highlight: { background: "#a855f7", border: "#f3e8ff" },
          },
        });
      } else if (kind === "Computer") {
        updates.push({
          id: n.id,
          color: {
            background: "#0891b2",
            border: "#22d3ee",
            highlight: { background: "#06b6d4", border: "#cffafe" },
          },
        });
      } else if (kind === "ADCS") {
        updates.push({
          id: n.id,
          shape: "square",
          size: 14,
          borderWidth: 2,
          font: { color: "#f9a8d4", size: 11 },
          color: {
            background: "#db2777",
            border: "#f9a8d4",
            highlight: { background: "#ec4899", border: "#fdf2f8" },
          },
        });
      }
    });
    if (updates.length) nDS.update(updates);
  }

  function snapshotOriginals(net) {
    origNodes = new Map();
    origEdges = new Map();
    net.body.data.nodes.forEach((n) => {
      origNodes.set(n.id, {
        id: n.id,
        color: n.color,
        font: n.font,
        borderWidth: n.borderWidth,
        opacity: n.opacity ?? 1,
      });
    });
    net.body.data.edges.forEach((e) => {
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
    activeNet.body.data.nodes.update(Array.from(origNodes.values()));
    activeNet.body.data.edges.update(Array.from(origEdges.values()));
    activeNet.unselectAll();
    isHighlighted = false;
    lastSelectedNodeId = null;
    setBanner("Подсветка сброшена. Кликните по узлу на графе или по строке в таблице ниже.");
  }

  function updateModeButton() {
    const btn = document.getElementById("adscan-toggle-mode");
    if (!btn) return;
    btn.textContent = fullChainMode ? "Режим: Полная цепочка (BFS)" : "Режим: Только 1 хоп";
    btn.style.background = fullChainMode ? "#0369a1" : "#334155";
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
        <span style="font-weight:700;color:#38bdf8;">Инспектор узла &amp; Подсветка полных путей</span>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button type="button" id="adscan-toggle-mode" style="padding:4px 10px;border-radius:5px;border:1px solid #38bdf8;background:#0369a1;color:#fff;cursor:pointer;font-size:12px;font-weight:600;">Режим: Полная цепочка (BFS)</button>
          <button type="button" id="adscan-reset-hl" style="padding:4px 10px;border-radius:5px;border:1px solid #475569;background:#1e293b;color:#e2e8f0;cursor:pointer;font-size:12px;">Сбросить подсветку</button>
          <button type="button" id="adscan-fit-all" style="padding:4px 10px;border-radius:5px;border:1px solid #475569;background:#1e293b;color:#e2e8f0;cursor:pointer;font-size:12px;">Показать весь граф</button>
        </div>
      </div>
      <div id="adscan-inspector-body" style="color:#94a3b8;">
        Кликните по любому узлу на графе — система автоматически проследит и подсветит всю достижимую цепочку вперёд (Хоп 1 &rarr; Хоп 2 &rarr; ...).
      </div>
    `;
    container.insertAdjacentElement("afterend", box);

    // Скрываем старую дублирующую строку "Узел: ... | Типы: ADObject", если она идёт сразу ниже
    const nextEl = box.nextElementSibling;
    if (nextEl && (nextEl.id === "graph-node-info" || /Узел:|Кликните по узлу/i.test(nextEl.textContent || ""))) {
      nextEl.style.display = "none";
    }

    document.getElementById("adscan-toggle-mode").addEventListener("click", () => {
      fullChainMode = !fullChainMode;
      updateModeButton();
      if (lastSelectedNodeId) inspectNode(lastSelectedNodeId);
    });
    document.getElementById("adscan-reset-hl").addEventListener("click", resetHighlight);
    document.getElementById("adscan-fit-all").addEventListener("click", () => {
      if (activeNet) activeNet.fit({ animation: { duration: 400 } });
    });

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
      if (nodeSet.has(n.id)) {
        const isPrimary = primSet.has(n.id);
        const isTZ = isTierZeroNode(n);
        const pal = isPrimary
          ? { background: "#dc2626", border: "#fbbf24", highlight: { background: "#dc2626", border: "#fbbf24" } }
          : isTZ
          ? { background: "#b91c1c", border: "#f87171", highlight: { background: "#b91c1c", border: "#fca5a5" } }
          : { background: "#1d4ed8", border: "#38bdf8", highlight: { background: "#2563eb", border: "#7dd3fc" } };
        nodeUpdates.push({
          id: n.id,
          opacity: 1,
          borderWidth: isPrimary || isTZ ? 4 : 3,
          color: pal,
          font: { color: "#ffffff", size: 13 },
        });
      } else {
        nodeUpdates.push({
          id: n.id,
          opacity: 0.16,
          borderWidth: 1,
          color: { background: "#1e293b", border: "#334155", highlight: { background: "#1e293b", border: "#334155" } },
          font: { color: "rgba(148,163,184,0.25)" },
        });
      }
    });

    const edgeUpdates = [];
    eDS.forEach((e) => {
      if (edgeSet.has(e.id)) {
        const isMembership = String(e.label || "").toUpperCase() === "MEMBER_OF";
        edgeUpdates.push({
          id: e.id,
          width: isMembership ? 2.6 : 3.8,
          color: isMembership
            ? { color: "#38bdf8", highlight: "#7dd3fc" }
            : { color: "#ef4444", highlight: "#f87171" },
          font: {
            color: isMembership ? "#bae6fd" : "#fca5a5",
            size: 11,
            strokeWidth: 2,
            strokeColor: "#0f172a",
          },
        });
      } else {
        edgeUpdates.push({
          id: e.id,
          width: 1,
          color: { color: "rgba(100,116,139,0.12)" },
          font: { color: "rgba(148,163,184,0.10)" },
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
    lastSelectedNodeId = nodeId;
    const nDS = activeNet.body.data.nodes;
    const eDS = activeNet.body.data.edges;
    const startNode = nDS.get(nodeId);
    if (!startNode) return;

    const adj = new Map();
    const incoming = [];
    eDS.forEach((e) => {
      if (!adj.has(e.from)) adj.set(e.from, []);
      adj.get(e.from).push(e);
      if (e.to === nodeId) {
        const src = nDS.get(e.from);
        incoming.push(`<b>${esc(src ? src.label : e.from)}</b> &mdash;[${esc(e.label || "EDGE")}]&rarr;`);
      }
    });

    const maxDepth = fullChainMode ? 8 : 1;
    const visitedDepth = new Map([[nodeId, 0]]);
    const queue = [nodeId];
    const chainEdgeIds = new Set();
    const hopSteps = new Map();
    const tierZeroReached = [];

    while (queue.length > 0) {
      const curr = queue.shift();
      const depth = visitedDepth.get(curr);
      if (depth >= maxDepth) continue;

      const currNode = nDS.get(curr);
      for (const edge of adj.get(curr) || []) {
        const nextId = edge.to;
        const nextNode = nDS.get(nextId);
        if (!nextNode) continue;

        const nextHop = depth + 1;
        chainEdgeIds.add(edge.id);

        const isAttack = String(edge.label || "").toUpperCase() !== "MEMBER_OF";
        const relColor = isAttack ? "#f87171" : "#38bdf8";
        const stepStr =
          `<b>${esc(currNode ? currNode.label : curr)}</b> ` +
          `<span style="color:${relColor};font-weight:700;">—[${esc(edge.label || "EDGE")}]→</span> ` +
          `<b>${esc(nextNode.label || nextId)}</b>`;

        if (!hopSteps.has(nextHop)) hopSteps.set(nextHop, []);
        if (!hopSteps.get(nextHop).includes(stepStr)) {
          hopSteps.get(nextHop).push(stepStr);
        }

        if (!visitedDepth.has(nextId)) {
          visitedDepth.set(nextId, nextHop);
          if (isTierZeroNode(nextNode)) {
            tierZeroReached.push(nextNode.label || nextId);
          }
          queue.push(nextId);
        }
      }
    }

    if (!fullChainMode) {
      eDS.forEach((e) => {
        if (e.to === nodeId) {
          chainEdgeIds.add(e.id);
          visitedDepth.set(e.from, -1);
        }
      });
    }

    const focusNodeIds = Array.from(visitedDepth.keys());
    const hopsHtml = Array.from(hopSteps.entries())
      .sort((a, b) => a[0] - b[0])
      .map(
        ([hop, steps]) =>
          `<div style="margin-top:4px;"><span style="color:#fbbf24;font-weight:700;">Хоп ${hop}:</span> ${steps.slice(0, 8).join(" &nbsp;|&nbsp; ")}${steps.length > 8 ? ` <i>(+${steps.length - 8})</i>` : ""}</div>`
      )
      .join("");

    const reachableCount = Array.from(visitedDepth.values()).filter((d) => d > 0).length;
    const startIsTZ = isTierZeroNode(startNode);
    const kindLabel = inferKind(startNode);
    const tzBadge = tierZeroReached.length
      ? `<span style="margin-left:8px;padding:2px 6px;border-radius:4px;background:#7f1d1d;color:#fecaca;font-size:11px;font-weight:700;">Достижимо Tier Zero (${tierZeroReached.length}): ${esc(tierZeroReached.slice(0, 4).join(", "))}${tierZeroReached.length > 4 ? "…" : ""}</span>`
      : startIsTZ
      ? `<span style="margin-left:8px;padding:2px 6px;border-radius:4px;background:#7f1d1d;color:#fecaca;font-size:11px;font-weight:700;">Объект Tier Zero</span>`
      : `<span style="margin-left:8px;padding:2px 6px;border-radius:4px;background:#1e293b;color:#94a3b8;font-size:11px;">Tier Zero не достижим из этой цепочки</span>`;

    const html = `
      <div style="margin-bottom:6px;">
        <span style="font-size:14px;font-weight:700;color:#f8fafc;">${esc(startNode.label || startNode.id)}</span>
        <span style="margin-left:6px;padding:1px 6px;border-radius:4px;background:#1e293b;color:#38bdf8;font-size:11px;">${esc(kindLabel)}</span>
        <span style="margin-left:8px;font-size:11px;color:#94a3b8;font-family:monospace;">ID: ${esc(startNode.id)}</span>
        ${tzBadge}
      </div>
      <div style="font-size:12px;color:#cbd5e1;margin-bottom:6px;">
        Достижимо узлов вперёд: <b>${reachableCount}</b> · Переходов в цепочке: <b>${chainEdgeIds.size}</b>
      </div>
      ${hopsHtml || '<div style="font-size:12px;color:#64748b;">Исходящих переходов из этого узла нет.</div>'}
      ${incoming.length ? `<div style="margin-top:8px;padding-top:6px;border-top:1px solid #1e293b;font-size:11px;color:#94a3b8;">Входящие связи (${incoming.length}): ${incoming.slice(0, 6).join(" &nbsp;|&nbsp; ")}</div>` : ""}
    `;

    highlightSubset(focusNodeIds, Array.from(chainEdgeIds), [nodeId], html);
  }

  function highlightBlastFromNode(nodeName) {
    const map = getLabelToIdMap();
    const startId = map.get(nodeName.toLowerCase());
    if (!startId) return;
    fullChainMode = true;
    updateModeButton();
    inspectNode(startId);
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

      if (tbody && tbody.id === "graph-blast-body") {
        highlightBlastFromNode(cells[0]);
        return;
      }

      const edgeBtn = tr.querySelector(".whatif-edge-btn");
      if (edgeBtn) {
        highlightChainByLabels(
          [edgeBtn.dataset.from, edgeBtn.dataset.to],
          `Choke Point (${edgeBtn.dataset.rel})`
        );
        return;
      }

      const chainCell = cells.find((c) => c.includes("→") || c.includes("->"));
      if (chainCell) {
        const parts = chainCell
          .split(/→|->/)
          .map((s) => s.replace(/\[[^\]]+\]/g, "").trim())
          .filter(Boolean);
        if (!highlightChainByLabels(parts, "Путь атаки")) {
          highlightChainByLabels([cells[0], cells[1]], "Путь атаки");
        }
      }
    });
  }

  const OriginalNetwork = window.vis.Network;
  window.vis.Network = function (container, data, options) {
    const net = new OriginalNetwork(container, data, options);
    activeNet = net;
    applyLegendColors(net);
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
