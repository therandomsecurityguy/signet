import type {
  AdvisoryMatch,
  AdvisoryRecord,
  AgentDetails,
  AgentSummary,
  ArtifactBytesFetch,
  AttestationRecord,
  AttentionCategory,
  AttentionInbox,
  AttentionSeverity,
  DeFactoTermDetails,
  DeFactoVocabularyAnalysis,
  Freshness,
  GovernanceEvent,
  GovernanceEventPage,
  GovernanceLogProof,
  GovernanceLogReplay,
  GovernanceLogState,
  GovernanceTransparencyComparison,
  GraphSubgraph,
  OntologyCurrent,
  OntologyCurrentStatus,
  OntologyDriftChangeCounts,
  OntologyDriftChanges,
  OntologyDriftPackage,
  OntologyDriftReport,
  OntologyPackageDetails,
  OntologyRecertificationImpact,
  OntologyRecertificationImpactDriftReport,
  OntologyRecertificationImpactItem,
  PolicyPackageDetails,
  PolicyPackageGates,
  PolicySimulationResult,
  ProvenanceRecord,
  PublicationGateHints,
  PublishedOntologyImpact,
  PublishedOntologyImpactItem,
  LatestPublishedOntologyImpact,
  RecertificationQueue,
  RegistryArtifactRetention,
  RegistryTask,
  RegistryUsageSignal,
  RevalidationJobSummary,
  SearchMatch,
  SkillVersionOperationInput,
  SkillDetails,
  SkillLifecycleOperationResult,
  SkillSummary,
  SkillVersionDetails,
  TransparencyLogCheckpoint,
  TransparencyLogDetails,
  TransparencyLogSummary,
  TransparencyLogTimeline,
  TransparencyLogVerification,
  TransparencyWitnessCheck,
  TransparencyWitnessCoverage,
  TimeAwareArtifactManifestDetails,
  TimeAwareArtifactManifestDiff,
  TimeAwareBlobDelta,
  TimeAwareCommitAncestry,
  TimeAwareCommitDescendants,
  TimeAwareCommitDetails,
  TimeAwareCommitDiff,
  TimeAwareCommitMergeBase,
  TimeAwareCommitRange,
  TimeAwareManifestDelta,
  TimeAwarePointerTimeline,
  TimeAwareGcJobDetails,
  TimeAwareGcJobExecutions,
  TimeAwareGcJobReclamationApprovals,
  TimeAwareGcJobReclamations,
  TimeAwareGcJobReclamationPreview,
  TimeAwareGcPlanBlocker,
  TimeAwareGcPlanItem,
  TimeAwareGcPlanPreview,
  TimeAwareGcPlanReason,
  TimeAwareRefDetails,
  TimeAwareRefHistory,
  TimeAwareRetentionRootAnalysis,
  TimeAwareSummary,
  TimeAwareTagDetails,
  TimeAwareWorkspaceDetails,
  TimeAwareWorkspaceHistory,
  TrustedPublicKeyDetails,
  TrustedPublicKeySummary,
  TrustRootPosture,
  TrustScore,
  TufDelegatedTargetsStatus,
  TufMetadataDetails,
  TufMetadataFetch,
  TufExpiryPosture,
  TufRepositoryStatus,
  TufTargetContentFetch,
  TufTargetVerification,
  UsageFeedbackSummary,
  WebhookDelivery,
  WebhookSubscription,
} from './clients/registry-api.js';
import type { OntologyDriftClassExpression } from './clients/registry-api.js';
import { ARTIFACT_PREVIEW_MAX_BYTES } from './clients/registry-api.js';
import type { SemanticTurkeyProjectsView } from './clients/semantic-turkey.js';
// Inline page scripts. Rendered as <script>${CONSTANT}</script> so the
// response CSP (see ./app.ts) can pin each one with a sha256 hash; the
// constants are the exact rendered script text, so keep them byte-identical.
export const GRAPH_EXPLORER_SCRIPT = `(function () {
  const raw = document.getElementById('graph-data');
  const container = document.getElementById('graph-canvas');
  const detailPanel = document.getElementById('graph-detail-panel');
  if (!raw || !container || !detailPanel || typeof window.cytoscape !== 'function') return;
  const graph = JSON.parse(raw.textContent || '{}');
  const depth = typeof graph.depth === 'number' ? graph.depth : 3;
  const nodeMap = new Map((graph.nodes || []).map((node) => [node.urn, node]));
  const COPY_ICON = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5.5A1.5 1.5 0 0 1 6.5 4H15"/></svg>';
  const nodeData = (node) => ({
    id: node.id || node.urn,
    urn: node.urn,
    label: node.label,
    entityType: node.entity_type,
    demo: node.demo === true,
  });
  const edgeData = (edge) => ({
    id: edge.id || edge.from_urn + '|' + edge.predicate + '|' + edge.to_urn,
    source: edge.from_urn,
    target: edge.to_urn,
    predicate: edge.predicate,
    label: edge.predicate,
  });
  const elements = [
    ...(graph.nodes || []).map((node) => ({ data: nodeData(node) })),
    ...(graph.edges || []).map((edge) => ({ data: edgeData(edge) })),
  ];
  const dark = !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
  const theme = dark
    ? { label: '#dfe3ee', edge: '#525b6e', edgeLabelBg: '#161923', edgeLabelText: '#9ba3b4' }
    : { label: '#334155', edge: '#94a3b8', edgeLabelBg: '#ffffff', edgeLabelText: '#475467' };
  const layoutOptions = {
    name: 'breadthfirst',
    directed: true,
    padding: 20,
    spacingFactor: 1.2,
  };
  const cy = window.cytoscape({
    container,
    elements,
    layout: layoutOptions,
    // Click-to-select for the export-selected flow (shift-click adds).
    autounselectify: false,
    boxSelectionEnabled: false,
    style: [
      {
        selector: 'node',
        style: {
          'background-color': '#8b5cf6',
          'label': 'data(label)',
          'color': theme.label,
          'text-wrap': 'wrap',
          'text-max-width': 140,
          'font-size': 11,
          'text-valign': 'bottom',
          'text-margin-y': 8,
          'width': 26,
          'height': 26,
        },
      },
      {
        selector: 'edge',
        style: {
          'curve-style': 'bezier',
          'target-arrow-shape': 'triangle',
          'label': 'data(label)',
          'font-size': 9,
          'color': theme.edgeLabelText,
          'text-background-color': theme.edgeLabelBg,
          'text-background-opacity': 1,
          'text-background-padding': 2,
          'line-color': theme.edge,
          'target-arrow-color': theme.edge,
        },
      },
      {
        selector: 'node[entityType = "AGENT"]',
        style: { 'background-color': '#60a5fa' },
      },
      {
        selector: 'node[entityType = "SKILL"]',
        style: { 'background-color': '#34d399' },
      },
      {
        selector: 'node[entityType = "SKILL_VERSION"]',
        style: { 'background-color': '#a78bfa' },
      },
      {
        selector: 'node[entityType = "ARTIFACT"]',
        style: { 'background-color': '#fbbf24' },
      },
      {
        selector: 'node[entityType = "HARNESS"]',
        style: { 'background-color': '#f87171' },
      },
      {
        selector: 'node.search-hit',
        style: { 'border-width': 3, 'border-color': '#f59e0b' },
      },
      {
        selector: 'node:selected',
        style: { 'border-width': 3, 'border-color': '#38bdf8' },
      },
    ],
  });

  // --- filters (node types, edge predicates, demo-only) ---------------------
  const filters = { nodeTypes: new Map(), edgePredicates: new Map(), demoOnly: false };
  const DEMO_HIDEABLE = ['SKILL', 'AGENT', 'SKILL_VERSION', 'AGENT_VERSION'];
  document.querySelectorAll('#graph-legend input[data-node-type]').forEach((cb) => {
    filters.nodeTypes.set(cb.getAttribute('data-node-type'), cb.checked);
    cb.addEventListener('change', () => {
      filters.nodeTypes.set(cb.getAttribute('data-node-type'), cb.checked);
      applyFilters();
    });
  });
  document.querySelectorAll('#graph-edge-legend input[data-edge-predicate]').forEach((cb) => {
    filters.edgePredicates.set(cb.getAttribute('data-edge-predicate'), cb.checked);
    cb.addEventListener('change', () => {
      filters.edgePredicates.set(cb.getAttribute('data-edge-predicate'), cb.checked);
      applyFilters();
    });
  });
  const demoCheckbox = document.getElementById('graph-demo-filter');
  if (demoCheckbox) {
    demoCheckbox.addEventListener('change', () => {
      filters.demoOnly = demoCheckbox.checked;
      applyFilters();
    });
  }
  function applyFilters() {
    const q = searchQuery();
    cy.nodes().forEach((node) => {
      const data = node.data();
      const typeVisible = filters.nodeTypes.get(data.entityType) !== false;
      const demoVisible =
        !filters.demoOnly || data.demo === true || DEMO_HIDEABLE.indexOf(data.entityType) === -1;
      const visible = typeVisible && demoVisible;
      node.style('display', visible ? 'element' : 'none');
      node.toggleClass('search-hit', visible && q.length > 0 && nodeMatches(node, q));
    });
    cy.edges().forEach((edge) => {
      const data = edge.data();
      const visible = filters.edgePredicates.get(data.predicate) !== false;
      edge.style('display', visible ? 'element' : 'none');
    });
    updateCounts();
    updateSelectionChip();
  }
  function updateCounts() {
    const nodeChip = document.getElementById('graph-node-count');
    const edgeChip = document.getElementById('graph-edge-count');
    if (nodeChip) {
      nodeChip.textContent = 'Nodes: ' + cy.nodes().length + ' (visible ' + cy.nodes(':visible').length + ')';
    }
    if (edgeChip) {
      edgeChip.textContent = 'Edges: ' + cy.edges().length + ' (visible ' + cy.edges(':visible').length + ')';
    }
  }

  // --- search (highlight matches over the loaded subgraph) --------------------
  const searchInput = document.getElementById('graph-search');
  const searchStatus = document.getElementById('graph-search-status');
  function searchQuery() {
    return searchInput ? searchInput.value.trim().toLowerCase() : '';
  }
  function nodeMatches(node, q) {
    const data = node.data();
    if (String(data.label || '').toLowerCase().indexOf(q) !== -1) return true;
    if (String(data.urn || '').toLowerCase().indexOf(q) !== -1) return true;
    if (String(data.entityType || '').toLowerCase().indexOf(q) !== -1) return true;
    const raw = nodeMap.get(data.urn);
    const props = raw && raw.properties ? raw.properties : {};
    return Object.keys(props).some((key) =>
      (key + ' ' + stringifyValue(props[key])).toLowerCase().indexOf(q) !== -1,
    );
  }
  function updateSearchStatus() {
    if (!searchStatus) return;
    const q = searchQuery();
    if (q.length === 0) {
      searchStatus.textContent = '';
      return;
    }
    const hits = cy.nodes('.search-hit:visible').length;
    searchStatus.textContent = hits + ' match(es) highlighted';
  }
  if (searchInput) {
    searchInput.addEventListener('input', () => {
      applyFilters();
      updateSearchStatus();
    });
    searchInput.addEventListener('keydown', (event) => {
      if (event.key !== 'Enter') return;
      event.preventDefault();
      const first = cy.nodes('.search-hit:visible')[0];
      if (first) {
        cy.stop();
        // Fit the matches plus their immediate neighborhood so the jump keeps
        // context on screen, then open the first match's detail panel.
        const hits = cy.nodes('.search-hit:visible');
        cy.fit(hits.union(hits.neighborhood()), 60);
        renderDetail(first.data().urn);
      }
    });
  }

  // --- selection + export (visible subgraph or picked nodes) ------------------
  const selectionChip = document.getElementById('graph-selection-count');
  const exportStatus = document.getElementById('graph-export-status');
  function updateSelectionChip() {
    if (selectionChip) {
      selectionChip.textContent = 'Selected: ' + cy.nodes(':selected').length;
    }
  }
  cy.on('select unselect', 'node', () => updateSelectionChip());
  function collectSubgraph(mode) {
    const picked = mode === 'selected' ? cy.nodes(':selected') : cy.nodes(':visible');
    const urns = new Set(picked.map((node) => node.data().urn));
    const nodes = [];
    urns.forEach((urn) => {
      const raw = nodeMap.get(urn);
      if (raw) nodes.push(raw);
    });
    const edges = (graph.edges || []).filter(
      (edge) => urns.has(edge.from_urn) && urns.has(edge.to_urn),
    );
    // Include edges merged in by expand-neighbors (not in the initial blob).
    cy.edges().forEach((edge) => {
      const data = edge.data();
      if (!urns.has(data.source) || !urns.has(data.target)) return;
      if (edges.some((e) => (e.id || e.from_urn + '|' + e.predicate + '|' + e.to_urn) === data.id)) return;
      edges.push({ id: data.id, from_urn: data.source, to_urn: data.target, predicate: data.predicate, label: data.label });
    });
    nodes.sort((a, b) => String(a.urn).localeCompare(String(b.urn)));
    edges.sort((a, b) =>
      (a.from_urn + '|' + a.predicate + '|' + a.to_urn).localeCompare(b.from_urn + '|' + b.predicate + '|' + b.to_urn),
    );
    return {
      format: 'signet-graph-subgraph/v1',
      exported_at: new Date().toISOString(),
      root_urn: graph.root_urn || null,
      depth,
      selection: mode,
      nodes,
      edges,
    };
  }
  function exportSubgraph(mode) {
    const payload = collectSubgraph(mode);
    if (payload.nodes.length === 0) {
      if (exportStatus) {
        exportStatus.textContent = mode === 'selected'
          ? 'Nothing selected — click nodes on the canvas first (shift-click adds).'
          : 'Nothing visible to export.';
      }
      return;
    }
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'signet-subgraph-' + mode + '-' + new Date().toISOString().split('.')[0].replaceAll(':', '-') + 'Z.json';
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
    if (exportStatus) {
      exportStatus.textContent = 'Exported ' + payload.nodes.length + ' node(s) and ' + payload.edges.length + ' edge(s).';
    }
  }
  const exportVisibleBtn = document.getElementById('graph-export-visible');
  if (exportVisibleBtn) exportVisibleBtn.addEventListener('click', () => exportSubgraph('visible'));
  const exportSelectedBtn = document.getElementById('graph-export-selected');
  if (exportSelectedBtn) exportSelectedBtn.addEventListener('click', () => exportSubgraph('selected'));
  const clearSelectionBtn = document.getElementById('graph-clear-selection');
  if (clearSelectionBtn) {
    clearSelectionBtn.addEventListener('click', () => {
      cy.nodes().unselect();
      updateSelectionChip();
    });
  }

  // --- detail panel ----------------------------------------------------------
  let selectedUrn = null;
  const renderDetail = (urn) => {
    const node = nodeMap.get(urn);
    if (!node) return;
    selectedUrn = urn;
    const props = Object.entries(node.properties || {})
      .map(([key, value]) => '<div class="kv-row"><span class="kv-key">' + escapeHtmlHtml(key) + '</span><div class="kv-value">' + escapeHtmlHtml(stringifyValue(value)) + '</div></div>')
      .join('');
    const actionLink = detailHref(node);
    const rerootHref = '/graph?root_urn=' + encodeURIComponent(urn) + '&depth=' + depth;
    detailPanel.innerHTML =
      '<h2>Selected Node</h2>' +
      '<p><strong>Label:</strong> ' + escapeHtmlHtml(node.label) + '</p>' +
      '<p><strong>Entity Type:</strong> ' + escapeHtmlHtml(node.entity_type) + '</p>' +
      '<p><strong>URN:</strong> <code>' + escapeHtmlHtml(node.urn) + '</code>' +
      ' <button type="button" class="copy-btn" data-copy="' + escapeHtmlHtml(node.urn) + '" aria-label="Copy value" title="Copy">' + COPY_ICON + '</button></p>' +
      '<p class="toolbar">' +
      '<button type="button" data-expand-neighbors="' + escapeHtmlHtml(urn) + '">Expand neighbors</button>' +
      ' <a role="button" class="secondary" href="' + escapeHtmlHtml(rerootHref) + '">Re-root here</a>' +
      (actionLink
        ? ' <a role="button" class="secondary" href="' + escapeHtmlHtml(actionLink) + '">Open canonical detail page</a>'
        : '') +
      '</p>' +
      '<p class="muted" data-expand-status></p>' +
      (props.length > 0
        ? '<div class="kv">' + props + '</div>'
        : '<p>No properties.</p>');
  };
  cy.on('tap', 'node', (event) => {
    renderDetail(event.target.data().urn);
  });
  cy.on('dbltap', 'node', (event) => {
    void expandNeighbors(event.target.data().urn);
  });
  detailPanel.addEventListener('click', (event) => {
    const btn = event.target.closest ? event.target.closest('[data-expand-neighbors]') : null;
    if (btn) {
      void expandNeighbors(btn.getAttribute('data-expand-neighbors') || selectedUrn);
    }
  });

  // --- expand neighbors (one hop, merged into the live graph) ----------------
  const expanded = new Set();
  async function expandNeighbors(urn) {
    if (!urn) return;
    const status = () => detailPanel.querySelector('[data-expand-status]');
    const setStatus = (text) => {
      const element = status();
      if (element) element.textContent = text;
    };
    if (expanded.has(urn)) {
      setStatus('Already expanded.');
      return;
    }
    setStatus('Expanding…');
    try {
      const res = await fetch(
        '/api/registry/graph?root_urn=' + encodeURIComponent(urn) + '&depth=1',
        { headers: { accept: 'application/json' } },
      );
      if (!res.ok) throw new Error('expand failed (HTTP ' + res.status + ')');
      const subgraph = await res.json();
      let addedNodes = 0;
      let addedEdges = 0;
      (subgraph.nodes || []).forEach((node) => {
        if (!nodeMap.has(node.urn)) nodeMap.set(node.urn, node);
        if (cy.getElementById(node.id || node.urn).empty()) {
          cy.add({ data: nodeData(node) });
          addedNodes += 1;
        }
      });
      (subgraph.edges || []).forEach((edge) => {
        if (cy.getElementById(edge.id || (edge.from_urn + '|' + edge.predicate + '|' + edge.to_urn)).empty()) {
          cy.add({ data: edgeData(edge) });
          addedEdges += 1;
        }
      });
      expanded.add(urn);
      applyFilters();
      cy.layout(layoutOptions).run();
      setStatus('Added ' + addedNodes + ' node(s) and ' + addedEdges + ' edge(s).');
    } catch (err) {
      setStatus('Could not expand: ' + (err && err.message ? err.message : err));
    }
  }

  const initialRoot = graph.root_urn || ((graph.nodes || [])[0] || {}).urn;
  if (initialRoot) renderDetail(initialRoot);
  applyFilters();
})();

function escapeHtmlHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function stringifyValue(value) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  return JSON.stringify(value);
}

function detailHref(node) {
  if (!node || !node.properties) return null;
  if (node.entity_type === 'AGENT' && typeof node.properties.agent_key === 'string') {
    return '/agents/' + encodeURIComponent(node.properties.agent_key);
  }
  if (node.entity_type === 'SKILL' && typeof node.properties.skill_key === 'string') {
    return '/skills/' + encodeURIComponent(node.properties.skill_key);
  }
  if (node.entity_type === 'SKILL_VERSION' && typeof node.properties.skill_key === 'string') {
    return '/skills/' + encodeURIComponent(node.properties.skill_key);
  }
  return null;
}`;

export const SHARED_PAGE_SCRIPT = `// Client-side row filter for list pages (#table-filter + #filterable-table).
(function () {
  var input = document.getElementById('table-filter');
  var table = document.getElementById('filterable-table');
  if (!input || !table) return;
  var rows = Array.prototype.slice.call(table.querySelectorAll('tbody tr'));
  input.addEventListener('input', function () {
    var q = input.value.trim().toLowerCase();
    rows.forEach(function (row) {
      row.hidden = q.length > 0 && row.textContent.toLowerCase().indexOf(q) === -1;
    });
  });
})();

// Copy-to-clipboard: [data-copy] buttons, or the nearest <pre> inside
// the button's .code-panel / .code-block ancestor.
(function () {
  function write(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    var area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    try { document.execCommand('copy'); } finally { document.body.removeChild(area); }
    return Promise.resolve();
  }
  document.addEventListener('click', function (event) {
    var btn = event.target.closest ? event.target.closest('.copy-btn') : null;
    if (!btn) return;
    var text = btn.getAttribute('data-copy');
    if (!text) {
      var scope = btn.closest('.code-panel') || btn.closest('.code-block');
      var pre = scope ? scope.querySelector('pre') : null;
      text = pre ? pre.textContent : '';
    }
    if (!text) return;
    write(text).then(function () {
      btn.classList.add('copied');
      window.setTimeout(function () { btn.classList.remove('copied'); }, 1200);
    }).catch(function () {});
  });
})();

// Lightweight tabs: [data-tab] buttons switch sibling [data-tab-panel]
// sections inside their .tabs-wrap. Without JS every panel stays visible.
(function () {
  document.querySelectorAll('.tabs-wrap').forEach(function (wrap) {
    var buttons = Array.prototype.slice.call(wrap.querySelectorAll('.tab-btn[data-tab]'));
    var panels = Array.prototype.slice.call(wrap.querySelectorAll('[data-tab-panel]'));
    if (buttons.length === 0 || panels.length === 0) return;
    function activate(name) {
      buttons.forEach(function (btn) {
        btn.setAttribute('aria-selected', String(btn.getAttribute('data-tab') === name));
      });
      panels.forEach(function (panel) {
        panel.hidden = panel.getAttribute('data-tab-panel') !== name;
      });
    }
    buttons.forEach(function (btn) {
      btn.addEventListener('click', function () { activate(btn.getAttribute('data-tab')); });
    });
    var selected = buttons.filter(function (b) { return b.getAttribute('aria-selected') === 'true'; })[0] || buttons[0];
    if (selected) activate(selected.getAttribute('data-tab'));
  });
})();`;


export type PageChromeInput = {
  path?: string;
  session: {
    authenticated: boolean;
    returnTo: string;
    authMode: 'api_key' | 'okta' | 'dual' | 'access';
    oktaMode: 'mock' | 'real';
    expiresAt?: string;
    flash?: string;
    error?: string;
    principalLabel?: string;
    authMethod?: 'api_key' | 'okta_access_token' | 'cloudflare_access_jwt';
    csrfToken?: string;
  };
};

function csrfHiddenField(page?: PageChromeInput): string {
  const token = page?.session?.csrfToken;
  return token ? `<input type="hidden" name="_csrf" value="${escapeHtml(token)}" />` : '';
}

// --- shared visual helpers -------------------------------------------------

const SEAL_SVG = `<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="8.6"/><path d="M8.6 12.4l2.3 2.3 4.5-4.9"/></svg>`;

function icon(path: string, size = 16): string {
  return `<svg viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${path}</svg>`;
}

const ICONS = {
  arrow: icon('<path d="M5 12h13"/><path d="M13 6.5l5.5 5.5-5.5 5.5"/>'),
  copy: icon('<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5.5A1.5 1.5 0 0 1 6.5 4H15"/>', 14),
  agents: icon('<rect x="5" y="7.5" width="14" height="10.5" rx="2.5"/><path d="M12 7.5V4"/><path d="M9 12.5h.01M15 12.5h.01" stroke-width="2.6"/>'),
  skills: icon('<path d="M12 3.5l1.8 4.9 4.9 1.8-4.9 1.8L12 16.9l-1.8-4.9-4.9-1.8 4.9-1.8L12 3.5z"/><path d="M18.5 16.5l.7 1.9 1.9.7-1.9.7-.7 1.9-.7-1.9-1.9-.7 1.9-.7.7-1.9z"/>'),
  graph: icon('<circle cx="6" cy="6.5" r="2.5"/><circle cx="18" cy="6.5" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M8.2 7.9l2.5 7.3M15.8 7.9l-2.5 7.3M8.5 6.5h7"/>'),
  ontology: icon('<path d="M5 5h10.5A2.5 2.5 0 0 1 18 7.5V19a2 2 0 0 0-2-2H5z"/><path d="M5 5v12"/>'),
  fuseki: icon('<ellipse cx="12" cy="6" rx="6.5" ry="2.8"/><path d="M5.5 6v6c0 1.5 2.9 2.8 6.5 2.8s6.5-1.3 6.5-2.8V6"/><path d="M5.5 12v6c0 1.5 2.9 2.8 6.5 2.8s6.5-1.3 6.5-2.8v-6"/>'),
  reviews: icon('<path d="M9 5.5H7a2 2 0 0 0-2 2V19a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7.5a2 2 0 0 0-2-2h-2"/><rect x="9" y="3.5" width="6" height="4" rx="1.2"/><path d="M9 13l2 2 4-4.5"/>'),
  recert: icon('<path d="M20 12a8 8 0 1 1-2.34-5.66"/><path d="M20 4v4h-4"/><path d="M12 8.5V12l2.5 1.5"/>'),
  attention: icon('<path d="M12 4.5l8 14H4l8-14z"/><path d="M12 10v3.5"/><path d="M12 16.5h.01" stroke-width="2.6"/>'),
} as const;

function copyButton(value: string): string {
  return `<button type="button" class="copy-btn" data-copy="${escapeHtml(value)}" aria-label="Copy value" title="Copy">${ICONS.copy}</button>`;
}

function isMonoValue(text: string): boolean {
  return text.length > 60 || text.startsWith('urn:') || /^[0-9a-f]{16,}$/i.test(text) || text.startsWith('agk_') || text.startsWith('sha256:');
}

export function renderHome(input: {
  apiOrigin: string;
  vocbenchUiUrl?: string;
  apiDocsUrl?: string;
  mcpUrl?: string;
  counts?: { agents?: number | undefined; skills?: number | undefined };
  /** Best-effort enrichment; undefined = unavailable (rendered as "—"). */
  pendingReviews?: number | undefined;
  recertification?: { due: number; approaching: number } | undefined;
  attention?: { total: number; critical: number; warning: number; unavailable: number } | undefined;
  apiHealthy?: boolean | undefined;
  page?: PageChromeInput;
}) {
  const tile = (options: {
    href: string;
    icon: string;
    value?: number | undefined;
    label: string;
    hint: string;
    tone?: 'attention' | 'warn' | undefined;
  }) => `
    <a class="metric${options.tone ? ` metric-${options.tone}` : ''}" href="${options.href}">
      <div class="metric-top">
        <span class="metric-icon">${options.icon}</span>
        ${
          typeof options.value === 'number'
            ? `<span class="value">${options.value}</span>`
            : `<span class="metric-arrow">${ICONS.arrow}</span>`
        }
      </div>
      <span class="label">${escapeHtml(options.label)}</span>
      <small>${escapeHtml(options.hint)}</small>
    </a>`;
  const pending = input.pendingReviews;
  const recert = input.recertification;
  const healthDot =
    input.apiHealthy === true
      ? '<span class="health-dot health-ok" role="img" aria-label="Registry API reachable"></span>'
      : input.apiHealthy === false
        ? '<span class="health-dot health-down" role="img" aria-label="Registry API unreachable"></span>'
        : '';
  const healthLabel =
    input.apiHealthy === true ? 'reachable' : input.apiHealthy === false ? 'unreachable' : 'status unknown';
  return renderPage(
    'Knowledge Manager',
    `
      <p class="hero-sub">Registry admin and ontology-authoring launchpad for the internal beta.</p>
      <div class="dashboard">
        ${tile({ href: '/agents', icon: ICONS.agents, value: input.counts?.agents, label: 'Agents', hint: 'registered' })}
        ${tile({ href: '/skills', icon: ICONS.skills, value: input.counts?.skills, label: 'Skills', hint: 'registered' })}
        ${tile({
          href: '/reviews',
          icon: ICONS.reviews,
          value: pending,
          label: 'Pending reviews',
          hint: pending === undefined ? 'queue unavailable' : pending === 0 ? 'queue clear' : 'awaiting human review',
          tone: typeof pending === 'number' && pending > 0 ? 'attention' : undefined,
        })}
        ${tile({
          href: '/recertification',
          icon: ICONS.recert,
          value: recert?.due,
          label: 'Recertification due',
          hint:
            recert === undefined
              ? 'queue unavailable'
              : recert.approaching > 0
                ? `${recert.approaching} approaching expiry`
                : 'nothing approaching expiry',
          tone:
            recert !== undefined && recert.due > 0
              ? 'attention'
              : recert !== undefined && recert.approaching > 0
                ? 'warn'
                : undefined,
        })}
        ${tile({
          href: '/attention',
          icon: ICONS.attention,
          value: input.attention?.total,
          label: 'Attention inbox',
          hint:
            input.attention === undefined
              ? 'inbox unavailable'
              : input.attention.critical > 0
                ? `${input.attention.critical} critical, ${input.attention.warning} warning`
                : input.attention.unavailable > 0
                  ? `${input.attention.unavailable} source(s) unavailable`
                  : input.attention.total === 0
                    ? 'nothing needs attention'
                    : `${input.attention.warning} warning, ${input.attention.total - input.attention.warning} info`,
          tone:
            input.attention !== undefined && input.attention.critical > 0
              ? 'attention'
              : input.attention !== undefined && (input.attention.warning > 0 || input.attention.unavailable > 0)
                ? 'warn'
                : undefined,
        })}
        ${tile({ href: '/graph', icon: ICONS.graph, label: 'Graph', hint: 'explore links' })}
        ${tile({ href: '/ontology-projects', icon: ICONS.ontology, label: 'Ontology projects', hint: 'VocBench' })}
        ${tile({ href: '/fuseki-queries', icon: ICONS.fuseki, label: 'Fuseki queries', hint: 'SPARQL shortcuts' })}
      </div>
      <div class="button-row">
        <a role="button" href="/agents/new">Register agent</a>
        <a role="button" class="secondary" href="/skills/new">Register skill</a>
        ${input.apiDocsUrl ? `<a role="button" class="outline" href="${escapeHtml(input.apiDocsUrl)}">API docs</a>` : ''}
        ${input.mcpUrl ? `<a role="button" class="outline" href="${escapeHtml(input.mcpUrl)}">MCP endpoint</a>` : ''}
      </div>
      <section class="panel home-endpoints" aria-label="Environment endpoints">
        <h2>Environment</h2>
        <div class="endpoint-row">
          <span class="endpoint-label">${healthDot}Registry API</span>
          <span class="endpoint-value"><code>${escapeHtml(input.apiOrigin)}</code> ${copyButton(input.apiOrigin)}</span>
          <span class="endpoint-status muted">${escapeHtml(healthLabel)}</span>
        </div>
        <div class="endpoint-row">
          <span class="endpoint-label">VocBench UI</span>
          <span class="endpoint-value">${
            input.vocbenchUiUrl
              ? `<a href="${escapeHtml(input.vocbenchUiUrl)}">${escapeHtml(input.vocbenchUiUrl)}</a>`
              : '<span class="muted">not enabled in this environment</span>'
          }</span>
        </div>
        ${
          input.mcpUrl
            ? `<div class="endpoint-row">
          <span class="endpoint-label">MCP endpoint</span>
          <span class="endpoint-value"><code>${escapeHtml(input.mcpUrl)}</code> ${copyButton(input.mcpUrl)}</span>
        </div>`
            : ''
        }
      </section>
    `,
    input.page,
  );
}

export type Paging = { page: number; pageSize: number; hasNext: boolean; basePath: string };

function renderPager(paging?: Paging) {
  if (!paging || (paging.page <= 1 && !paging.hasNext)) return '';
  const prev =
    paging.page > 1
      ? `<a role="button" class="secondary" href="${paging.basePath}?page=${paging.page - 1}">← Previous</a>`
      : '<span></span>';
  const next = paging.hasNext
    ? `<a role="button" class="secondary" href="${paging.basePath}?page=${paging.page + 1}">Next →</a>`
    : '<span></span>';
  return `<nav class="toolbar spread">${prev}<small>Page ${paging.page}</small>${next}</nav>`;
}

export type SearchContext = {
  query: string;
  mode: 'keyword' | 'semantic';
  resultCount?: number;
  error?: string;
};

export function renderAgents(input: {
  agents: AgentSummary[];
  statusByKey?: Record<string, string>;
  matchByKey?: Record<string, SearchMatch>;
  search?: SearchContext;
  tagFilter?: string;
  paging?: Paging;
  page?: PageChromeInput;
}) {
  const status = input.statusByKey ?? {};
  const hasStatus = Object.keys(status).length > 0;
  const hasMatch = input.matchByKey !== undefined;
  const headers = ['Agent Key', 'Harness', ...(hasStatus ? ['Status'] : []), 'Trust', 'Tags', ...(hasMatch ? ['Match'] : []), 'Source Path', 'Graph'];
  const rows = input.agents.map((agent) => [
    `<a href="/agents/${encodeURIComponent(agent.agent_key)}">${escapeHtml(agent.agent_key)}</a>`,
    escapeHtml(agent.harness_name ?? ''),
    ...(hasStatus ? [renderStateBadge(status[agent.agent_key])] : []),
    renderTrustCell(agent.trust) + renderFreshnessChip(agent.freshness),
    renderTagCell(agent.tags, '/agents'),
    ...(hasMatch ? [renderMatchCell(input.matchByKey?.[agent.agent_key])] : []),
    escapeHtml(agent.source_path ?? ''),
    `<a href="/graph?root_urn=${encodeURIComponent(agent.agent_urn)}&depth=3">View graph</a>`,
  ]);
  return renderPage(
    'Agents',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Agents</p>
      ${renderSearchForm({ action: '/agents', query: input.search?.query ?? '', mode: input.search?.mode ?? 'semantic', placeholder: 'Search agents…' })}
      ${renderSearchStatus(input.search)}
      ${renderTagFilter(input.tagFilter, '/agents')}
      ${input.agents.length > 0 ? '<div class="toolbar"><input type="search" id="table-filter" placeholder="Filter agents…" aria-label="Filter agents" /></div>' : ''}
      ${renderTable(headers, rows, input.search ? '' : '<a role="button" href="/agents/new">Register an agent</a>', 'filterable-table')}
      ${renderPager(input.paging)}
    `,
    input.page,
  );
}

export function renderAgentDetails(input: {
  details: AgentDetails;
  activeEvidence?: ReviewEvidenceArtifact[];
  evidenceErrors?: string[];
  provenance?: ProvenanceRecord;
  usage?: RegistryUsageSignal | null;
  usageFeedback?: UsageFeedbackSummary;
  gateHints?: PublicationGateHints | null;
  flash?: string;
  page?: PageChromeInput;
}) {
  const agentUrn = input.details.agent.urn;
  const agentKey = String(input.details.agent.properties.agent_key ?? input.details.agent.urn);
  const displayName = String(input.details.agent.properties.display_name ?? '');
  const description = String(input.details.agent.properties.description ?? '');
  const harnessName = String(input.details.agent.properties.harness_name ?? '');
  const tags = stringArrayProperty(input.details.agent.properties, 'tags');
  const activeVersionNumber = input.details.active_version
    ? versionNumberFromProperties(input.details.active_version.agent_version.properties)
    : null;
  const detailLink = graphEntityDetailHref({
    urn: input.details.agent.urn,
    entity_type: 'AGENT',
    properties: input.details.agent.properties,
  });
  return renderPage(
    `Agent ${String(input.details.agent.properties.agent_key ?? input.details.agent.urn)}`,
    `
      <p class="breadcrumb"><a href="/agents">← Back to agents</a></p>
      ${renderFlash(input.flash)}
      <section class="detail-hero">
        <div class="detail-main">
          <div class="detail-keys">
            <span class="detail-key-chip"><code>${escapeHtml(agentKey)}</code></span>
            ${harnessName ? `<span class="chip">harness: ${escapeHtml(harnessName)}</span>` : ''}
            ${displayName ? `<span class="chip">${escapeHtml(displayName)}</span>` : ''}
          </div>
          ${description ? `<p class="detail-desc">${escapeHtml(description)}</p>` : ''}
          <p class="detail-urn">URN <code>${escapeHtml(agentUrn)}</code> ${copyButton(agentUrn)}</p>
          ${renderTagChips(tags, '/agents')}
        </div>
        <div class="detail-actions">
          <a role="button" class="secondary" href="/graph?root_urn=${encodeURIComponent(agentUrn)}&depth=3">View graph</a>
          ${detailLink ? `<a role="button" class="secondary" href="${escapeHtml(detailLink)}">Open canonical detail page</a>` : ''}
        </div>
      </section>
      <div class="tabs-wrap">
        <div class="tabs" role="tablist" aria-label="Agent sections">
          <button class="tab-btn" role="tab" type="button" data-tab="overview" aria-selected="true">Overview</button>
          <button class="tab-btn" role="tab" type="button" data-tab="skills" aria-selected="false">Skills<span class="tab-count">${input.details.skills.length}</span></button>
          <button class="tab-btn" role="tab" type="button" data-tab="harnesses" aria-selected="false">Harnesses<span class="tab-count">${input.details.harnesses.length}</span></button>
          <button class="tab-btn" role="tab" type="button" data-tab="artifacts" aria-selected="false">Artifacts<span class="tab-count">${input.details.artifacts.length}</span></button>
          <button class="tab-btn" role="tab" type="button" data-tab="history" aria-selected="false">History</button>
        </div>
        <section class="tab-panel" role="tabpanel" data-tab-panel="overview">
          <h2>Properties</h2>
          ${renderPropertiesTable(input.details.agent.properties)}
          <h2>Active Version</h2>
          ${renderUsageFeedbackPanel(input.usageFeedback)}
          ${
            input.details.active_version
              ? `
                <p><strong>Agent Version URN:</strong> <code>${escapeHtml(input.details.active_version.agent_version.urn)}</code> ${copyButton(input.details.active_version.agent_version.urn)}</p>
                ${input.details.active_version.freshness ? `<p>${renderFreshnessChip(input.details.active_version.freshness)}${renderUsageChip(input.usage)}</p>` : renderUsageChip(input.usage)}
                ${renderPropertiesTable(input.details.active_version.agent_version.properties)}
                ${renderGateHintsPanel(input.gateHints)}
                ${
                  activeVersionNumber !== null
                    ? `<p class="button-row"><a role="button" class="secondary" href="/attestations?entity_type=agent&entity_key=${escapeHtml(
                        encodeQueryComponent(agentKey),
                      )}&version=${activeVersionNumber}">Inspect attestations</a></p>`
                    : ''
                }
              `
              : '<p>No active version.</p>'
          }
          ${renderEvidenceSection(input.activeEvidence ?? [], input.evidenceErrors ?? [])}
          <h2>Curate tags</h2>
          <p class="muted">Free-form tags (comma-separated) for discovery; normalized server-side (unique, sorted).</p>
          <form method="post" action="/agents/${encodeURIComponent(agentKey)}/tags">
            ${csrfHiddenField(input.page)}
            <label for="tags">Tags</label>
            <input id="tags" name="tags" type="text" value="${escapeHtml(tags.join(', '))}" placeholder="onboarding, platform" />
            <button type="submit">Save tags</button>
          </form>
        </section>
        <section class="tab-panel" role="tabpanel" data-tab-panel="skills" hidden>
          <h2>Skills</h2>
          ${renderTable(
            ['Skill URN', 'Skill Key'],
            input.details.skills.map((skill) => [
              escapeHtml(skill.skill_urn),
              skill.skill_key
                ? `<a href="/skills/${encodeURIComponent(skill.skill_key)}">${escapeHtml(skill.skill_key)}</a>`
                : '',
            ]),
          )}
        </section>
        <section class="tab-panel" role="tabpanel" data-tab-panel="harnesses" hidden>
          <h2>Harnesses</h2>
          ${renderTable(
            ['Harness URN', 'Harness Name'],
            input.details.harnesses.map((harness) => [escapeHtml(harness.harness_urn), escapeHtml(harness.harness_name ?? '')]),
          )}
        </section>
        <section class="tab-panel" role="tabpanel" data-tab-panel="artifacts" hidden>
          <h2>Artifacts</h2>
          ${renderArtifactsTable(input.details.artifacts)}
        </section>
        <section class="tab-panel" role="tabpanel" data-tab-panel="history" hidden>
          <h2>History</h2>
          <p class="muted">Recorded governance activities for this agent, from the PROV-O replay${input.provenance ? ' (canonical provenance export digest below)' : ''}.</p>
          ${input.provenance ? renderProvenanceTimeline(input.provenance) : '<div class="empty"><p>Provenance is unavailable for this agent right now.</p></div>'}
        </section>
      </div>
    `,
    input.page,
  );
}

export function renderNewAgentForm(input?: {
  error?: string;
  values?: Record<string, string>;
  page?: PageChromeInput;
}) {
  const values = input?.values ?? {};

  return renderPage(
    'Register Agent',
    `
      <p class="breadcrumb"><a href="/">← Back</a></p>
      ${renderError(input?.error)}
      <form method="post" action="/agents/new">
        ${csrfHiddenField(input?.page)}
        ${renderTextInput('agent_key', 'Agent key', values.agent_key ?? '', 'text', true)}
        ${renderTextInput('harness_name', 'Harness name', values.harness_name ?? '')}
        ${renderTextInput('display_name', 'Display name', values.display_name ?? '')}
        ${renderTextArea('description', 'Description', values.description ?? '')}
        ${renderTextInput('source_path', 'Source path', values.source_path ?? '')}
        ${renderTextInput('artifact_original_path', 'Artifact original path', values.artifact_original_path ?? '')}
        ${renderTextInput('artifact_media_type', 'Artifact media type', values.artifact_media_type ?? 'text/markdown')}
        ${renderTextArea('artifact_content', 'Artifact content', values.artifact_content ?? '')}
        ${renderTextArea('skill_refs', 'Skill refs (one skill key or URN per line)', values.skill_refs ?? '')}
        <button type="submit">Register agent</button>
      </form>
    `,
    input?.page,
  );
}

export function renderSkills(input: {
  skills: SkillSummary[];
  statusByKey?: Record<string, string>;
  matchByKey?: Record<string, SearchMatch>;
  search?: SearchContext;
  tagFilter?: string;
  paging?: Paging;
  page?: PageChromeInput;
}) {
  const status = input.statusByKey ?? {};
  const hasStatus = Object.keys(status).length > 0;
  const hasMatch = input.matchByKey !== undefined;
  const headers = ['Skill Key', 'Display Name', ...(hasStatus ? ['Status'] : []), 'Trust', 'Tags', ...(hasMatch ? ['Match'] : []), 'Source Path', 'Graph'];
  const rows = input.skills.map((skill) => [
    `<a href="/skills/${encodeURIComponent(skill.skill_key)}">${escapeHtml(skill.skill_key)}</a>`,
    escapeHtml(skill.display_name ?? ''),
    ...(hasStatus ? [renderStateBadge(status[skill.skill_key])] : []),
    renderTrustCell(skill.trust) + renderFreshnessChip(skill.freshness),
    renderTagCell(skill.tags, '/skills'),
    ...(hasMatch ? [renderMatchCell(input.matchByKey?.[skill.skill_key])] : []),
    escapeHtml(skill.source_path ?? ''),
    `<a href="/graph?root_urn=${encodeURIComponent(skill.skill_urn)}&depth=3">View graph</a>`,
  ]);
  return renderPage(
    'Skills',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Skills</p>
      ${renderSearchForm({ action: '/skills', query: input.search?.query ?? '', mode: input.search?.mode ?? 'semantic', placeholder: 'Search skills…' })}
      ${renderSearchStatus(input.search)}
      ${renderTagFilter(input.tagFilter, '/skills')}
      ${input.skills.length > 0 ? '<div class="toolbar"><input type="search" id="table-filter" placeholder="Filter skills…" aria-label="Filter skills" /></div>' : ''}
      ${renderTable(headers, rows, input.search ? '' : '<a role="button" href="/skills/new">Register a skill</a>', 'filterable-table')}
      ${renderPager(input.paging)}
    `,
    input.page,
  );
}

export function renderRecertificationQueue(input: {
  queue: RecertificationQueue;
  canReview: boolean;
  flash?: string;
  error?: string;
  registryError?: string;
  page?: PageChromeInput;
}) {
  const rows = input.queue.items.map((item) => {
    const basePath = `/recertification/${item.entity_type === 'SKILL_VERSION' ? 'skills' : 'agents'}/${encodeURIComponent(
      item.logical_key,
    )}/versions/${item.version}`;
    const detailsPath =
      item.entity_type === 'SKILL_VERSION'
        ? `/skills/${encodeURIComponent(item.logical_key)}`
        : `/agents/${encodeURIComponent(item.logical_key)}`;
    const stateChip = `<span class="chip freshness-chip ${
      item.recertification_state === 'due' ? 'freshness-stale' : 'freshness-aging'
    }" title="${escapeHtml(item.reasons.join(', '))}">${escapeHtml(item.recertification_state)}</span>`;
    const actions = input.canReview
      ? `
        <form class="lifecycle-form" method="post" action="${basePath}/revalidate">
          ${csrfHiddenField(input.page)}
          <div class="form-inline">
            ${renderTextInput('author', 'Author', '', 'text', true)}
            ${renderTextInput('certification_expires_at', 'New expiry (Recertify)', '', 'date')}
          </div>
          <div class="button-row">
            <button type="submit">Revalidate</button>
            ${
              item.lifecycle_status === 'certified'
                ? `<button type="submit" formaction="${basePath}/recertify">Recertify</button>`
                : ''
            }
          </div>
        </form>
      `
      : '<span class="muted">Sign in to act.</span>';
    return [
      `<a href="${detailsPath}">${escapeHtml(item.logical_key)}</a>`,
      escapeHtml(item.entity_type === 'SKILL_VERSION' ? 'skill' : 'agent'),
      escapeHtml(String(item.version)),
      renderStateBadge(item.lifecycle_status),
      stateChip,
      renderFreshnessChip(item.freshness) +
        (item.usage_loads > 0
          ? `<span class="chip" title="aggregate loads (no identities)">${item.usage_loads} loads</span>`
          : '') +
        (item.usage_feedback_posture && item.usage_feedback_posture !== 'none'
          ? `<span class="chip ${item.usage_feedback_posture === 'review_recommended' ? 'freshness-aging' : ''}" title="advisory consumer feedback; trust score and queue membership unchanged · ${item.distinct_adverse_reporters_30d ?? 0} distinct adverse reporters (30d)">feedback: ${escapeHtml(item.usage_feedback_posture.replaceAll('_', ' '))}</span>`
          : ''),
      escapeHtml(item.reasons.join(', ')),
      item.last_revalidated_at ? escapeHtml(item.last_revalidated_at) : '<span class="muted">—</span>',
      actions,
    ];
  });
  const headers = ['Key', 'Type', 'Version', 'Status', 'Queue', 'Freshness', 'Reasons', 'Last revalidated', 'Actions'];
  return renderPage(
    'Recertification',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Recertification</p>
      ${renderFlash(input.flash)}
      ${renderError(input.error)}
      ${input.registryError ? renderError(input.registryError) : ''}
      <section class="panel">
        <h1>Recertification queue</h1>
        <p class="muted">Live versions whose verification is aging (<em>approaching</em>) or stale, expired, or failed (<em>due</em>). Revalidate records a fresh validation run; Recertify additionally renews the certification (validation must pass first).</p>
        <p class="button-row"><a role="button" class="secondary" href="/revalidation">Revalidation jobs</a></p>
        <p>${escapeHtml(String(input.queue.due_count))} due · ${escapeHtml(String(input.queue.approaching_count))} approaching · ${escapeHtml(
          String(input.queue.total),
        )} total</p>
        ${
          input.queue.items.length > 0
            ? renderTable(headers, rows)
            : '<p class="muted">Nothing needs recertification right now.</p>'
        }
      </section>
    `,
    input.page,
  );
}

export function renderSkillDetails(input: {
  details: SkillDetails;
  versions: SkillVersionDetails[];
  activeVersion: SkillVersionDetails | null;
  usedByAgents?: string[];
  activeEvidence?: ReviewEvidenceArtifact[];
  evidenceErrors?: string[];
  provenance?: ProvenanceRecord;
  usage?: RegistryUsageSignal | null;
  usageFeedback?: UsageFeedbackSummary;
  gateHintsByVersion?: Record<number, PublicationGateHints>;
  flash?: string;
  lifecycleResult?: SkillLifecycleOperationResult;
  error?: string;
  formValues?: Record<string, string>;
  page?: PageChromeInput;
}) {
  const skillKey = String(input.details.skill.properties.skill_key ?? input.details.skill.urn);
  const skillUrn = input.details.skill.urn;
  const displayName = String(input.details.skill.properties.display_name ?? '');
  const description = String(input.details.skill.properties.description ?? '');
  const tags = stringArrayProperty(input.details.skill.properties, 'tags');
  const detailLink = graphEntityDetailHref({
    urn: input.details.skill.urn,
    entity_type: 'SKILL',
    properties: input.details.skill.properties,
  });
  const values = input.formValues ?? {};

  return renderPage(
    `Skill ${skillKey}`,
    `
      <p class="breadcrumb"><a href="/skills">← Back to skills</a></p>
      ${renderFlash(input.flash)}
      ${renderError(input.error)}
      <section class="detail-hero">
        <div class="detail-main">
          <div class="detail-keys">
            <span class="detail-key-chip"><code>${escapeHtml(skillKey)}</code></span>
            ${displayName ? `<span class="chip">${escapeHtml(displayName)}</span>` : ''}
            ${input.activeVersion ? renderStateBadge(skillLifecycleStatus(input.activeVersion)) : ''}
            ${renderFreshnessChip(input.activeVersion?.freshness)}
            ${renderUsageChip(input.usage)}
          </div>
          ${description ? `<p class="detail-desc">${escapeHtml(description)}</p>` : ''}
          <p class="detail-urn">URN <code>${escapeHtml(skillUrn)}</code> ${copyButton(skillUrn)}</p>
          ${renderTagChips(tags, '/skills')}
          ${
            input.usedByAgents && input.usedByAgents.length > 0
              ? `<div class="detail-chips"><span class="muted">Used by agents:</span> ${input.usedByAgents
                  .map((key) => `<span class="chip"><a href="/agents/${encodeURIComponent(key)}">${escapeHtml(key)}</a></span>`)
                  .join(' ')}</div>`
              : ''
          }
        </div>
        <div class="detail-actions">
          <a role="button" class="secondary" href="/graph?root_urn=${encodeURIComponent(skillUrn)}&depth=3">View graph</a>
          ${detailLink ? `<a role="button" class="secondary" href="${escapeHtml(detailLink)}">Open canonical detail page</a>` : ''}
        </div>
      </section>
      <div class="tabs-wrap">
        <div class="tabs" role="tablist" aria-label="Skill sections">
          <button class="tab-btn" role="tab" type="button" data-tab="overview" aria-selected="true">Overview</button>
          <button class="tab-btn" role="tab" type="button" data-tab="versions" aria-selected="false">Versions<span class="tab-count">${input.versions.length}</span></button>
          <button class="tab-btn" role="tab" type="button" data-tab="artifacts" aria-selected="false">Artifacts<span class="tab-count">${input.details.artifacts.length}</span></button>
          <button class="tab-btn" role="tab" type="button" data-tab="history" aria-selected="false">History</button>
          <button class="tab-btn" role="tab" type="button" data-tab="actions" aria-selected="false">Actions</button>
        </div>
        <section class="tab-panel" role="tabpanel" data-tab-panel="overview">
          <h2>Properties</h2>
          ${renderPropertiesTable(input.details.skill.properties)}
          <h2>Active Version</h2>
          ${renderUsageFeedbackPanel(input.usageFeedback)}
          ${input.activeVersion ? renderSkillVersionCard(input.activeVersion) : '<p>No active version.</p>'}
          ${renderEvidenceSection(input.activeEvidence ?? [], input.evidenceErrors ?? [])}
        </section>
        <section class="tab-panel" role="tabpanel" data-tab-panel="versions" hidden>
          <h2>Versions</h2>
          ${renderSkillVersionsList({
            skillKey,
            versions: input.versions,
            defaults: {
              author: values.author ?? '',
              note: values.note ?? '',
            },
            ...(input.gateHintsByVersion ? { gateHintsByVersion: input.gateHintsByVersion } : {}),
            ...(input.page ? { page: input.page } : {}),
          })}
        </section>
        <section class="tab-panel" role="tabpanel" data-tab-panel="artifacts" hidden>
          <h2>Artifacts</h2>
          ${renderArtifactsTable(input.details.artifacts)}
        </section>
        <section class="tab-panel" role="tabpanel" data-tab-panel="history" hidden>
          <h2>History</h2>
          <p class="muted">Recorded governance activities for this skill, from the PROV-O replay${input.provenance ? ' (canonical provenance export digest below)' : ''}.</p>
          ${input.provenance ? renderProvenanceTimeline(input.provenance) : '<div class="empty"><p>Provenance is unavailable for this skill right now.</p></div>'}
        </section>
        <section class="tab-panel" role="tabpanel" data-tab-panel="actions" hidden>
          <h2>Curate tags</h2>
          <p class="muted">Free-form tags (comma-separated) for discovery; normalized server-side (unique, sorted).</p>
          <form method="post" action="/skills/${encodeURIComponent(skillKey)}/tags">
            ${csrfHiddenField(input.page)}
            <label for="tags">Tags</label>
            <input id="tags" name="tags" type="text" value="${escapeHtml(tags.join(', '))}" placeholder="onboarding, security" />
            <button type="submit">Save tags</button>
          </form>
          ${
            input.lifecycleResult
              ? `
                <h2>Last Operation Result</h2>
                <p><strong>Task URN:</strong> <code>${escapeHtml(input.lifecycleResult.task.task.urn)}</code> ${copyButton(input.lifecycleResult.task.task.urn)}</p>
                ${renderSkillVersionCard(input.lifecycleResult.result)}
              `
              : ''
          }
          <h2>Create Draft</h2>
          <p>This uses the lifecycle API and writes a new skill version task plus version metadata.</p>
          <form method="post" action="/skills/${encodeURIComponent(skillKey)}/drafts">
            ${csrfHiddenField(input.page)}
            ${renderTextInput('author', 'Author', values.author ?? '', 'text', true)}
            ${renderTextInput('display_name', 'Display name', values.display_name ?? '')}
            ${renderTextArea('description', 'Description', values.description ?? '')}
            ${renderTextInput('source_path', 'Source path', values.source_path ?? '')}
            ${renderTextInput('commit_sha', 'Commit SHA', values.commit_sha ?? '')}
            ${renderTextInput('git_tag', 'Git tag', values.git_tag ?? '')}
            ${renderTextInput('artifact_signature', 'Artifact signature', values.artifact_signature ?? '')}
            ${renderTextInput('artifact_original_path', 'Artifact original path', values.artifact_original_path ?? '')}
            ${renderTextInput('artifact_media_type', 'Artifact media type', values.artifact_media_type ?? 'text/markdown')}
            ${renderTextArea('artifact_content', 'Artifact content', values.artifact_content ?? '', true)}
            <button type="submit">Create draft</button>
          </form>
        </section>
      </div>
    `,
    input.page,
  );
}

export function renderNewSkillForm(input?: {
  error?: string;
  values?: Record<string, string>;
  page?: PageChromeInput;
}) {
  const values = input?.values ?? {};

  return renderPage(
    'Register Skill',
    `
      <p class="breadcrumb"><a href="/">← Back</a></p>
      ${renderError(input?.error)}
      <form method="post" action="/skills/new">
        ${csrfHiddenField(input?.page)}
        ${renderTextInput('skill_key', 'Skill key', values.skill_key ?? '', 'text', true)}
        ${renderTextInput('display_name', 'Display name', values.display_name ?? '')}
        ${renderTextArea('description', 'Description', values.description ?? '')}
        ${renderTextInput('source_path', 'Source path', values.source_path ?? '')}
        ${renderTextInput('artifact_original_path', 'Artifact original path', values.artifact_original_path ?? '')}
        ${renderTextInput('artifact_media_type', 'Artifact media type', values.artifact_media_type ?? 'text/markdown')}
        ${renderTextArea('artifact_content', 'Artifact content', values.artifact_content ?? '')}
        <button type="submit">Register skill</button>
      </form>
    `,
    input?.page,
  );
}

export function renderOntologyProjects(input: {
  ontologyPackages: Array<{
    ontology_version: string;
    ontology_kind: string;
    created_at: string;
    created_by: string;
    description?: string;
    sha256: string;
  }>;
  deFactoTerms: Array<{
    term: string;
    status: string;
    seen_count: number;
    first_seen_at: string;
    reviewed_by?: string;
    promoted_into_ontology_version?: string;
  }>;
  projectsView: SemanticTurkeyProjectsView;
  canReview?: boolean;
  registryError?: string;
  vocbenchUiUrl?: string;
  page?: PageChromeInput;
}) {
  const packagesTable = input.ontologyPackages.length
    ? renderTable(
        ['Version', 'Kind', 'Registered', 'By', 'Digest', 'Description'],
        input.ontologyPackages.map((pkg) => [
          `<a href="/packages?ontology_version=${escapeHtml(
            encodeQueryComponent(pkg.ontology_version),
          )}"><code>${escapeHtml(pkg.ontology_version)}</code></a>`,
          escapeHtml(pkg.ontology_kind),
          escapeHtml(pkg.created_at.slice(0, 10)),
          escapeHtml(pkg.created_by),
          `<code>${escapeHtml(pkg.sha256.slice(0, 12))}&#8230;</code>`,
          escapeHtml(pkg.description ?? ''),
        ]),
      )
    : '<div class="empty"><p>No ontology packages registered yet.</p></div>';

  const termsTable = input.deFactoTerms.length
    ? renderTable(
        ['Term', 'Status', 'Seen', 'First seen', 'Reviewed by', 'Promoted into', 'Review'],
        input.deFactoTerms.map((term) => {
          const reviewCell =
            input.canReview && term.status === 'candidate'
              ? `<form method="post" action="/ontology-projects/terms/${escapeHtml(encodeURIComponent(term.term))}/review">
                   ${csrfHiddenField(input.page)}
                   <button name="action" value="promote">Promote</button>
                   <button name="action" value="reject" class="secondary">Reject</button>
                 </form>`
              : '<span class="muted">&#8212;</span>';
          return [
            escapeHtml(term.term),
            escapeHtml(term.status),
            escapeHtml(String(term.seen_count)),
            escapeHtml(term.first_seen_at.slice(0, 10)),
            escapeHtml(term.reviewed_by ?? ''),
            escapeHtml(term.promoted_into_ontology_version ?? ''),
            reviewCell,
          ];
        }),
      )
    : '<div class="empty"><p>No de-facto terms recorded.</p></div>';

  const legacy = input.projectsView.status === 'configured'
    ? `<h2>VocBench / Semantic Turkey (optional)</h2>
       <p class="muted">External authoring front-end; drafts published here must round-trip through the registry.</p>
       ${renderTable(
         ['Project Name'],
         input.projectsView.projects.map((project) => [escapeHtml(project.name)]),
       )}
       ${input.vocbenchUiUrl ? `<p><a role="button" class="secondary" href="${escapeHtml(input.vocbenchUiUrl)}">Open VocBench</a></p>` : ''}`
    : `<p class="muted">VocBench / Semantic Turkey is not enabled in this environment; ontologies are
       governed in the registry (reviewed sources published via CI, de-facto promotion above).</p>`;

  return renderPage(
    'Ontology',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Ontology</p>
      <p class="button-row">
        <a role="button" href="/ontology-governance">Ontology governance</a>
        <a role="button" class="secondary" href="/de-facto-terms">De facto terms</a>
      </p>
      ${
        input.registryError
          ? `<div class="empty"><p>Registry ontology state unavailable: ${escapeHtml(input.registryError)}</p></div>`
          : ''
      }
      <section class="panel">
        <h2>Ontology packages</h2>
        <p class="muted">Versioned ontology packages (registry_shape / skill_area) resolved by <code>ontology_version</code>; certification binds to these.</p>
        ${packagesTable}
      </section>
      <section class="panel">
        <h2>De-facto vocabulary</h2>
        <p class="muted">Candidate concepts observed in publications. Promoting a term records the human review; normative changes ship as new ontology packages via CI.</p>
        ${termsTable}
      </section>
      ${legacy}
    `,
    input.page,
  );
}

// --- read-only ontology governance ------------------------------------------

const ONTOLOGY_KINDS = ['registry_shape', 'skill_area'] as const;

const DRIFT_CHANGE_COUNT_ROWS: Array<[keyof OntologyDriftChangeCounts, string]> = [
  ['added_concepts', 'added_concepts'],
  ['removed_concepts', 'removed_concepts'],
  ['label_changes', 'label_changes'],
  ['added_parent_relationships', 'added_parent_relationships'],
  ['removed_parent_relationships', 'removed_parent_relationships'],
  ['alias_changes', 'alias_changes'],
  ['added_disjoint_pairs', 'added_disjoint_pairs'],
  ['removed_disjoint_pairs', 'removed_disjoint_pairs'],
  ['added_equivalences', 'added_equivalences'],
  ['removed_equivalences', 'removed_equivalences'],
  ['added_subclass_expressions', 'added_subclass_expressions'],
  ['removed_subclass_expressions', 'removed_subclass_expressions'],
  ['added_properties', 'added_properties'],
  ['removed_properties', 'removed_properties'],
  ['changed_properties', 'changed_properties'],
  ['added_individuals', 'added_individuals'],
  ['removed_individuals', 'removed_individuals'],
  ['changed_individuals', 'changed_individuals'],
  ['added_individual_same_as', 'added_individual_same_as'],
  ['removed_individual_same_as', 'removed_individual_same_as'],
  ['added_individual_different_from', 'added_individual_different_from'],
  ['removed_individual_different_from', 'removed_individual_different_from'],
  ['added_object_property_assertions', 'added_object_property_assertions'],
  ['removed_object_property_assertions', 'removed_object_property_assertions'],
  ['added_data_property_assertions', 'added_data_property_assertions'],
  ['removed_data_property_assertions', 'removed_data_property_assertions'],
  ['added_class_keys', 'added_class_keys'],
  ['removed_class_keys', 'removed_class_keys'],
];

const IMPACT_COUNT_ROWS: Array<[keyof OntologyRecertificationImpact['counts'], string]> = [
  ['scanned_count', 'scanned_count'],
  ['skipped_count', 'skipped_count'],
  ['unbound_count', 'unbound_count'],
  ['evidence_invalid_count', 'evidence_invalid_count'],
  ['evidence_mismatch_count', 'evidence_mismatch_count'],
  ['aligned_count', 'aligned_count'],
  ['impacted_count', 'impacted_count'],
  ['unreadable_count', 'unreadable_count'],
];

function shortDigest(value: string | null | undefined, length = 12): string {
  if (!value) return '—';
  return value.length > length ? `${value.slice(0, length)}…` : value;
}

function renderDigestValue(value: string | null | undefined): string {
  if (!value) return '<span class="muted">—</span>';
  return `<code title="${escapeHtml(value)}">${escapeHtml(shortDigest(value))}</code> ${copyButton(value)}`;
}

function renderSimpleTextList(values: string[]): string {
  return values.length > 0
    ? values.map((value) => `<code>${escapeHtml(value)}</code>`).join(', ')
    : '<span class="muted">—</span>';
}

function renderNullableText(value: string | null | undefined): string {
  return value === null || value === undefined || value === ''
    ? '<span class="muted">—</span>'
    : escapeHtml(value);
}

function renderBooleanValue(value: boolean | null | undefined): string {
  if (value === null || value === undefined) return '<span class="muted">—</span>';
  return escapeHtml(String(value));
}

function kvRow(key: string, valueHtml: string): string {
  return `<div class="kv-row"><span class="kv-key">${escapeHtml(key)}</span><div class="kv-value">${valueHtml}</div></div>`;
}

function renderSelectOptions(options: Array<[string, string]>, selected: string): string {
  return options
    .map(
      ([value, label]) =>
        `<option value="${escapeHtml(value)}"${value === selected ? ' selected' : ''}>${escapeHtml(label)}</option>`,
    )
    .join('');
}

function renderPackageSummaryTable(
  packages: Array<{ label: string; pkg: OntologyDriftPackage | null }>,
): string {
  return renderTable(
    ['Package', 'Ontology version', 'Kind', 'Format', 'Package SHA-256', 'Canonical RDF SHA-256'],
    packages.map(({ label, pkg }) => [
      escapeHtml(label),
      pkg ? `<code>${escapeHtml(pkg.ontology_version)}</code>` : '<span class="muted">—</span>',
      pkg ? escapeHtml(pkg.ontology_kind) : '<span class="muted">—</span>',
      pkg ? escapeHtml(pkg.ontology_format) : '<span class="muted">—</span>',
      renderDigestValue(pkg?.sha256),
      renderDigestValue(pkg?.canonical_rdf_sha256),
    ]),
  );
}

function renderDriftChangeCounts(counts: OntologyDriftChangeCounts | null): string {
  if (!counts) return '<p class="muted">No change counts returned.</p>';
  return renderTable(
    ['Change', 'Count'],
    DRIFT_CHANGE_COUNT_ROWS.filter(([key]) => counts[key] !== undefined).map(([key, label]) => [
      escapeHtml(label),
      escapeHtml(String(counts[key] ?? 0)),
    ]),
  );
}

function renderDriftExpression(expression: OntologyDriftClassExpression): string {
  if (expression.type === 'class') return expression.id;
  if (expression.type === 'hasSelf') return `self(${expression.property})`;
  if (expression.type === 'cardinality') {
    return `${expression.kind}(${expression.property}, ${expression.value}${expression.target ? `, ${expression.target}` : ''})`;
  }
  if (expression.type === 'dataRestriction') {
    return `${expression.quantifier}(${expression.property}, ${expression.datatype})`;
  }
  if (expression.type === 'dataHasValue') {
    return `hasValue(${expression.property}, ${expression.value}^^${expression.datatype})`;
  }
  if (expression.type === 'dataCardinality') {
    return `${expression.kind}(${expression.property}, ${expression.value}${expression.datatype ? `, ${expression.datatype}` : ''})`;
  }
  if (expression.type === 'objectHasValue') {
    return `hasValue(${expression.property}, ${expression.individual})`;
  }
  if (expression.type === 'oneOf') {
    return `oneOf(${expression.individuals.join(', ')})`;
  }
  if (expression.type === 'union' || expression.type === 'intersection') {
    const parts = 'members' in expression
      ? expression.members
      : expression.operands.map((operand) => renderDriftExpression(operand));
    return `${expression.type}(${parts.join(', ')})`;
  }
  if (expression.type === 'complement') {
    return 'id' in expression
      ? `not ${expression.id}`
      : `not (${renderDriftExpression(expression.operand)})`;
  }
  if (expression.type === 'restriction') {
    const target =
      'target' in expression
        ? expression.target
        : renderDriftExpression(expression.operand);
    return `${expression.quantifier}(${expression.property}, ${target})`;
  }
  return '';
}
function renderChangeGroupDetails(title: string, itemsHtml: string[]): string {
  const body =
    itemsHtml.length > 0
      ? `<ul>${itemsHtml.map((item) => `<li>${item}</li>`).join('')}</ul>`
      : '<p class="muted">None.</p>';
  return `<details><summary>${escapeHtml(title)} (${escapeHtml(String(itemsHtml.length))})</summary>${body}</details>`;
}

function renderDriftChangeGroups(changes: OntologyDriftChanges): string {
  const addedConcepts = [...changes.added_concepts].sort().map((value) => escapeHtml(value));
  const removedConcepts = [...changes.removed_concepts].sort().map((value) => escapeHtml(value));
  const labelChanges = [...changes.label_changes]
    .sort(
      (a, b) =>
        a.concept_id.localeCompare(b.concept_id) ||
        String(a.base_label ?? '').localeCompare(String(b.base_label ?? '')) ||
        String(a.target_label ?? '').localeCompare(String(b.target_label ?? '')),
    )
    .map(
      (change) =>
        `${escapeHtml(change.concept_id)}: ${escapeHtml(change.base_label ?? '(none)')} → ${escapeHtml(change.target_label ?? '(none)')}`,
    );
  const addedParents = [...changes.added_parent_relationships]
    .sort(
      (a, b) => a.concept_id.localeCompare(b.concept_id) || a.parent_id.localeCompare(b.parent_id),
    )
    .map((rel) => `${escapeHtml(rel.concept_id)} → ${escapeHtml(rel.parent_id)}`);
  const removedParents = [...changes.removed_parent_relationships]
    .sort(
      (a, b) => a.concept_id.localeCompare(b.concept_id) || a.parent_id.localeCompare(b.parent_id),
    )
    .map((rel) => `${escapeHtml(rel.concept_id)} → ${escapeHtml(rel.parent_id)}`);
  const aliases = [...(changes.alias_changes ?? [])]
    .sort((a, b) => a.concept_id.localeCompare(b.concept_id))
    .map(
      (change) =>
        `${escapeHtml(change.concept_id)}: [${escapeHtml(change.base_aliases.join(', '))}] → [${escapeHtml(change.target_aliases.join(', '))}]`,
    );
  const addedDisjoint = [...changes.added_disjoint_pairs]
    .sort((a, b) => `${a[0]}\u0000${a[1]}`.localeCompare(`${b[0]}\u0000${b[1]}`))
    .map(([left, right]) => `${escapeHtml(left)} ⨯ ${escapeHtml(right)}`);
  const removedDisjoint = [...changes.removed_disjoint_pairs]
    .sort((a, b) => `${a[0]}\u0000${a[1]}`.localeCompare(`${b[0]}\u0000${b[1]}`))
    .map(([left, right]) => `${escapeHtml(left)} ⨯ ${escapeHtml(right)}`);
  const equivalenceItems = (
    entries: NonNullable<OntologyDriftChanges['added_equivalences']> | undefined,
  ): string[] =>
    [...(entries ?? [])]
      .map(
        (entry) =>
          `${escapeHtml(entry.class_id)} ≡ ${escapeHtml(renderDriftExpression(entry.expression))}`,
      )
      .sort();
  const subclassExpressionItems = (
    entries: NonNullable<OntologyDriftChanges['added_subclass_expressions']> | undefined,
  ): string[] =>
    [...(entries ?? [])]
      .map(
        (entry) =>
          `${escapeHtml(entry.class_id)} ⊑ ${escapeHtml(renderDriftExpression(entry.expression))}`,
      )
      .sort();

  const groups = [
    renderChangeGroupDetails('Added concepts', addedConcepts),
    renderChangeGroupDetails('Removed concepts', removedConcepts),
    renderChangeGroupDetails('Label changes', labelChanges),
    renderChangeGroupDetails('Added parent relationships', addedParents),
    renderChangeGroupDetails('Removed parent relationships', removedParents),
    renderChangeGroupDetails('Added disjoint pairs', addedDisjoint),
    renderChangeGroupDetails('Removed disjoint pairs', removedDisjoint),
  ];
  if (changes.alias_changes !== undefined) {
    groups.splice(2, 0, renderChangeGroupDetails('Alias changes', aliases));
  }
  if (
    changes.added_equivalences !== undefined ||
    changes.removed_equivalences !== undefined ||
    changes.added_subclass_expressions !== undefined ||
    changes.removed_subclass_expressions !== undefined
  ) {
    groups.push(
      renderChangeGroupDetails('Added equivalences', equivalenceItems(changes.added_equivalences)),
      renderChangeGroupDetails('Removed equivalences', equivalenceItems(changes.removed_equivalences)),
      renderChangeGroupDetails(
        'Added subclass expressions',
        subclassExpressionItems(changes.added_subclass_expressions),
      ),
      renderChangeGroupDetails(
        'Removed subclass expressions',
        subclassExpressionItems(changes.removed_subclass_expressions),
      ),
    );
  }
  const propertyItems = (
    entries: NonNullable<OntologyDriftChanges['added_properties']> | undefined,
  ): string[] =>
    [...(entries ?? [])]
      .map(
        (property) =>
          `${escapeHtml(property.id)}${property.kind === 'data' ? ' [data]' : ''}${property.label ? ` (${escapeHtml(property.label)})` : ''}: super=[${property.super_properties.map(escapeHtml).join(', ')}]${(property.equivalent_properties ?? []).length > 0 ? ` equivalent=[${(property.equivalent_properties ?? []).map(escapeHtml).join(', ')}]` : ''}${property.inverse_of ? ` inverse=[${escapeHtml(property.inverse_of)}]` : ''}${(property.characteristics ?? []).length > 0 ? ` characteristics=[${(property.characteristics ?? []).map(escapeHtml).join(', ')}]` : ''}${(property.disjoint_properties ?? []).length > 0 ? ` disjoint=[${(property.disjoint_properties ?? []).map(escapeHtml).join(', ')}]` : ''}${(property.property_chains ?? []).length > 0 ? ` chains=[${(property.property_chains ?? []).map((chain) => `(${chain.map(escapeHtml).join(' -> ')})`).join(', ')}]` : ''} domain=[${property.domain.map(escapeHtml).join(', ')}] range=[${property.range.map(escapeHtml).join(', ')}]`,
      )
      .sort();
  if (
    changes.added_properties !== undefined ||
    changes.removed_properties !== undefined ||
    changes.changed_properties !== undefined
  ) {
    groups.push(
      renderChangeGroupDetails('Added properties', propertyItems(changes.added_properties)),
      renderChangeGroupDetails('Removed properties', propertyItems(changes.removed_properties)),
      renderChangeGroupDetails(
        'Changed properties',
        [...(changes.changed_properties ?? [])]
          .map(
            (change) =>
              `${escapeHtml(change.property_id)}: ${escapeHtml(
                JSON.stringify({
                kind: change.base.kind ?? 'object',
                super: change.base.super_properties,
                equivalent: change.base.equivalent_properties ?? [],
                inverse_of: change.base.inverse_of ?? null,
                characteristics: change.base.characteristics ?? [],
                disjoint_properties: change.base.disjoint_properties ?? [],
                property_chains: change.base.property_chains ?? [],
                domain: change.base.domain,
                range: change.base.range,
                label: change.base.label,
              }),
              )} → ${escapeHtml(
                JSON.stringify({
                kind: change.target.kind ?? 'object',
                super: change.target.super_properties,
                equivalent: change.target.equivalent_properties ?? [],
                inverse_of: change.target.inverse_of ?? null,
                characteristics: change.target.characteristics ?? [],
                disjoint_properties: change.target.disjoint_properties ?? [],
                property_chains: change.target.property_chains ?? [],
                domain: change.target.domain,
                range: change.target.range,
                label: change.target.label,
              }),
              )}`,
          )
          .sort(),
      ),
    );
  }
  if (
    changes.added_individuals !== undefined ||
    changes.removed_individuals !== undefined ||
    changes.changed_individuals !== undefined ||
    changes.added_individual_same_as !== undefined ||
    changes.removed_individual_same_as !== undefined ||
    changes.added_individual_different_from !== undefined ||
    changes.removed_individual_different_from !== undefined ||
    changes.added_object_property_assertions !== undefined ||
    changes.removed_object_property_assertions !== undefined ||
    changes.added_data_property_assertions !== undefined ||
    changes.removed_data_property_assertions !== undefined ||
    changes.added_class_keys !== undefined ||
    changes.removed_class_keys !== undefined
  ) {
    const individualItems = (
      entries: NonNullable<OntologyDriftChanges['added_individuals']> | undefined,
    ): string[] =>
      [...(entries ?? [])]
        .map(
          (individual) =>
            `${escapeHtml(individual.id)}${individual.types.length > 0 ? ` : ${individual.types.map(escapeHtml).join(', ')}` : ''}`,
        )
        .sort();
    const pairItems = (entries: Array<[string, string]> | undefined): string[] =>
      [...(entries ?? [])]
        .map(([left, right]) => `${escapeHtml(left)} ~ ${escapeHtml(right)}`)
        .sort();
    const objectAssertionItems = (
      entries: NonNullable<OntologyDriftChanges['added_object_property_assertions']> | undefined,
    ): string[] =>
      [...(entries ?? [])]
        .map(
          (assertion) =>
            `${escapeHtml(assertion.subject)} ${escapeHtml(assertion.property)} ${escapeHtml(assertion.object)}`,
        )
        .sort();
    const dataAssertionItems = (
      entries: NonNullable<OntologyDriftChanges['added_data_property_assertions']> | undefined,
    ): string[] =>
      [...(entries ?? [])]
        .map(
          (assertion) =>
            `${escapeHtml(assertion.subject)} ${escapeHtml(assertion.property)} ${escapeHtml(assertion.value)}^^${escapeHtml(assertion.datatype)}`,
        )
        .sort();
    const classKeyItems = (
      entries: NonNullable<OntologyDriftChanges['added_class_keys']> | undefined,
    ): string[] =>
      [...(entries ?? [])]
        .map(
          (key) =>
            `${escapeHtml(key.class_id)} key(${key.properties.map(escapeHtml).join(', ')})`,
        )
        .sort();
    groups.push(
      renderChangeGroupDetails('Added individuals', individualItems(changes.added_individuals)),
      renderChangeGroupDetails('Removed individuals', individualItems(changes.removed_individuals)),
      renderChangeGroupDetails(
        'Changed individuals',
        [...(changes.changed_individuals ?? [])]
          .map(
            (change) =>
              `${escapeHtml(change.individual_id)}: [${change.base.types.map(escapeHtml).join(', ')}] → [${change.target.types.map(escapeHtml).join(', ')}]`,
          )
          .sort(),
      ),
      renderChangeGroupDetails(
        'Added sameAs pairs',
        pairItems(changes.added_individual_same_as),
      ),
      renderChangeGroupDetails(
        'Removed sameAs pairs',
        pairItems(changes.removed_individual_same_as),
      ),
      renderChangeGroupDetails(
        'Added differentFrom pairs',
        pairItems(changes.added_individual_different_from),
      ),
      renderChangeGroupDetails(
        'Removed differentFrom pairs',
        pairItems(changes.removed_individual_different_from),
      ),
      renderChangeGroupDetails(
        'Added object property assertions',
        objectAssertionItems(changes.added_object_property_assertions),
      ),
      renderChangeGroupDetails(
        'Removed object property assertions',
        objectAssertionItems(changes.removed_object_property_assertions),
      ),
      renderChangeGroupDetails(
        'Added data property assertions',
        dataAssertionItems(changes.added_data_property_assertions),
      ),
      renderChangeGroupDetails(
        'Removed data property assertions',
        dataAssertionItems(changes.removed_data_property_assertions),
      ),
      renderChangeGroupDetails('Added class keys', classKeyItems(changes.added_class_keys)),
      renderChangeGroupDetails('Removed class keys', classKeyItems(changes.removed_class_keys)),
    );
  }
  return groups.join('');
}

function renderDriftReportResult(report: OntologyDriftReport): string {
  const chips = `<div class="graph-meta">
    <span class="chip">advisory</span>
    <span class="chip">read-only</span>
    <span class="chip${report.drift_detected ? ' chip-warn' : ''}">status: ${escapeHtml(report.status)}</span>
  </div>`;
  const metaRows = [
    kvRow('ontology_kind', escapeHtml(report.ontology_kind)),
    kvRow('status', escapeHtml(report.status)),
    kvRow(
      'target_source',
      report.target_source ? escapeHtml(report.target_source) : '<span class="muted">—</span>',
    ),
    kvRow('drift_detected', renderBooleanValue(report.drift_detected)),
    kvRow('semantic_digest_changed', renderBooleanValue(report.semantic_digest_changed)),
    kvRow('authoring_format_changed', renderBooleanValue(report.authoring_format_changed)),
    ...(report.reasoning_profile_changed !== undefined
      ? [kvRow('reasoning_profile_changed', renderBooleanValue(report.reasoning_profile_changed))]
      : []),
    kvRow('changes_truncated', escapeHtml(String(report.changes_truncated))),
    kvRow('current_declaration_sha256', renderDigestValue(report.current_declaration_sha256)),
    kvRow('changes_sha256', renderDigestValue(report.changes_sha256)),
    ...(report.reason ? [kvRow('reason', escapeHtml(report.reason))] : []),
  ].join('');

  let comparison: string;
  if (report.status !== 'compared' || !report.changes) {
    const reason = report.reason ? `: ${escapeHtml(report.reason)}` : '';
    comparison = `<div class="empty"><p>No comparison details were returned (status: ${escapeHtml(
      report.status,
    )}${reason}). Operator-current state never falls back to the latest package.</p></div>`;
    if (report.change_counts) {
      comparison += renderDriftChangeCounts(report.change_counts);
    }
  } else {
    comparison = `<h3>Change counts</h3>${renderDriftChangeCounts(report.change_counts)}
      <h3>Changes</h3>${renderDriftChangeGroups(report.changes)}`;
  }

  return `<div class="ontology-drift-result">
    ${chips}
    <div class="kv-list">${metaRows}</div>
    ${renderPackageSummaryTable([
      { label: 'Base', pkg: report.base_ontology },
      { label: 'Target', pkg: report.target_ontology },
    ])}
    ${comparison}
  </div>`;
}

function renderDriftReportsDetails(reports: OntologyRecertificationImpactDriftReport[]): string {
  if (reports.length === 0) {
    return '<p class="muted">No drift reports returned.</p>';
  }
  return reports
    .map((entry) => {
      const report = entry.report;
      return `<details>
        <summary>Drift report for ${escapeHtml(entry.bound_ontology_version)} — status ${escapeHtml(
          report.status,
        )} · drift_detected ${escapeHtml(String(report.drift_detected))}</summary>
        ${renderDriftReportResult(report)}
      </details>`;
    })
    .join('');
}

function entityDetailHref(entityType: 'SKILL_VERSION' | 'AGENT_VERSION', logicalKey: string): string {
  const base = entityType === 'SKILL_VERSION' ? '/skills/' : '/agents/';
  return `${base}${encodeURIComponent(logicalKey)}`;
}

function renderCurrentDeclarationStatus(kind: string, status: OntologyCurrentStatus | undefined): string {
  if (!status) {
    return `<div class="version-card">
      <h3>${escapeHtml(kind)}</h3>
      <p class="muted">No operator-current status entry was returned for this ontology kind.</p>
    </div>`;
  }
  const declaration = status.current_declaration;
  const currentOntology = status.current_ontology ?? declaration?.ontology_package ?? null;
  const statusChipClass = status.status === 'invalid' ? ' chip-warn' : '';
  const rows = [
    kvRow('Status', `<span class="chip${statusChipClass}">${escapeHtml(status.status)}</span>`),
    kvRow(
      'Current ontology version',
      currentOntology ? `<code>${escapeHtml(currentOntology.ontology_version)}</code>` : '<span class="muted">—</span>',
    ),
    kvRow(
      'Current ontology format',
      currentOntology ? escapeHtml(currentOntology.ontology_format) : '<span class="muted">—</span>',
    ),
    kvRow('Current ontology SHA-256', renderDigestValue(currentOntology?.sha256)),
    kvRow('Declaration digest', renderDigestValue(declaration?.declaration_sha256)),
    kvRow(
      'Generation',
      declaration ? escapeHtml(String(declaration.generation)) : '<span class="muted">—</span>',
    ),
    kvRow(
      'Declared by',
      declaration
        ? `${escapeHtml(declaration.declared_by)} (${escapeHtml(declaration.declared_by_type)})`
        : '<span class="muted">—</span>',
    ),
    kvRow('Declared at', declaration ? escapeHtml(declaration.declared_at) : '<span class="muted">—</span>'),
    kvRow('Rationale', declaration ? escapeHtml(declaration.rationale) : '<span class="muted">—</span>'),
    ...(status.reason ? [kvRow('Reason', escapeHtml(status.reason))] : []),
  ].join('');
  const history = status.history ?? [];
  // The API returns history oldest-first; keep the most recent entries when
  // the chain is longer than the display cap.
  const shownHistory = history.slice(-20);
  const historyTable =
    shownHistory.length > 0
      ? renderTable(
          ['Generation', 'Action', 'Version', 'Declared by', 'Declared at'],
          shownHistory.map((entry) => [
            escapeHtml(String(entry.generation)),
            escapeHtml(entry.action),
            entry.ontology_package
              ? `<code>${escapeHtml(entry.ontology_package.ontology_version)}</code>`
              : '<span class="muted">—</span>',
            escapeHtml(entry.declared_by),
            escapeHtml(entry.declared_at),
          ]),
        )
      : '<p class="muted">No recorded declarations.</p>';
  const truncated =
    history.length > shownHistory.length
      ? `<p class="muted">Showing the ${escapeHtml(String(shownHistory.length))} most recent of ${escapeHtml(
          String(history.length),
        )} entries.</p>`
      : '';
  return `<div class="version-card">
    <h3>${escapeHtml(kind)}</h3>
    <div class="kv-list">${rows}</div>
    <details>
      <summary>Declaration history (${escapeHtml(String(history.length))})</summary>
      ${historyTable}
      ${truncated}
    </details>
  </div>`;
}

function renderImpactItemsTable(items: OntologyRecertificationImpactItem[]): string {
  return renderTable(
    ['Logical key', 'Type', 'Version', 'Lifecycle', 'Bound ontology', 'Assessment', 'Reasons', 'Drift ref'],
    items.map((item) => {
      const href = entityDetailHref(item.entity_type, item.logical_key);
      const reasonText = [...item.reasons, ...(item.reason ? [item.reason] : [])].join('; ');
      const driftRef = item.drift_ref
        ? `${escapeHtml(item.drift_ref.bound_ontology_version)} · ${renderDigestValue(
            item.drift_ref.changes_sha256,
          )}`
        : '<span class="muted">—</span>';
      return [
        `<a href="${escapeHtml(href)}"><code>${escapeHtml(item.logical_key)}</code></a>`,
        escapeHtml(item.entity_type),
        escapeHtml(String(item.version)),
        escapeHtml(item.lifecycle_status),
        `<code>${escapeHtml(item.bound_ontology_version)}</code>`,
        `<span class="chip">${escapeHtml(item.assessment)}</span>`,
        reasonText ? escapeHtml(reasonText) : '<span class="muted">—</span>',
        driftRef,
      ];
    }),
  );
}

function renderOntologyImpactResult(impact: OntologyRecertificationImpact): string {
  const current = impact.current;
  const chips = `<div class="graph-meta">
    <span class="chip">advisory</span>
    <span class="chip">read-only</span>
    <span class="chip">automatic_recertification: ${escapeHtml(String(impact.automatic_recertification))}</span>
  </div>`;
  const summaryRows = [
    kvRow('evaluated', escapeHtml(String(impact.evaluated))),
    kvRow('lifecycle', escapeHtml(impact.lifecycle)),
    kvRow(
      'base_ontology_version',
      impact.base_ontology_version
        ? `<code>${escapeHtml(impact.base_ontology_version)}</code>`
        : '<span class="muted">—</span>',
    ),
    kvRow('ontology_kind', escapeHtml(impact.ontology_kind)),
    kvRow('total', escapeHtml(String(impact.total))),
    kvRow('limit', escapeHtml(String(impact.limit))),
    kvRow('offset', escapeHtml(String(impact.offset))),
  ].join('');
  const currentRows = [
    kvRow('status', escapeHtml(current.status)),
    kvRow('reason', current.reason ? escapeHtml(current.reason) : '<span class="muted">—</span>'),
    kvRow('declaration_sha256', renderDigestValue(current.declaration_sha256)),
    kvRow(
      'current_ontology_version',
      current.ontology_package
        ? `<code>${escapeHtml(current.ontology_package.ontology_version)}</code>`
        : '<span class="muted">—</span>',
    ),
  ].join('');
  const countsTable = renderTable(
    ['Count', 'Value'],
    IMPACT_COUNT_ROWS.map(([key, label]) => [escapeHtml(label), escapeHtml(String(impact.counts[key]))]),
  );
  const kindLabel = impact.ontology_kind === 'registry_shape' ? 'registry-shape' : 'skill-area';
  let evaluation: string;
  if (!impact.evaluated) {
    evaluation = `<div class="empty"><p>Not evaluated: operator-current ${escapeHtml(
      kindLabel,
    )} ontology is ${escapeHtml(
      current.status,
    )}${current.reason ? ` (${escapeHtml(current.reason)})` : ''}. No impact rows were evaluated and no comparison was inferred from the latest package.</p></div>`;
  } else if (impact.items.length === 0) {
    evaluation = '<div class="empty"><p>No certification-bearing versions in scope matched this query.</p></div>';
  } else {
    evaluation = renderImpactItemsTable(impact.items);
  }
  return `<div class="ontology-impact-result">
    ${chips}
    <div class="kv-list">${summaryRows}</div>
    <h3>Current ${escapeHtml(kindLabel)} ontology</h3>
    <div class="kv-list">${currentRows}</div>
    <h3>Counts</h3>
    ${countsTable}
    <h3>Items</h3>
    ${evaluation}
    <h3>Drift reports</h3>
    ${renderDriftReportsDetails(impact.drift_reports)}
  </div>`;
}

function renderPublishedItemEvidence(item: PublishedOntologyImpactItem): string {
  const href = entityDetailHref(item.entity_type, item.logical_key);
  const reasonText = [...item.reasons, ...(item.reason ? [item.reason] : [])].join('; ');
  const driftRef = item.drift_ref
    ? `<code>${escapeHtml(item.drift_ref.bound_ontology_version)}</code> · ${renderDigestValue(
        item.drift_ref.changes_sha256,
      )}`
    : '<span class="muted">—</span>';
  const rows = [
    kvRow(
      'logical_key',
      `<a href="${escapeHtml(href)}"><code>${escapeHtml(item.logical_key)}@v${escapeHtml(
        String(item.version),
      )}</code></a>`,
    ),
    kvRow('version', escapeHtml(String(item.version))),
    kvRow(
      'publication_urn',
      `<code>${escapeHtml(item.publication_urn)}</code> ${copyButton(item.publication_urn)}`,
    ),
    kvRow('entity_type', escapeHtml(item.entity_type)),
    kvRow('lifecycle_status', escapeHtml(item.lifecycle_status)),
    kvRow('published_at', renderNullableText(item.published_at)),
    kvRow('bound_ontology_version', `<code>${escapeHtml(item.bound_ontology_version)}</code>`),
    kvRow('version_ontology_version', renderNullableText(item.version_ontology_version)),
    kvRow('version_policy_version', renderNullableText(item.version_policy_version)),
    kvRow('validation_policy_version', escapeHtml(item.validation_policy_version)),
    kvRow(
      'validation_policy_package_artifact_urn',
      `<code>${escapeHtml(item.validation_policy_package_artifact_urn)}</code>`,
    ),
    kvRow('validation_policy_package_sha256', renderDigestValue(item.validation_policy_package_sha256)),
    kvRow('validated_at', escapeHtml(item.validated_at)),
    kvRow(
      'validation_evidence_artifact_urn',
      `<code>${escapeHtml(item.validation_evidence_artifact_urn)}</code> ${copyButton(
        item.validation_evidence_artifact_urn,
      )}`,
    ),
    kvRow('validation_evidence_sha256', renderDigestValue(item.validation_evidence_sha256)),
    kvRow('binding_source', escapeHtml(item.binding_source)),
    kvRow('assessment', `<span class="chip">${escapeHtml(item.assessment)}</span>`),
    kvRow('reasons', reasonText ? escapeHtml(reasonText) : '<span class="muted">—</span>'),
    kvRow('drift_ref', driftRef),
  ].join('');
  return `<div class="kv-list">${rows}</div>`;
}

function renderPublishedOntologyImpactResult(impact: PublishedOntologyImpact): string {
  const current = impact.current;
  const target = impact.target_ontology;
  const chips = `<div class="graph-meta">
    <span class="chip">advisory</span>
    <span class="chip">read-only</span>
    <span class="chip">${escapeHtml(impact.assessment_scope)}</span>
    <span class="chip">${escapeHtml(impact.evidence_kind)}</span>
  </div>`;
  const targetRows = [
    kvRow('ontology_kind', escapeHtml(impact.ontology_kind)),
    kvRow('evaluated', escapeHtml(String(impact.evaluated))),
    kvRow('target_source', escapeHtml(impact.target_source)),
    kvRow(
      'target_ontology.version',
      target ? `<code>${escapeHtml(target.ontology_version)}</code>` : '<span class="muted">—</span>',
    ),
    kvRow(
      'target_ontology.format',
      target ? escapeHtml(target.ontology_format) : '<span class="muted">—</span>',
    ),
    kvRow('target_ontology.sha256', renderDigestValue(target?.sha256)),
    kvRow(
      'target_ontology.canonical_rdf_sha256',
      renderDigestValue(target?.canonical_rdf_sha256),
    ),
    kvRow('automatic_recertification', escapeHtml(String(impact.automatic_recertification))),
    kvRow('automatic_certification', escapeHtml(String(impact.automatic_certification))),
  ].join('');
  const currentRows = [
    kvRow('current.status', escapeHtml(current.status)),
    kvRow('current.reason', current.reason ? escapeHtml(current.reason) : '<span class="muted">—</span>'),
    kvRow('declaration_sha256', renderDigestValue(current.declaration_sha256)),
    kvRow(
      'current_ontology.version',
      current.ontology_package
        ? `<code>${escapeHtml(current.ontology_package.ontology_version)}</code>`
        : '<span class="muted">—</span>',
    ),
    kvRow(
      'current_ontology.format',
      current.ontology_package
        ? escapeHtml(current.ontology_package.ontology_format)
        : '<span class="muted">—</span>',
    ),
    kvRow('current_ontology.sha256', renderDigestValue(current.ontology_package?.sha256)),
  ].join('');

  let outcome: string;
  if (!impact.evaluated) {
    const kindLabel = impact.ontology_kind === 'registry_shape' ? 'registry-shape' : 'skill-area';
    const currentNote =
      current.status !== 'declared'
        ? ` Operator-current ${kindLabel} ontology is ${escapeHtml(current.status)}${current.reason ? ` (${escapeHtml(current.reason)})` : ''}.`
        : '';
    const targetNote =
      impact.target_source === 'explicit'
        ? ' The explicit target or selected evidence failed re-verification.'
        : '';
    outcome = `<div class="empty"><p>Not evaluated (fail-closed): no item or comparison was returned.${currentNote}${targetNote}</p></div>`;
  } else if (!impact.item) {
    outcome = `<div class="empty"><p><strong>Aligned — no drift against target</strong></p><p>The selected validation report matches the ${escapeHtml(
      impact.target_source,
    )} target; no drift reports were emitted.</p></div>`;
  } else {
    outcome = `<h3>Item evidence</h3>${renderPublishedItemEvidence(impact.item)}`;
  }

  return `<div class="ontology-published-impact-result">
    ${chips}
    <div class="kv-list">${targetRows}</div>
    <h3>Current operator declaration</h3>
    <div class="kv-list">${currentRows}</div>
    ${outcome}
    <h3>Drift reports</h3>
    ${renderDriftReportsDetails(impact.drift_reports)}
  </div>`;
}

function renderLatestPublishedOntologyImpactResult(
  impact: LatestPublishedOntologyImpact,
): string {
  const current = impact.current;
  const target = impact.target_ontology;
  const chips = `<div class="graph-meta">
    <span class="chip">advisory</span>
    <span class="chip">read-only</span>
    <span class="chip">${escapeHtml(impact.assessment_scope)}</span>
    <span class="chip">${escapeHtml(impact.evidence_kind)}</span>
    <span class="chip">${escapeHtml(impact.selection)}</span>
  </div>`;
  const summaryRows = [
    kvRow('status', `<span class="chip">${escapeHtml(impact.status)}</span>`),
    kvRow('evaluated', escapeHtml(String(impact.evaluated))),
    kvRow('truncated', escapeHtml(String(impact.truncated))),
    kvRow(
      'truncation',
      impact.truncation
        ? `${escapeHtml(impact.truncation.reason)} · budget=${escapeHtml(
            String(impact.truncation.budget ?? '—'),
          )} · observed=${escapeHtml(String(impact.truncation.observed ?? '—'))}`
        : '<span class="muted">—</span>',
    ),
    kvRow('ontology_kind', escapeHtml(impact.ontology_kind)),
    kvRow('target_source', escapeHtml(impact.target_source)),
    kvRow(
      'target_ontology.version',
      target ? `<code>${escapeHtml(target.ontology_version)}</code>` : '<span class="muted">—</span>',
    ),
    kvRow('target_ontology.sha256', renderDigestValue(target?.sha256)),
    kvRow('current.status', escapeHtml(current.status)),
    kvRow('current.reason', current.reason ? escapeHtml(current.reason) : '<span class="muted">—</span>'),
    kvRow('declaration_sha256', renderDigestValue(current.declaration_sha256)),
    kvRow(
      'current_ontology.version',
      current.ontology_package
        ? `<code>${escapeHtml(current.ontology_package.ontology_version)}</code>`
        : '<span class="muted">—</span>',
    ),
    kvRow('scanned_versions', escapeHtml(String(impact.scanned_versions))),
    kvRow('versions_with_selected_report', escapeHtml(String(impact.versions_with_selected_report))),
    kvRow('versions_without_strict_report', escapeHtml(String(impact.versions_without_strict_report))),
    kvRow('candidate_reports', escapeHtml(String(impact.candidate_reports))),
    kvRow('verified_reports', escapeHtml(String(impact.verified_reports))),
    kvRow('skipped_reports', escapeHtml(String(impact.skipped_reports))),
    kvRow('aligned_versions', escapeHtml(String(impact.aligned_versions))),
    kvRow('drift_detected_versions', escapeHtml(String(impact.drift_detected_versions))),
    kvRow('evidence_mismatch_versions', escapeHtml(String(impact.evidence_mismatch_versions))),
    kvRow('ontology_unreadable_versions', escapeHtml(String(impact.ontology_unreadable_versions))),
    kvRow('total', escapeHtml(String(impact.total))),
    kvRow('limit', escapeHtml(String(impact.limit))),
    kvRow('offset', escapeHtml(String(impact.offset))),
    kvRow('selection_sha256', renderDigestValue(impact.selection_sha256)),
    ...(impact.reason ? [kvRow('reason', escapeHtml(impact.reason))] : []),
  ].join('');

  let evaluation: string;
  if (impact.status !== 'complete') {
    evaluation = `<div class="empty"><p>Latest-report selection status: ${escapeHtml(
      impact.status,
    )}. No partial latest claims were returned${impact.reason ? `: ${escapeHtml(impact.reason)}` : '.'}</p></div>`;
  } else if (impact.items.length === 0) {
    evaluation = '<div class="empty"><p>No lifecycle-published versions with strict validation reports in scope.</p></div>';
  } else {
    evaluation = renderTable(
      [
        'Entity',
        'Publication URN',
        'Bound ontology',
        'Validated at',
        'Assessment',
        'Selection basis',
        'Candidate reports',
        'Skipped reports',
        'Reasons',
        'Selected report',
        'Drift ref',
      ],
      impact.items.map((item) => {
        const href = `/ontology-governance?report_run=1&report_ontology_kind=${encodeURIComponent(
          impact.ontology_kind,
        )}&report_publication_urn=${encodeURIComponent(
          item.publication_urn,
        )}&report_artifact_urn=${encodeURIComponent(item.validation_evidence_artifact_urn)}`;
        const reasonText = [...item.reasons, ...(item.reason ? [item.reason] : [])].join('; ');
        return [
          `<a href="${escapeHtml(entityDetailHref(item.entity_type, item.logical_key))}"><code>${escapeHtml(
            item.logical_key,
          )}@v${escapeHtml(String(item.version))}</code></a>`,
          `<code>${escapeHtml(item.publication_urn)}</code>`,
          `<code>${escapeHtml(item.bound_ontology_version)}</code>`,
          escapeHtml(item.validated_at),
          `<span class="chip">${escapeHtml(item.assessment)}</span>`,
          `<code>${escapeHtml(item.selection_basis)}</code>`,
          `<code>${escapeHtml(String(item.candidate_reports))}</code>`,
          `<code>${escapeHtml(String(item.skipped_reports))}</code>`,
          reasonText ? escapeHtml(reasonText) : '<span class="muted">—</span>',
          `<a href="${escapeHtml(href)}"><code>${escapeHtml(
            item.validation_evidence_artifact_urn,
          )}</code></a>`,
          item.drift_ref
            ? `<code>${escapeHtml(item.drift_ref.bound_ontology_version)}</code> · ${renderDigestValue(
                item.drift_ref.changes_sha256,
              )}`
            : '<span class="muted">—</span>',
        ];
      }),
      '',
      'ontology-latest-impact-table',
    );
  }
  return `<div class="ontology-latest-impact-result">
    ${chips}
    <div class="kv-list">${summaryRows}</div>
    <h3>Per-version latest strict report selection</h3>
    ${evaluation}
  </div>`;
}

export function renderOntologyGovernance(input: {
  current?: OntologyCurrent;
  currentError?: string;
  driftReport?: OntologyDriftReport;
  driftError?: string;
  driftValues?: { base?: string; target?: string };
  impact?: OntologyRecertificationImpact;
  impactError?: string;
  impactValues?: {
    ontologyKind?: string;
    lifecycle?: string;
    entityType?: string;
    base?: string;
    limit?: string;
    offset?: string;
  };
  publishedImpact?: PublishedOntologyImpact;
  reportError?: string;
  reportValues?: { ontologyKind?: string; publicationUrn?: string; artifactUrn?: string; target?: string };
  latestImpact?: LatestPublishedOntologyImpact;
  latestError?: string;
  latestValues?: {
    ontologyKind?: string;
    target?: string;
    entityType?: string;
    limit?: string;
    offset?: string;
  };
  page?: PageChromeInput;
}) {
  const driftValues = input.driftValues ?? {};
  const impactValues = input.impactValues ?? {};
  const reportValues = input.reportValues ?? {};
  const latestValues = input.latestValues ?? {};
  const latestOntologyKindValue =
    latestValues.ontologyKind && ['skill_area', 'registry_shape'].includes(latestValues.ontologyKind)
      ? latestValues.ontologyKind
      : 'skill_area';
  const latestEntityTypeValue =
    latestValues.entityType && ['all', 'skill', 'agent'].includes(latestValues.entityType)
      ? latestValues.entityType
      : 'all';
  const reportOntologyKindValue =
    reportValues.ontologyKind &&
    ['skill_area', 'registry_shape'].includes(reportValues.ontologyKind)
      ? reportValues.ontologyKind
      : 'skill_area';
  const ontologyKindValue =
    impactValues.ontologyKind && ['skill_area', 'registry_shape'].includes(impactValues.ontologyKind)
      ? impactValues.ontologyKind
      : 'skill_area';
  const lifecycleValue =
    impactValues.lifecycle && ['certified', 'deprecated', 'all'].includes(impactValues.lifecycle)
      ? impactValues.lifecycle
      : 'certified';
  const entityTypeValue =
    impactValues.entityType && ['all', 'skill', 'agent'].includes(impactValues.entityType)
      ? impactValues.entityType
      : 'all';

  const currentSection = input.currentError
    ? `<section class="panel">
        <h2>Operator-current declarations</h2>
        <div class="empty"><p>Operator-current declarations unavailable: ${escapeHtml(input.currentError)}</p></div>
      </section>`
    : `<section class="panel">
        <h2>Operator-current declarations</h2>
        <p class="muted">Operator-approved current ontology declarations for each independent ontology kind. Reads are fail-closed: invalid or unverifiable evidence is reported rather than inferred.</p>
        ${ONTOLOGY_KINDS.map((kind) =>
          renderCurrentDeclarationStatus(
            kind,
            input.current?.ontology_current.find((entry) => entry.ontology_kind === kind),
          ),
        ).join('')}
      </section>`;

  return renderPage(
    'Ontology governance',
    `
      <p class="breadcrumb"><a href="/">Home</a> / <a href="/ontology-projects">Ontology</a> / Ontology governance</p>
      <section class="panel">
        <h2>Read-only ontology governance view</h2>
        <p class="hero-sub">Advisory, anonymous read surfaces over the registry's ontology governance GET endpoints: operator-current declarations, structural drift reports, the exact-evidence recertification impact queue, and published validation-report impact.</p>
        <p class="muted">Read-only and advisory: nothing on this page mutates current declarations, writes graph/CAS state, or triggers recertification, certification, or validation. Fail-closed: undeclared, cleared, or invalid operator-current state never falls back to the latest package.</p>
        <p class="button-row">
          <a role="button" class="secondary" href="/ontology-projects">Back to Ontology</a>
        </p>
      </section>
      ${currentSection}
      <section class="panel">
        <h2>Advisory ontology drift</h2>
        <p class="muted">Compare an exact base ontology package to an explicit target or, when the target is omitted, verified operator-current. Advisory only; never writes or gates.</p>
        <form method="get" action="/ontology-governance">
          <input type="hidden" name="drift_run" value="1" />
          <label for="drift_base">Base ontology version (required)</label>
          <input id="drift_base" name="drift_base" type="text" value="${escapeHtml(driftValues.base ?? '')}" placeholder="skill-area/v1" required />
          <label for="drift_target">Target ontology version (optional)</label>
          <input id="drift_target" name="drift_target" type="text" value="${escapeHtml(driftValues.target ?? '')}" placeholder="operator-current when omitted" />
          <button type="submit">Run drift report</button>
        </form>
        ${renderError(input.driftError)}
      </section>
      ${
        input.driftReport
          ? `<section class="panel">
              <h2>Drift report result</h2>
              ${renderDriftReportResult(input.driftReport)}
            </section>`
          : ''
      }
      <section class="panel">
        <h2>Certified / deprecated impact queue</h2>
        <p class="muted">Bounded exact-evidence inspection queue for lifecycle-certified (or opt-in deprecated) skill and agent versions against verified operator-current skill-area or registry-shape ontology. Advisory only; never triggers recertification or validation.</p>
        <form method="get" action="/ontology-governance">
          <input type="hidden" name="impact_run" value="1" />
          <label for="impact_ontology_kind">Ontology kind</label>
          <select id="impact_ontology_kind" name="impact_ontology_kind">
            ${renderSelectOptions(
              [
                ['skill_area', 'skill_area'],
                ['registry_shape', 'registry_shape'],
              ],
              ontologyKindValue,
            )}
          </select>
          <label for="impact_lifecycle">Lifecycle</label>
          <select id="impact_lifecycle" name="impact_lifecycle">
            ${renderSelectOptions(
              [
                ['certified', 'certified'],
                ['deprecated', 'deprecated'],
                ['all', 'all'],
              ],
              lifecycleValue,
            )}
          </select>
          <label for="impact_entity_type">Entity type</label>
          <select id="impact_entity_type" name="impact_entity_type">
            ${renderSelectOptions(
              [
                ['all', 'all'],
                ['skill', 'skill'],
                ['agent', 'agent'],
              ],
              entityTypeValue,
            )}
          </select>
          <label for="impact_base">Base ontology version (optional)</label>
          <input id="impact_base" name="impact_base" type="text" value="${escapeHtml(impactValues.base ?? '')}" placeholder="skill-area/v1" />
          <label for="impact_limit">Limit (1–200, optional)</label>
          <input id="impact_limit" name="impact_limit" type="number" min="1" max="200" step="1" value="${escapeHtml(impactValues.limit ?? '')}" placeholder="25" />
          <label for="impact_offset">Offset (optional)</label>
          <input id="impact_offset" name="impact_offset" type="number" min="0" step="1" value="${escapeHtml(impactValues.offset ?? '')}" placeholder="0" />
          <button type="submit">Run impact queue</button>
        </form>
        ${renderError(input.impactError)}
      </section>
      ${
        input.impact
          ? `<section class="panel">
              <h2>Impact queue result</h2>
              ${renderOntologyImpactResult(input.impact)}
            </section>`
          : ''
      }
      <section class="panel">
        <h2>Published validation-report impact</h2>
        <p class="muted">Inspect one operator-selected exact validation report from a lifecycle-published or lifecycle-deprecated version against verified operator-current or an optional explicit target ontology. Never infers the latest report, validates, certifies, or recertifies.</p>
        <form method="get" action="/ontology-governance">
          <input type="hidden" name="report_run" value="1" />
          <label for="report_ontology_kind">Ontology kind</label>
          <select id="report_ontology_kind" name="report_ontology_kind">
            ${renderSelectOptions(
              [
                ['skill_area', 'skill_area'],
                ['registry_shape', 'registry_shape'],
              ],
              reportOntologyKindValue,
            )}
          </select>
          <label for="report_publication_urn">Publication URN (required)</label>
          <input id="report_publication_urn" name="report_publication_urn" type="text" value="${escapeHtml(
            reportValues.publicationUrn ?? '',
          )}" placeholder="urn:sg:skill-version:skill:demo@v2" required />
          <label for="report_artifact_urn">Validation report artifact URN (required)</label>
          <input id="report_artifact_urn" name="report_artifact_urn" type="text" value="${escapeHtml(
            reportValues.artifactUrn ?? '',
          )}" placeholder="urn:sg:artifact:sha256:..." required />
          <label for="report_target">Target ontology version (optional)</label>
          <input id="report_target" name="report_target" type="text" value="${escapeHtml(
            reportValues.target ?? '',
          )}" placeholder="operator-current when omitted" />
          <button type="submit">Run published-report impact</button>
        </form>
        ${renderError(input.reportError)}
      </section>
      ${
        input.publishedImpact
          ? `<section class="panel">
              <h2>Published-report impact result</h2>
              ${renderPublishedOntologyImpactResult(input.publishedImpact)}
            </section>`
          : ''
      }
      <section class="panel">
        <h2>Latest strict report per published version</h2>
        <p class="muted">Read-only corpus-wide selection of the latest strict validation report per lifecycle-published skill/agent version for verified operator-current or an optional explicit target ontology. Explicitly reports truncation and concurrent_modification without partial latest claims; never writes, validates, certifies, or recertifies.</p>
        <form method="get" action="/ontology-governance">
          <input type="hidden" name="latest_run" value="1" />
          <label for="latest_ontology_kind">Ontology kind</label>
          <select id="latest_ontology_kind" name="latest_ontology_kind">
            ${renderSelectOptions(
              [
                ['skill_area', 'skill_area'],
                ['registry_shape', 'registry_shape'],
              ],
              latestOntologyKindValue,
            )}
          </select>
          <label for="latest_target">Target ontology version (optional)</label>
          <input id="latest_target" name="latest_target" type="text" maxlength="200" value="${escapeHtml(
            latestValues.target ?? '',
          )}" placeholder="operator-current when omitted" />
          <label for="latest_entity_type">Entity type</label>
          <select id="latest_entity_type" name="latest_entity_type">
            ${renderSelectOptions(
              [
                ['all', 'all'],
                ['skill', 'skill'],
                ['agent', 'agent'],
              ],
              latestEntityTypeValue,
            )}
          </select>
          <label for="latest_limit">Limit (1–200, optional)</label>
          <input id="latest_limit" name="latest_limit" type="number" min="1" max="200" step="1" value="${escapeHtml(
            latestValues.limit ?? '',
          )}" placeholder="50" />
          <label for="latest_offset">Offset (optional)</label>
          <input id="latest_offset" name="latest_offset" type="number" min="0" max="100000" step="1" value="${escapeHtml(
            latestValues.offset ?? '',
          )}" placeholder="0" />
          <button type="submit">Run latest-report selection</button>
        </form>
        ${renderError(input.latestError)}
      </section>
      ${
        input.latestImpact
          ? `<section class="panel">
              <h2>Latest-report selection result</h2>
              ${renderLatestPublishedOntologyImpactResult(input.latestImpact)}
            </section>`
          : ''
      }
    `,
    input.page,
  );
}

// --- activity (process/task lineage, roadmap worksession 41) -----------------

function taskTargetCell(task: RegistryTask): string {
  if (task.skill_key) {
    const label = task.version !== undefined ? `${task.skill_key}@v${task.version}` : task.skill_key;
    return `<a href="/skills/${encodeURIComponent(task.skill_key)}">${escapeHtml(label)}</a>`;
  }
  if (task.agent_key) {
    const label = task.version !== undefined ? `${task.agent_key}@v${task.version}` : task.agent_key;
    return `<a href="/agents/${encodeURIComponent(task.agent_key)}">${escapeHtml(label)}</a>`;
  }
  return task.target_urn
    ? `<code>${escapeHtml(task.target_urn)}</code> ${copyButton(task.target_urn)}`
    : '<span class="muted">&#8212;</span>';
}

export function renderActivity(input: {
  tasks: RegistryTask[];
  total: number;
  error?: string;
  paging?: Paging;
  page?: PageChromeInput;
}) {
  const rows = input.tasks.length
    ? renderTable(
        ['When', 'Operation', 'Target', 'Actor', 'Status'],
        input.tasks.map((task) => [
          escapeHtml((task.occurred_at ?? '').replace('T', ' ').slice(0, 19)),
          `<a href="/activity/${encodeURIComponent(task.urn)}"><code>${escapeHtml(task.operation)}</code></a>`,
          taskTargetCell(task),
          escapeHtml(task.author),
          escapeHtml(task.status),
        ]),
      )
    : '<div class="empty"><p>No lifecycle activity recorded yet.</p></div>';
  return renderPage(
    'Activity',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Activity</p>
      ${input.error ? `<div class="empty"><p>Activity unavailable: ${escapeHtml(input.error)}</p></div>` : ''}
      <section class="panel">
        <h2>Lifecycle tasks</h2>
        <p class="muted">Every lifecycle operation (draft, validate, review, publish, certify, …) is a
        recorded task with its target, actors, and used evidence — the process lineage behind each
        version. ${input.total} task${input.total === 1 ? '' : 's'} recorded.</p>
        ${rows}
        ${renderPager(input.paging)}
      </section>
    `,
    input.page,
  );
}

export function renderTaskDetail(input: { task: RegistryTask; page?: PageChromeInput }) {
  const task = input.task;
  const agents = task.agents.length
    ? renderTable(
        ['Agent', 'Role'],
        task.agents.map((agent) => [
          `${escapeHtml(agent.agent_name ?? agent.urn)} ${copyButton(agent.urn)}`,
          escapeHtml(agent.role ?? ''),
        ]),
      )
    : '<p class="muted">No associated agents recorded.</p>';
  const used = task.used.length
    ? renderTable(
        ['Entity', 'Type'],
        task.used.map((entity) => [
          `<code>${escapeHtml(entity.urn)}</code> ${copyButton(entity.urn)}`,
          escapeHtml(entity.entity_type ?? ''),
        ]),
      )
    : '<p class="muted">No used evidence recorded.</p>';
  return renderPage(
    `Task ${task.operation}`,
    `
      <p class="breadcrumb"><a href="/activity">← Back to activity</a></p>
      <section class="panel">
        <h2>Summary</h2>
        <ul class="summary-list">
          <li>operation:${escapeHtml(task.operation)}</li>
          <li>status:${escapeHtml(task.status)}</li>
          <li>actor:${escapeHtml(task.author)}</li>
          ${task.occurred_at ? `<li>at:${escapeHtml(task.occurred_at)}</li>` : ''}
          ${task.version !== undefined ? `<li>version:${escapeHtml(String(task.version))}</li>` : ''}
          ${task.approved_by ? `<li>approved_by:${escapeHtml(task.approved_by)}</li>` : ''}
          ${task.approved_role ? `<li>approved_role:${escapeHtml(task.approved_role)}</li>` : ''}
          ${task.policy_version ? `<li>policy:${escapeHtml(task.policy_version)}</li>` : ''}
        </ul>
        <p class="detail-urn">Task URN <code>${escapeHtml(task.urn)}</code> ${copyButton(task.urn)}</p>
        ${task.note ? `<p class="detail-desc">${escapeHtml(task.note)}</p>` : ''}
        <h2>Target</h2>
        <p>${taskTargetCell(task)}</p>
      </section>
      <section class="panel">
        <h2>Actors</h2>
        ${agents}
      </section>
      <section class="panel">
        <h2>Used evidence</h2>
        ${used}
      </section>
    `,
    input.page,
  );
}

// --- policy playground (build plan 3.3c) -------------------------------------

// Compact gate-hints summary for one publication version: which gates the
// bound policy configures, which would block publish/certify, and why.
// Renders nothing when hints are unavailable (best-effort enrichment).
function renderGateHintsPanel(hints: PublicationGateHints | null | undefined) {
  if (!hints) return '';
  const applicable = hints.gates.filter((hint) => hint.applicable);
  const summary = `
    <div class="detail-chips">
      <span class="muted">Gate hints${hints.policy_version ? ` (policy ${escapeHtml(hints.policy_version)})` : ''}:</span>
      <span class="chip">publish: ${hints.would_publish ? 'clear' : 'blocked'}</span>
      <span class="chip">certify: ${hints.would_certify ? 'clear' : 'blocked'}</span>
    </div>`;
  if (applicable.length === 0) {
    return `<div class="gate-hints">${summary}<p class="muted">No publish/certify gates configured by the bound policy.</p></div>`;
  }
  const items = applicable
    .map(
      (hint) =>
        `<li>${hint.satisfied ? '&#10003;' : '&#10007;'} <code>${escapeHtml(hint.gate)}</code> (${escapeHtml(
          hint.operation,
        )}) — ${escapeHtml(hint.reason)}</li>`,
    )
    .join('');
  return `<div class="gate-hints">${summary}<ul class="summary-list">${items}</ul></div>`;
}

function renderPolicySimulationResult(result: PolicySimulationResult) {
  const failing = result.targets.filter((target) => !target.found || !target.conforms);
  const digest = result.policy_package_sha256
    ? ` · digest <code>${escapeHtml(result.policy_package_sha256.slice(0, 12))}&#8230;</code>`
    : '';
  const cards = result.targets
    .map((target) => {
      const state = !target.found ? 'not found' : target.conforms ? 'conforms' : 'failing';
      const failures = target.failures.length
        ? `<ul class="summary-list">${target.failures.map((failure) => `<li>${escapeHtml(failure)}</li>`).join('')}</ul>`
        : '';
      const violations = target.violations.length
        ? renderTable(
            ['Severity', 'Message', 'Path', 'Constraint', 'Shape'],
            target.violations.map((violation) => [
              escapeHtml(violation.severity),
              escapeHtml(violation.message),
              escapeHtml(violation.resultPath ?? ''),
              escapeHtml(violation.sourceConstraintComponent),
              `<code>${escapeHtml(violation.sourceShape)}</code>`,
            ]),
          )
        : '';
      const policy = target.policy
        ? `<p class="muted">Policy layer: resolved=${target.policy.resolved ? 'yes' : 'no'}${
            target.policy.shapes_format ? ` · format ${escapeHtml(target.policy.shapes_format)}` : ''
          }${target.policy.engine ? ` · engine ${escapeHtml(target.policy.engine)}` : ''}${
            target.policy.shapes_sha256
              ? ` · shapes <code>${escapeHtml(target.policy.shapes_sha256.slice(0, 12))}&#8230;</code>`
              : ''
          }</p>`
        : '';
      return `
        <section class="panel">
          <h3><code>${escapeHtml(target.publication_urn)}</code> — ${escapeHtml(state)}</h3>
          ${failures}
          ${violations}
          ${policy}
        </section>`;
    })
    .join('');
  const verdict = result.conforms
    ? 'all targets conform'
    : `${failing.length} of ${result.targets.length} target(s) failing`;
  return `
    <section class="panel">
      <h2>Simulation result — <code>${escapeHtml(result.policy_version)}</code></h2>
      <p><strong>Verdict:</strong> ${escapeHtml(verdict)}${digest}</p>
      <p class="muted">Dry run: no validation reports, governance artifacts, tasks, events, or version writes were recorded.</p>
    </section>
    ${cards}`;
}

export function renderPolicyPlayground(input: {
  policies: PolicyPackageDetails[];
  result?: PolicySimulationResult;
  error?: string;
  values?: { policy_version?: string; publication_urns?: string };
  canSimulate?: boolean;
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const options = input.policies
    .map(
      (policy) =>
        `<option value="${escapeHtml(policy.policy_version)}"${
          values.policy_version === policy.policy_version ? ' selected' : ''
        }>${escapeHtml(policy.policy_version)} (${escapeHtml(policy.shapes_format)})</option>`,
    )
    .join('');
  const policyField = input.policies.length
    ? `<label for="policy_version">Policy package</label>
       <select id="policy_version" name="policy_version" required>${options}</select>`
    : '<p class="muted">No policy packages are registered yet. Register one via <code>POST /v1/policy-packages</code> first.</p>';
  const signInNotice = input.canSimulate
    ? ''
    : '<p class="muted">Sign in with an API bearer token to run simulations.</p>';

  return renderPage(
    'Policy playground',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Policy playground</p>
      ${renderError(input.error)}
      <section class="panel">
        <h2>Dry-run a policy</h2>
        <p class="muted">Run a registered policy package against selected publication versions and see the
        standard verdicts — with zero lifecycle side effects. Try a policy (or a specific shape change)
        before binding it or attempting publish/certify.</p>
        ${signInNotice}
        <form method="post" action="/policy-playground">
          ${csrfHiddenField(input.page)}
          ${policyField}
          <label for="publication_urns">Publication URNs (one per line, up to 25)</label>
          <textarea id="publication_urns" name="publication_urns" rows="6" placeholder="urn:sg:skill-version:skill:example@v1">${escapeHtml(
            values.publication_urns ?? '',
          )}</textarea>
          <button type="submit"${input.policies.length && input.canSimulate ? '' : ' disabled'}>Simulate</button>
        </form>
      </section>
      ${input.result ? renderPolicySimulationResult(input.result) : ''}
    `,
    input.page,
  );
}

function renderWebhookValueList(values: string[], emptyLabel: string): string {
  if (values.length === 0) {
    return `<span class="muted">${escapeHtml(emptyLabel)}</span>`;
  }
  return values
    .map((value) => `<span class="chip"><code>${escapeHtml(value)}</code></span>`)
    .join(' ');
}

function renderWebhookEnabledBadge(enabled: boolean): string {
  return `<span class="state-badge ${enabled ? 'published' : 'revoked'}">${enabled ? 'enabled' : 'disabled'}</span>`;
}

function renderWebhookDeliveryStatus(status: WebhookDelivery['status']): string {
  const tone = status === 'succeeded' ? 'published' : status === 'dead' ? 'revoked' : 'pending';
  return `<span class="state-badge ${tone}">${escapeHtml(status)}</span>`;
}

function renderWebhookSubscriptionDetail(subscription: WebhookSubscription): string {
  return `
    <section class="panel">
      <div class="version-head">
        <h2>Selected subscription <code>${escapeHtml(subscription.subscription_id)}</code></h2>
        ${renderWebhookEnabledBadge(subscription.enabled)}
      </div>
      <div class="kv">
        ${kvRow('Subscription ID', `<code>${escapeHtml(subscription.subscription_id)}</code> ${copyButton(subscription.subscription_id)}`)}
        ${kvRow('Subscription URN', `<code>${escapeHtml(subscription.subscription_urn)}</code> ${copyButton(subscription.subscription_urn)}`)}
        ${kvRow('Endpoint URL', escapeHtml(subscription.endpoint_url))}
        ${kvRow('Event types', renderWebhookValueList(subscription.event_types, '—'))}
        ${kvRow('Publication URN filters', renderWebhookValueList(subscription.publication_urns, 'all'))}
        ${kvRow('Logical key filters', renderWebhookValueList(subscription.logical_keys, 'all'))}
        ${kvRow('Enabled', escapeHtml(String(subscription.enabled)))}
        ${kvRow('Cursor position', `<code>${escapeHtml(String(subscription.cursor_position))}</code>`)}
        ${kvRow('Created', `${escapeHtml(subscription.created_at)} · ${escapeHtml(subscription.created_by)}`)}
        ${kvRow('Updated', escapeHtml(subscription.updated_at))}
      </div>
      <p class="button-row">
        <a role="button" class="secondary" href="/webhooks">Clear selection</a>
      </p>
    </section>`;
}

export function renderWebhooks(input: {
  subscriptions?: WebhookSubscription[];
  selectedSubscription?: WebhookSubscription;
  deliveries?: WebhookDelivery[];
  error?: string;
  values?: { subscriptionId?: string; limit?: string; offset?: string };
  canInspect?: boolean;
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const intro = `
    <section class="panel">
      <h2>Read-only webhook delivery inspection</h2>
      <p class="hero-sub">Inspect signed-webhook subscriptions, resume cursors, and durable delivery generations through the authenticated management-plane GET routes.</p>
      <p class="muted">The HMAC signing secret is never returned or rendered. Creating, updating, disabling, draining, and replaying remain API-only; no write or replay controls are exposed here.</p>
      ${
        input.canInspect
          ? `<form method="get" action="/webhooks">
              <label for="webhook-subscription-id">Subscription ID (optional, 1–64 characters)</label>
              <input id="webhook-subscription-id" name="subscription_id" type="text" maxlength="64" value="${escapeHtml(
                values.subscriptionId ?? '',
              )}" placeholder="revocations" />
              <label for="webhook-limit">Delivery limit (1–200)</label>
              <input id="webhook-limit" name="limit" type="number" min="1" max="200" step="1" value="${escapeHtml(
                values.limit ?? '',
              )}" placeholder="50" />
              <label for="webhook-offset">Delivery offset</label>
              <input id="webhook-offset" name="offset" type="number" min="0" step="1" value="${escapeHtml(
                values.offset ?? '',
              )}" placeholder="0" />
              <button type="submit">Inspect</button>
            </form>`
          : '<p class="muted">Sign in with an API bearer token to inspect webhook subscriptions and deliveries.</p>'
      }
    </section>`;

  const subscriptions = input.subscriptions;
  const subscriptionsRows = (subscriptions ?? []).map((subscription) => {
    const href = `/webhooks?subscription_id=${encodeURIComponent(subscription.subscription_id)}`;
    const filters = [
      subscription.publication_urns.length > 0
        ? `<div><span class="muted">publications:</span> ${subscription.publication_urns
            .map((value) => `<code>${escapeHtml(value)}</code>`)
            .join(', ')}</div>`
        : '',
      subscription.logical_keys.length > 0
        ? `<div><span class="muted">logical keys:</span> ${subscription.logical_keys
            .map((value) => `<code>${escapeHtml(value)}</code>`)
            .join(', ')}</div>`
        : '',
    ].join('');
    return [
      `<a href="${escapeHtml(href)}"><code>${escapeHtml(subscription.subscription_id)}</code></a><div class="muted"><code>${escapeHtml(subscription.subscription_urn)}</code></div>`,
      escapeHtml(subscription.endpoint_url),
      renderWebhookValueList(subscription.event_types, '—'),
      filters || '<span class="muted">all</span>',
      renderWebhookEnabledBadge(subscription.enabled),
      `<code>${escapeHtml(String(subscription.cursor_position))}</code>`,
      escapeHtml(subscription.updated_at),
    ];
  });
  const subscriptionsSection =
    subscriptions === undefined
      ? ''
      : `<section class="panel">
          <h2>Subscriptions</h2>
          <p class="muted">${escapeHtml(String(subscriptions.length))} subscription${
            subscriptions.length === 1 ? '' : 's'
          } returned (bounded to 200). Select a subscription ID to inspect its cursor and delivery history.</p>
          ${
            subscriptions.length === 0
              ? '<div class="empty"><p>No webhook subscriptions are configured.</p></div>'
              : renderTable(
                  ['Subscription', 'Endpoint', 'Event types', 'Filters', 'Enabled', 'Cursor', 'Updated'],
                  subscriptionsRows,
                  '',
                  'webhook-subscriptions-table',
                )
          }
        </section>`;

  const selected = input.selectedSubscription;
  const subscriptionDetail = selected ? renderWebhookSubscriptionDetail(selected) : '';
  const deliveries = input.deliveries;
  const deliveryRows = (deliveries ?? []).map((delivery) => {
    const event = delivery.event;
    const timestamp = (label: string, value: string | undefined) =>
      value ? `<div>${escapeHtml(label)} <code>${escapeHtml(value)}</code></div>` : '';
    const deliveryCell = `<code>${escapeHtml(delivery.delivery_id)}</code> ${copyButton(
      delivery.delivery_id,
    )}<div class="muted">generation ${escapeHtml(String(delivery.generation))}${
      delivery.replay_of_delivery_urn
        ? ` · replay of <code>${escapeHtml(delivery.replay_of_delivery_urn)}</code>`
        : ''
    }</div>`;
    return [
      deliveryCell,
      renderWebhookDeliveryStatus(delivery.status),
      `<code>${escapeHtml(String(delivery.attempt_count))}/${escapeHtml(String(delivery.max_attempts))}</code>`,
      `<span class="chip">${escapeHtml(event.event_type)}</span> <span class="muted">#${escapeHtml(
        String(event.position),
      )}</span><div class="muted"><code>${escapeHtml(event.publication_urn)}</code></div><div class="muted">${escapeHtml(
        event.occurred_at,
      )}</div>`,
      delivery.last_http_status !== undefined
        ? `<code>${escapeHtml(String(delivery.last_http_status))}</code>`
        : '<span class="muted">—</span>',
      delivery.last_error_code
        ? `<code>${escapeHtml(delivery.last_error_code)}</code>`
        : '<span class="muted">—</span>',
      `<div>created <code>${escapeHtml(delivery.created_at)}</code></div>${timestamp(
        'last attempt',
        delivery.last_attempt_at,
      )}${timestamp('delivered', delivery.delivered_at)}<div>next attempt <code>${escapeHtml(
        delivery.next_attempt_at,
      )}</code></div>`,
    ];
  });
  const deliveriesSection =
    selected && deliveries !== undefined
      ? `<section class="panel">
          <h2>Deliveries for <code>${escapeHtml(selected.subscription_id)}</code></h2>
          <p class="muted">Durable delivery generations and attempt state (limit up to 200, default 50; offset). Read-only: no drain, retry, or replay controls are exposed here.</p>
          ${
            deliveries.length === 0
              ? '<div class="empty"><p>No delivery attempts recorded for this subscription.</p></div>'
              : renderTable(
                  ['Delivery', 'Status', 'Attempts', 'Event', 'HTTP', 'Error', 'Timestamps'],
                  deliveryRows,
                  '',
                  'webhook-deliveries-table',
                )
          }
        </section>`
      : '';

  return renderPage(
    'Webhooks',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Webhooks</p>
      ${renderError(input.error)}
      ${intro}
      ${subscriptionsSection}
      ${subscriptionDetail}
      ${deliveriesSection}
    `,
    input.page,
  );
}

function renderTrustStatusBadge(status: string): string {
  const tone = status === 'trusted' ? 'published' : status === 'revoked' ? 'revoked' : 'draft';
  return `<span class="state-badge ${tone}">${escapeHtml(status)}</span>`;
}

function renderTrustRootAttentionReason(
  reason: TrustRootPosture['attention'][number]['reason'],
): string {
  const critical =
    reason === 'expired' || reason === 'revoked' || reason === 'superseded_without_successor';
  return `<span class="chip${critical ? ' chip-attention' : ' chip-warn'}">${escapeHtml(reason)}</span>`;
}

export function renderTrustRoots(input: {
  posture?: TrustRootPosture;
  error?: string;
  filters?: { expiringWithinDays?: string };
  page?: PageChromeInput;
}) {
  const filters = input.filters ?? {};
  const posture = input.posture;
  const filterForm = `
    <section class="panel">
      <h2>Trust-root posture</h2>
      <p class="hero-sub">Read-only view over <code>GET /v1/public-keys/trust-root-posture</code>: every registered public key's trust status, validity window, rotation chain, and rotation evidence, plus the expiring/expired/revoked/superseded attention list.</p>
      <p class="muted">Nothing on this page registers, rotates, revokes, or writes keys; no write or key-management controls are exposed.</p>
      <form method="get" action="/trust-roots">
        <label for="trust-root-expiring-within-days">Expiry window (days, 1–365)</label>
        <input id="trust-root-expiring-within-days" name="expiring_within_days" type="number" min="1" max="365" step="1" value="${escapeHtml(
          filters.expiringWithinDays ?? '',
        )}" placeholder="30" />
        <div class="button-row">
          <button type="submit">Apply window</button>
          <a role="button" class="secondary" href="/trust-roots">Reset window</a>
        </div>
      </form>
    </section>`;
  const summaryChips = posture
    ? `<div class="graph-meta">
        <span class="chip">Evaluated: ${escapeHtml(posture.evaluated_at)}</span>
        <span class="chip">Window: ${escapeHtml(String(posture.expiring_within_days))} day(s)</span>
        <span class="chip">Keys: ${escapeHtml(String(posture.keys.length))}</span>
        <span class="chip${posture.attention.length > 0 ? ' chip-attention' : ''}">Attention: ${escapeHtml(
          String(posture.attention.length),
        )}</span>
      </div>`
    : '';
  const attentionSection = posture
    ? `<section class="panel">
        <h2>Attention list</h2>
        <p class="muted">Keys requiring operator attention for the selected expiry window: expiring soon, expired, revoked, or superseded without a live trusted successor.</p>
        ${
          posture.attention.length === 0
            ? '<div class="empty"><p>No trust-root attention items for this window.</p></div>'
            : renderTable(
                ['Key', 'Reason', 'Detail'],
                posture.attention.map((item) => [
                  `<code>${escapeHtml(item.key_ref)}</code> ${copyButton(item.key_ref)}`,
                  renderTrustRootAttentionReason(item.reason),
                  escapeHtml(item.detail),
                ]),
                '',
                'trust-root-attention-table',
              )
        }
      </section>`
    : '';
  const keysSection = posture
    ? `<section class="panel">
        <h2>Public keys</h2>
        <p class="muted">${escapeHtml(String(posture.keys.length))} registered public key${
          posture.keys.length === 1 ? '' : 's'
        } sorted by <code>key_ref</code>. Days until expiry is negative once the validity window has passed; periods are unbounded when no <code>valid_to</code> is recorded, and days until expiry is shown as — when no expiry can be computed.</p>
        ${
          posture.keys.length === 0
            ? '<div class="empty"><p>No public keys are registered.</p></div>'
            : renderTable(
                [
                  'Key',
                  'Algorithm',
                  'Status',
                  'Owner',
                  'Validity',
                  'Days until expiry',
                  'Rotation chain',
                  'Rotation evidence',
                ],
                posture.keys.map((key) => {
                  const statusDetail = key.revoked_at
                    ? `<div class="muted">revoked ${escapeHtml(key.revoked_at)}</div>`
                    : key.superseded_at
                      ? `<div class="muted">superseded ${escapeHtml(key.superseded_at)}</div>`
                      : '';
                  const validity =
                    [
                      key.valid_from
                        ? `<div>from <code>${escapeHtml(key.valid_from)}</code></div>`
                        : '',
                      key.valid_to
                        ? `<div>to <code>${escapeHtml(key.valid_to)}</code></div>`
                        : '',
                    ].join('') || '<span class="muted">unbounded</span>';
                  const chain =
                    [
                      key.supersedes_key_ref
                        ? `<div>supersedes <code>${escapeHtml(key.supersedes_key_ref)}</code></div>`
                        : '',
                      key.superseded_by_key_ref
                        ? `<div>superseded by <code>${escapeHtml(key.superseded_by_key_ref)}</code></div>`
                        : '',
                    ].join('') || '<span class="muted">—</span>';
                  const evidence =
                    key.rotation_evidence.length === 0
                      ? '<span class="muted">—</span>'
                      : key.rotation_evidence
                          .map(
                            (artifact) =>
                              `<div><code>${escapeHtml(artifact.artifact_urn)}</code> ${copyButton(
                                artifact.artifact_urn,
                              )}</div><div class="muted">${renderDigestValue(
                                artifact.sha256,
                              )} · ${escapeHtml(artifact.rotated_at)}</div>`,
                          )
                          .join('');
                  const keyHref = `/public-keys?key_ref=${encodeQueryComponent(key.key_ref)}`;
                  return [
                    `<a href="${escapeHtml(keyHref)}"><code>${escapeHtml(key.key_ref)}</code></a> ${copyButton(
                      key.key_ref,
                    )}<div class="muted"><code>${escapeHtml(key.key_urn)}</code></div>`,
                    `<code>${escapeHtml(key.algorithm)}</code>`,
                    `${renderTrustStatusBadge(key.trust_status)}${statusDetail}`,
                    renderNullableText(key.owner),
                    validity,
                    key.days_until_expiry === null
                      ? '<span class="muted">—</span>'
                      : `<code>${escapeHtml(String(key.days_until_expiry))}</code>`,
                    chain,
                    evidence,
                  ];
                }),
                '',
                'trust-root-keys-table',
              )
        }
      </section>`
    : '';
  return renderPage(
    'Trust roots',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Trust roots</p>
      ${renderError(input.error)}
      ${filterForm}
      ${summaryChips}
      ${attentionSection}
      ${keysSection}
    `,
    input.page,
  );
}

function renderTransparencyOptionalBoolean(value: boolean | null | undefined): string {
  return value === undefined || value === null
    ? '<span class="muted">—</span>'
    : `<code>${escapeHtml(String(value))}</code>`;
}

function renderTransparencyVerificationStatus(
  status: TransparencyLogVerification['verification_status'],
): string {
  const tone =
    status === 'verified'
      ? 'published'
      : status === 'missing_checkpoint' || status === 'missing_checkpoint_key'
        ? 'pending'
        : 'revoked';
  return `<span class="state-badge ${tone}">${escapeHtml(status)}</span>`;
}

function renderTransparencyWitnessStatus(
  status: TransparencyWitnessCheck['verification_status'],
): string {
  const tone =
    status === 'verified'
      ? 'published'
      : status === 'cryptographic_failure'
        ? 'revoked'
        : 'pending';
  return `<span class="state-badge ${tone}">${escapeHtml(status)}</span>`;
}

function renderTransparencyCheckpointSummary(checkpoint: TransparencyLogCheckpoint): string {
  return `<div class="kv">
    ${kvRow('Tree size', `<code>${escapeHtml(String(checkpoint.tree_size))}</code>`)}
    ${kvRow('Root hash', `<code>${escapeHtml(checkpoint.root_hash)}</code> ${copyButton(checkpoint.root_hash)}`)}
    ${kvRow('Checkpoint artifact', `<code>${escapeHtml(checkpoint.checkpoint_artifact_urn)}</code> ${copyButton(checkpoint.checkpoint_artifact_urn)}`)}
    ${kvRow('SHA-256', renderDigestValue(checkpoint.sha256))}
    ${kvRow('Checkpoint signature valid', renderTransparencyOptionalBoolean(checkpoint.checkpoint_signature_valid))}
    ${kvRow('Append-only verified', renderTransparencyOptionalBoolean(checkpoint.append_only_verified))}
    ${kvRow('Witness quorum satisfied', renderTransparencyOptionalBoolean(checkpoint.witness_quorum_satisfied))}
  </div>`;
}

function renderTransparencyLogPanel(input: {
  selectedLog: TransparencyLogDetails;
  fallbackLogId: string;
}): string {
  const details = input.selectedLog;
  const properties = details.transparency_log.properties;
  const rawLogId = properties['log_id'];
  const logId =
    typeof rawLogId === 'string' && rawLogId.length > 0
      ? rawLogId
      : input.fallbackLogId || details.transparency_log.urn;
  const rawTrustStatus = properties['trust_status'];
  const trustStatus =
    typeof rawTrustStatus === 'string' && rawTrustStatus.length > 0
      ? rawTrustStatus
      : undefined;
  const checkpointKey = details.checkpoint_key
    ? `<div class="kv">
        ${kvRow('Checkpoint key ref', `<code>${escapeHtml(details.checkpoint_key.key_ref)}</code> ${copyButton(details.checkpoint_key.key_ref)}`)}
        ${kvRow('Checkpoint key URN', `<code>${escapeHtml(details.checkpoint_key.key_urn)}</code> ${copyButton(details.checkpoint_key.key_urn)}`)}
      </div>`
    : '<p class="muted">No checkpoint key linked.</p>';
  const currentCheckpoint = details.current_checkpoint
    ? renderTransparencyCheckpointSummary(details.current_checkpoint)
    : '<p class="muted">No current checkpoint recorded.</p>';
  const witnesses =
    details.witnesses.length === 0
      ? '<div class="empty"><p>No witnesses attached.</p></div>'
      : renderTable(
          ['Witness', 'Key ref', 'Trust status', 'Witness URN'],
          details.witnesses.map((witness) => [
            `<code>${escapeHtml(witness.witness_id)}</code>`,
            `<code>${escapeHtml(witness.key_ref)}</code>`,
            `${
              witness.trust_status
                ? renderTrustStatusBadge(witness.trust_status)
                : '<span class="muted">—</span>'
            }${
              witness.revoked_at || witness.revoked_by || witness.revoked_reason
                ? `<div class="muted">${
                    [
                      witness.revoked_at ? `revoked ${escapeHtml(witness.revoked_at)}` : null,
                      witness.revoked_by ? `by ${escapeHtml(witness.revoked_by)}` : null,
                      witness.revoked_reason ? escapeHtml(witness.revoked_reason) : null,
                    ]
                      .filter((part): part is string => Boolean(part))
                      .join(' · ')
                  }</div>`
                : ''
            }`,
            `<code>${escapeHtml(witness.witness_urn)}</code> ${copyButton(witness.witness_urn)}`,
          ]),
          '',
          'transparency-witnesses-table',
        );
  return `
    <section class="panel">
      <div class="version-head">
        <h2>Selected transparency log <code>${escapeHtml(logId)}</code></h2>
        ${trustStatus ? renderTrustStatusBadge(trustStatus) : ''}
      </div>
      <p class="detail-urn">Log URN <code>${escapeHtml(details.transparency_log.urn)}</code> ${copyButton(details.transparency_log.urn)}</p>
      <h3>Checkpoint key</h3>
      ${checkpointKey}
      <h3>Log properties</h3>
      ${renderPropertiesTable(properties)}
      <h3>Current checkpoint</h3>
      ${currentCheckpoint}
      <h3>Witnesses</h3>
      ${witnesses}
      <h3>Witness policy</h3>
      ${
        details.witness_policy
          ? `<div class="kv">
        ${kvRow('policy_version', `<code>${escapeHtml(String(details.witness_policy.policy_version))}</code>`)}
        ${kvRow('required_quorum', `<code>${escapeHtml(String(details.witness_policy.policy.required_quorum))}</code>`)}
        ${kvRow('allowed_witness_ids', renderSimpleTextList(details.witness_policy.policy.allowed_witness_ids))}
        ${kvRow('allowed_witness_algorithms', renderSimpleTextList(details.witness_policy.policy.allowed_witness_algorithms))}
        ${kvRow('max_checkpoint_age_seconds', details.witness_policy.policy.max_checkpoint_age_seconds === null ? '<span class="muted">—</span>' : `<code>${escapeHtml(String(details.witness_policy.policy.max_checkpoint_age_seconds))}</code>`)}
        ${kvRow('policy_sha256', renderDigestValue(details.witness_policy.sha256))}
      </div>`
          : '<div class="empty"><p>No witness policy recorded.</p></div>'
      }
      <p class="button-row">
        <a role="button" class="secondary" href="/transparency">Clear selection</a>
      </p>
    </section>`;
}

function renderTransparencyVerificationPanel(verification: TransparencyLogVerification): string {
  const witnessChecks =
    verification.witness_checks.length === 0
      ? '<div class="empty"><p>No witness checks recorded.</p></div>'
      : renderTable(
          [
            'Witness',
            'Status',
            'Trusted witness',
            'Trusted key',
            'Signature valid',
            'Note cosignature',
          ],
          verification.witness_checks.map((check) => [
            `<code>${escapeHtml(check.witness_id)}</code>`,
            renderTransparencyWitnessStatus(check.verification_status),
            renderTransparencyOptionalBoolean(check.trusted_witness_resolved),
            renderTransparencyOptionalBoolean(check.trusted_key_resolved),
            renderTransparencyOptionalBoolean(check.signature_valid),
            renderTransparencyOptionalBoolean(check.note_cosignature_verified),
          ]),
          '',
          'transparency-witness-checks-table',
        );
  const checkpointHistory =
    verification.checkpoint_history.length === 0
      ? '<div class="empty"><p>No checkpoint history recorded.</p></div>'
      : renderTable(
          [
            'Tree size',
            'Root hash',
            'Checkpoint artifact',
            'Signature valid',
            'Append-only',
            'Witness quorum',
          ],
          verification.checkpoint_history.map((checkpoint) => [
            `<code>${escapeHtml(String(checkpoint.tree_size))}</code>`,
            renderDigestValue(checkpoint.root_hash),
            `<code>${escapeHtml(checkpoint.checkpoint_artifact_urn)}</code> ${copyButton(checkpoint.checkpoint_artifact_urn)}`,
            renderTransparencyOptionalBoolean(checkpoint.checkpoint_signature_valid),
            renderTransparencyOptionalBoolean(checkpoint.append_only_verified),
            renderTransparencyOptionalBoolean(checkpoint.witness_quorum_satisfied),
          ]),
          '',
          'transparency-checkpoint-history-table',
        );
  const chain = verification.checkpoint_chain;
  const checkpointChainEntries =
    chain.entries.length === 0
      ? '<p class="muted">No checkpoints in chain.</p>'
      : renderTable(
          [
            'Tree size',
            'Root hash',
            'Checkpoint artifact',
            'Body binding verified',
            'Signature verified',
          ],
          chain.entries.map((entry) => [
            `<code>${escapeHtml(String(entry.tree_size))}</code>`,
            renderDigestValue(entry.root_hash),
            `<code>${escapeHtml(entry.checkpoint_artifact_urn)}</code> ${copyButton(entry.checkpoint_artifact_urn)}`,
            renderTransparencyOptionalBoolean(entry.body_binding_verified),
            renderTransparencyOptionalBoolean(entry.checkpoint_signature_verified),
          ]),
          '',
          'transparency-checkpoint-chain-entries-table',
        );
  const checkpointChainLinks =
    chain.links.length === 0
      ? '<p class="muted">No checkpoint transitions recorded.</p>'
      : renderTable(
          [
            'From tree size',
            'To tree size',
            'Relation',
            'Root consistent',
            'Consistency proof',
            'Proof verified',
            'Reason',
          ],
          chain.links.map((link) => [
            `<code>${escapeHtml(String(link.from_tree_size))}</code>`,
            `<code>${escapeHtml(String(link.to_tree_size))}</code>`,
            `<span class="chip">${escapeHtml(link.relation)}</span>`,
            renderTransparencyOptionalBoolean(link.root_consistent),
            link.consistency_proof_artifact_urn
              ? `<code>${escapeHtml(link.consistency_proof_artifact_urn)}</code>`
              : '<span class="muted">—</span>',
            renderTransparencyOptionalBoolean(link.consistency_proof_verified),
            renderNullableText(link.reason),
          ]),
          '',
          'transparency-checkpoint-chain-links-table',
        );
  const disagreements =
    verification.disagreements.length === 0
      ? '<p class="muted">No disagreements recorded.</p>'
      : renderTable(
          ['Kind', 'Reason', 'Occurred', 'Tree size', 'Left checkpoint', 'Right checkpoint'],
          verification.disagreements.map((disagreement) => [
            `<span class="chip">${escapeHtml(disagreement.kind)}</span>`,
            escapeHtml(disagreement.reason),
            renderNullableText(disagreement.occurred_at),
            disagreement.tree_size === undefined
              ? '<span class="muted">—</span>'
              : `<code>${escapeHtml(String(disagreement.tree_size))}</code>`,
            `<code>${escapeHtml(disagreement.left_checkpoint_artifact_urn)}</code>`,
            `<code>${escapeHtml(disagreement.right_checkpoint_artifact_urn)}</code>`,
          ]),
          '',
          'transparency-disagreements-table',
        );
  const renderNumberList = (values: number[]) =>
    values.length === 0
      ? '<span class="muted">—</span>'
      : values.map((value) => `<code>${escapeHtml(String(value))}</code>`).join(', ');
  const renderTextList = (values: string[]) =>
    values.length === 0
      ? '<span class="muted">—</span>'
      : values.map((value) => `<code>${escapeHtml(value)}</code>`).join(', ');
  const observationProvenance =
    verification.observation_provenance.length === 0
      ? '<p class="muted">No observation sources recorded.</p>'
      : renderTable(
          [
            'Source',
            'Observations',
            'Distinct roots',
            'Tree sizes',
            'Latest',
            'Source channels',
            'Observer IDs',
            'Observer types',
            'Conflict tree sizes',
            'Equivocation',
            'Regression',
          ],
          verification.observation_provenance.map((source) => [
            `<code>${escapeHtml(source.source_key)}</code>`,
            `<code>${escapeHtml(String(source.observations))}</code>`,
            `<code>${escapeHtml(String(source.distinct_roots))}</code>`,
            renderNumberList(source.tree_sizes),
            `<code>${escapeHtml(String(source.latest_tree_size))}</code> <span class="muted">${escapeHtml(source.latest_observed_at)}</span><div>${renderDigestValue(source.latest_root_hash)}</div><div class="muted"><code>${escapeHtml(source.latest_observation_artifact_urn)}</code></div>`,
            renderTextList(source.source_channels),
            renderTextList(source.observer_ids),
            renderTextList(source.observer_types),
            renderNumberList(source.conflicting_tree_sizes),
            renderTransparencyOptionalBoolean(source.equivocation_detected),
            renderTransparencyOptionalBoolean(source.regression_detected),
          ]),
          '',
          'transparency-observation-provenance-table',
        );
  const splitView = verification.split_view;
  const splitViewList = (values: Array<string | number>) =>
    renderTextList(values.map((value) => String(value)));
  return `
    <section class="panel">
      <div class="version-head">
        <h2>Verification verdict</h2>
        ${renderTransparencyVerificationStatus(verification.verification_status)}
      </div>
      <p class="muted">Verdict computed on read from <code>GET /v1/transparency-logs/{logId}/verification</code>; read-only display, nothing is recorded or changed.</p>
      <div class="kv">
        ${kvRow('checkpoint_signature_valid', renderTransparencyOptionalBoolean(verification.checkpoint_signature_valid))}
        ${kvRow('checkpoint_consistency_verified', renderTransparencyOptionalBoolean(verification.checkpoint_consistency_verified))}
        ${kvRow('trusted_checkpoint_key_resolved', renderTransparencyOptionalBoolean(verification.trusted_checkpoint_key_resolved))}
        ${kvRow('witness_quorum_required', `<code>${escapeHtml(String(verification.witness_quorum_required))}</code>`)}
        ${kvRow('witness_quorum_met', renderTransparencyOptionalBoolean(verification.witness_quorum_met))}
        ${
          verification.witness_policy
            ? `${kvRow('witness_policy.satisfied', renderTransparencyOptionalBoolean(verification.witness_policy.satisfied))}
        ${kvRow('witness_policy.eligible_witness_count', `<code>${escapeHtml(String(verification.witness_policy.eligible_witness_count))}</code>`)}
        ${kvRow('witness_policy.violations', renderSimpleTextList(verification.witness_policy.violations))}`
            : ''
        }
        ${kvRow('Observations recorded', `<code>${escapeHtml(String(verification.observations.length))}</code>`)}
        ${kvRow('Gossip events recorded', `<code>${escapeHtml(String(verification.gossip_events.length))}</code>`)}
      </div>
      <h3>Witness checks</h3>
      ${witnessChecks}
      <h3>Checkpoint chain</h3>
      <div class="kv">
        ${kvRow('chain_status', `<span class="chip">${escapeHtml(chain.status)}</span>`)}
        ${kvRow('Chain verified', renderTransparencyOptionalBoolean(chain.verified))}
        ${kvRow('Total checkpoints', `<code>${escapeHtml(String(chain.total_checkpoints))}</code>`)}
        ${kvRow('Body bindings verified', renderTransparencyOptionalBoolean(chain.body_bindings_verified))}
        ${kvRow('Checkpoint signatures verified', renderTransparencyOptionalBoolean(chain.checkpoint_signatures_verified))}
        ${kvRow('Consistency links verified', renderTransparencyOptionalBoolean(chain.consistency_links_verified))}
      </div>
      <h4>Checkpoint chain entries</h4>
      ${checkpointChainEntries}
      <h4>Checkpoint chain links</h4>
      ${checkpointChainLinks}
      <h3>Checkpoint history</h3>
      ${checkpointHistory}
      <h3>Split-view forensics</h3>
      <div class="kv">
        ${kvRow('split_view_status', `<span class="chip">${escapeHtml(splitView.status)}</span>`)}
        ${kvRow('Checkpoints / observations', `<code>${escapeHtml(String(splitView.checkpoints))}</code> / <code>${escapeHtml(String(splitView.observations))}</code>`)}
        ${kvRow('Evidence sources / observation sources', `<code>${escapeHtml(String(splitView.evidence_sources))}</code> / <code>${escapeHtml(String(splitView.observation_sources))}</code>`)}
        ${kvRow('Distinct roots', `<code>${escapeHtml(String(splitView.distinct_roots))}</code>`)}
        ${kvRow('Conflicting tree sizes', splitViewList(splitView.conflicting_tree_sizes))}
        ${kvRow('Conflicting sources', splitViewList(splitView.conflicting_sources))}
        ${kvRow('Equivocating sources', splitViewList(splitView.equivocating_sources))}
        ${kvRow('Regressing sources', splitViewList(splitView.regressing_sources))}
        ${kvRow('Witness equivocation IDs', splitViewList(splitView.witness_equivocation_ids))}
        ${kvRow('Disagreement kinds', splitViewList(splitView.disagreement_kinds))}
      </div>
      <h3>Observation provenance</h3>
      ${observationProvenance}
      <h3>Disagreements</h3>
      ${disagreements}
    </section>`;
}

function renderTransparencyTimelinePanel(timeline: TransparencyLogTimeline): string {
  const events =
    timeline.events.length === 0
      ? '<div class="empty"><p>No transparency events recorded.</p></div>'
      : renderTable(
          ['Occurred', 'Kind', 'Summary', 'Related URNs'],
          timeline.events.map((event) => [
            `<code>${escapeHtml(event.occurred_at)}</code>`,
            `<span class="chip">${escapeHtml(event.kind)}</span><div class="muted"><code>${escapeHtml(event.event_id)}</code></div>`,
            escapeHtml(event.summary),
            event.related_urns.length === 0
              ? '<span class="muted">—</span>'
              : event.related_urns
                  .map((urn) => `<div><code>${escapeHtml(urn)}</code> ${copyButton(urn)}</div>`)
                  .join(''),
          ]),
          '',
          'transparency-timeline-table',
        );
  return `
    <section class="panel">
      <h2>Timeline</h2>
      <p class="muted">Chronological transparency events from <code>GET /v1/transparency-logs/{logId}/timeline</code>.</p>
      ${events}
    </section>`;
}

function renderGovernanceComparisonStatus(
  status: GovernanceTransparencyComparison['status'],
): string {
  const tone =
    status === 'consistent' ? 'published' : status === 'companion_empty' ? 'pending' : 'revoked';
  return `<span class="state-badge ${tone}">${escapeHtml(status)}</span>`;
}

function renderGovernanceComparisonPanel(input: {
  comparison?: GovernanceTransparencyComparison;
  error?: string;
}): string {
  if (input.error !== undefined) {
    return `<section class="panel">
      <h2>Governance transparency comparison</h2>
      <div class="empty"><p>${escapeHtml(input.error)}</p></div>
    </section>`;
  }
  const comparison = input.comparison;
  if (!comparison) return '';
  const missingAnchors =
    comparison.missing_anchors.length === 0
      ? '<p class="muted">No missing anchors.</p>'
      : renderTable(
          ['Leaf index', 'Event artifact URN'],
          comparison.missing_anchors.map((anchor) => [
            `<code>${escapeHtml(String(anchor.leaf_index))}</code>`,
            `<code>${escapeHtml(anchor.event_artifact_urn)}</code> ${copyButton(
              anchor.event_artifact_urn,
            )}`,
          ]),
          '',
          'transparency-missing-anchors-table',
        );
  const mismatches =
    comparison.companion_record_mismatches.length === 0
      ? '<p class="muted">No companion record mismatches.</p>'
      : renderTable(
          ['Companion leaf index', 'Companion leaf hash', 'Derived leaf hash'],
          comparison.companion_record_mismatches.map((mismatch) => [
            `<code>${escapeHtml(String(mismatch.companion_leaf_index))}</code>`,
            renderDigestValue(mismatch.companion_leaf_hash),
            renderDigestValue(mismatch.derived_leaf_hash),
          ]),
          '',
          'transparency-record-mismatches-table',
        );
  return `<section class="panel">
    <div class="version-head">
      <h2>Governance transparency comparison</h2>
      ${renderGovernanceComparisonStatus(comparison.status)}
    </div>
    <p class="muted">Read-only comparison of the internal governance Merkle log against the companion transparency log from <code>GET /v1/governance-log/transparency-comparison</code>.</p>
    <div class="kv">
      ${kvRow('Log ID', `<code>${escapeHtml(comparison.log_id)}</code>`)}
      ${kvRow('Internal tree size', `<code>${escapeHtml(String(comparison.internal_tree_size))}</code>`)}
      ${kvRow('Companion tree size', `<code>${escapeHtml(String(comparison.companion_tree_size))}</code>`)}
      ${kvRow('Internal events anchored', `<code>${escapeHtml(String(comparison.internal_events_anchored))}</code>`)}
      ${kvRow('Missing anchor count', `<code>${escapeHtml(String(comparison.missing_anchor_count))}</code>`)}
      ${kvRow('Companion records verified', `<code>${escapeHtml(String(comparison.companion_records_verified))}</code>`)}
      ${kvRow('Companion record mismatches', `<code>${escapeHtml(String(comparison.companion_record_mismatches.length))}</code>`)}
      ${kvRow('Compared at', escapeHtml(comparison.compared_at))}
    </div>
    <h3>Missing anchors</h3>
    ${missingAnchors}
    <h3>Companion record mismatches</h3>
    ${mismatches}
  </section>`;
}

function renderWitnessCoveragePanel(input: {
  coverage?: TransparencyWitnessCoverage;
  error?: string;
}): string {
  if (input.error !== undefined) {
    return `<section class="panel">
      <h2>Witness coverage</h2>
      <div class="empty"><p>${escapeHtml(input.error)}</p></div>
    </section>`;
  }
  const coverage = input.coverage;
  if (!coverage) return '';
  const totals = `<div class="graph-meta">
    <span class="chip">Logs: ${escapeHtml(String(coverage.totals.logs))}</span>
    <span class="chip">Witnesses: ${escapeHtml(String(coverage.totals.witnesses))}</span>
    <span class="chip">Cross-log witnesses: ${escapeHtml(String(coverage.totals.cross_log_witnesses))}</span>
  </div>`;
  const rows = coverage.witnesses.map((witness) => {
    const perLog =
      witness.logs.length === 0
        ? '<span class="muted">—</span>'
        : witness.logs
            .map(
              (log) =>
                `<div><code>${escapeHtml(log.log_id)}</code>: <code>${escapeHtml(
                  String(log.checkpoints_witnessed),
                )}</code> checkpoint(s)${
                  log.last_witnessed_at
                    ? ` <span class="muted">last ${escapeHtml(log.last_witnessed_at)}</span>`
                    : ''
                }${
                  log.log_trust_status && log.log_trust_status !== 'trusted'
                    ? ` <span class="state-badge revoked">log ${escapeHtml(log.log_trust_status)}</span>`
                    : ''
                }</div>`,
            )
            .join('');
    const scoring = witness.scoring
      ? `<div><span class="chip">score ${escapeHtml(String(witness.scoring.score))}</span></div>
         <div class="muted">breadth ${escapeHtml(String(witness.scoring.components.breadth))} × ${escapeHtml(String(witness.scoring.weights.breadth))} · participation ${escapeHtml(String(witness.scoring.components.participation))} × ${escapeHtml(String(witness.scoring.weights.participation))} · recency ${escapeHtml(String(witness.scoring.components.recency))} × ${escapeHtml(String(witness.scoring.weights.recency))}</div>
         <div class="muted">evidence: logs ${escapeHtml(String(witness.scoring.evidence.logs_attached))}/${escapeHtml(String(witness.scoring.evidence.logs_total))} attached (witnessed ${escapeHtml(String(witness.scoring.evidence.logs_witnessed))}), checkpoints ${escapeHtml(String(witness.scoring.evidence.checkpoints_witnessed))}/${escapeHtml(String(witness.scoring.evidence.checkpoints_available))}${
           witness.scoring.evidence.last_witnessed_at
             ? `, last ${escapeHtml(witness.scoring.evidence.last_witnessed_at)}`
             : ''
         }${
           witness.scoring.evidence.newest_checkpoint_at
             ? `, newest checkpoint ${escapeHtml(witness.scoring.evidence.newest_checkpoint_at)}`
             : ''
         }</div>`
      : '<span class="muted">—</span>';
    const trustStatus = `${
      witness.trust_status
        ? renderTrustStatusBadge(witness.trust_status)
        : '<span class="muted">—</span>'
    }${
      witness.revoked_at || witness.revoked_by || witness.revoked_reason
        ? `<div class="muted">${
            [
              witness.revoked_at ? `revoked ${escapeHtml(witness.revoked_at)}` : null,
              witness.revoked_by ? `by ${escapeHtml(witness.revoked_by)}` : null,
              witness.revoked_reason ? escapeHtml(witness.revoked_reason) : null,
            ]
              .filter((part): part is string => Boolean(part))
              .join(' · ')
          }</div>`
        : ''
    }`;
    return [
      `<code>${escapeHtml(witness.witness_id)}</code>`,
      trustStatus,
      `<code>${escapeHtml(String(witness.logs_witnessed))}</code>`,
      `<code>${escapeHtml(String(witness.checkpoints_witnessed))}</code>`,
      renderNullableText(witness.last_witnessed_at),
      perLog,
      scoring,
    ];
  });
  return `<section class="panel">
    <h2>Witness coverage</h2>
    <p class="muted">Read-only cross-log witness coverage from currently-trusted cryptographic evidence (<code>GET /v1/transparency-logs/witness/coverage</code>); revoked/untrusted witnesses and logs are listed with their status but do not contribute counts. Advisory deterministic scoring is opt-in, derived only from this evidence, and never read by gates.</p>
    ${totals}
    ${
      coverage.witnesses.length === 0
        ? '<div class="empty"><p>No witnesses attached to transparency logs.</p></div>'
        : renderTable(
            [
              'Witness',
              'Trust status',
              'Logs witnessed',
              'Checkpoints witnessed',
              'Last witnessed',
              'Per-log coverage',
              'Scoring',
            ],
            rows,
            '',
            'transparency-witness-coverage-table',
          )
    }
  </section>`;
}

export function renderTransparency(input: {
  transparencyLogs?: TransparencyLogSummary[];
  selectedLog?: TransparencyLogDetails;
  verification?: TransparencyLogVerification;
  timeline?: TransparencyLogTimeline;
  witnessCoverage?: TransparencyWitnessCoverage;
  witnessCoverageError?: string;
  comparison?: GovernanceTransparencyComparison;
  comparisonError?: string;
  error?: string;
  values?: {
    logId?: string;
    limit?: string;
    offset?: string;
    includeScoring?: string;
  };
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const selectedIncludeScoring =
    values.includeScoring === 'true' || values.includeScoring === 'false'
      ? values.includeScoring
      : '';
  const intro = `
    <section class="panel">
      <h2>Read-only transparency log inspection</h2>
      <p class="hero-sub">Inspect transparency logs, current checkpoints, witness checks, verification verdicts, timelines, cross-log witness coverage, and governance-log anchoring comparisons through the anonymous transparency GET routes.</p>
      <p class="muted">Nothing on this page creates logs, registers witnesses or checkpoints, reconciles publications, or writes state; no write controls are exposed.</p>
      <form method="get" action="/transparency">
        <label for="transparency-log-id">Log ID (optional, up to 500 characters)</label>
        <input id="transparency-log-id" name="log_id" type="text" maxlength="500" value="${escapeHtml(
          values.logId ?? '',
        )}" placeholder="sg-main-log" />
        <label for="transparency-limit">Log list limit (1–500, default 100)</label>
        <input id="transparency-limit" name="limit" type="number" min="1" max="500" step="1" value="${escapeHtml(
          values.limit ?? '',
        )}" placeholder="100" />
        <label for="transparency-offset">Log list offset (≥0, default 0)</label>
        <input id="transparency-offset" name="offset" type="number" min="0" step="1" value="${escapeHtml(
          values.offset ?? '',
        )}" placeholder="0" />
        <label for="transparency-include-scoring">Witness coverage scoring</label>
        <select id="transparency-include-scoring" name="include_scoring">
          ${renderSelectOptions(
            [
              ['', 'Omitted (no scoring)'],
              ['true', 'Include advisory scoring'],
              ['false', 'Exclude advisory scoring'],
            ],
            selectedIncludeScoring,
          )}
        </select>
        <button type="submit">Inspect</button>
      </form>
    </section>`;
  const logs = input.transparencyLogs;
  const logsSection =
    logs === undefined
      ? ''
      : `<section class="panel">
          <h2>Transparency logs</h2>
          <p class="muted">${escapeHtml(String(logs.length))} transparency log${
            logs.length === 1 ? '' : 's'
          } returned (limit up to 500, default 100). Select a log ID to inspect its checkpoints, verification verdict, and timeline.</p>
          ${
            logs.length === 0
              ? '<div class="empty"><p>No transparency logs are configured.</p></div>'
              : renderTable(
                  ['Log', 'Origin', 'Checkpoint key', 'Trust status'],
                  logs.map((log) => {
                    const href = `/transparency?log_id=${encodeURIComponent(log.log_id)}`;
                    return [
                      `<a href="${escapeHtml(href)}"><code>${escapeHtml(log.log_id)}</code></a><div class="muted"><code>${escapeHtml(log.log_urn)}</code></div>`,
                      escapeHtml(log.origin),
                      `<code>${escapeHtml(log.checkpoint_key_ref)}</code>`,
                      `${
                        log.trust_status
                          ? renderTrustStatusBadge(log.trust_status)
                          : '<span class="muted">—</span>'
                      }${
                        log.revoked_at || log.revoked_by || log.revoked_reason
                          ? `<div class="muted">${
                              [
                                log.revoked_at ? `revoked ${escapeHtml(log.revoked_at)}` : null,
                                log.revoked_by ? `by ${escapeHtml(log.revoked_by)}` : null,
                                log.revoked_reason ? escapeHtml(log.revoked_reason) : null,
                              ]
                                .filter((part): part is string => Boolean(part))
                                .join(' · ')
                            }</div>`
                          : ''
                      }`,
                    ];
                  }),
                  '',
                  'transparency-logs-table',
                )
          }
        </section>`;
  const comparisonPanel =
    input.comparison !== undefined || input.comparisonError !== undefined
      ? renderGovernanceComparisonPanel({
          ...(input.comparison !== undefined ? { comparison: input.comparison } : {}),
          ...(input.comparisonError !== undefined ? { error: input.comparisonError } : {}),
        })
      : '';
  const witnessCoveragePanel =
    input.witnessCoverage !== undefined || input.witnessCoverageError !== undefined
      ? renderWitnessCoveragePanel({
          ...(input.witnessCoverage !== undefined ? { coverage: input.witnessCoverage } : {}),
          ...(input.witnessCoverageError !== undefined
            ? { error: input.witnessCoverageError }
            : {}),
        })
      : '';
  const selectedSections =
    input.selectedLog && input.verification && input.timeline
      ? `${renderTransparencyLogPanel({
          selectedLog: input.selectedLog,
          fallbackLogId: values.logId ?? '',
        })}
         ${renderTransparencyVerificationPanel(input.verification)}
         ${renderTransparencyTimelinePanel(input.timeline)}`
      : '';
  return renderPage(
    'Transparency',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Transparency</p>
      ${renderError(input.error)}
      ${intro}
      ${comparisonPanel}
      ${witnessCoveragePanel}
      ${logsSection}
      ${selectedSections}
    `,
    input.page,
  );
}

function renderAdvisorySeverityBadge(severity: AdvisoryRecord['severity']): string {
  const tone =
    severity === 'critical' || severity === 'high'
      ? 'revoked'
      : severity === 'moderate'
        ? 'pending'
        : 'draft';
  return `<span class="state-badge ${tone}">${escapeHtml(severity)}</span>`;
}

function renderAdvisoryModeChip(mode: AdvisoryRecord['mode']): string {
  return `<span class="chip">${escapeHtml(mode)}</span>`;
}

function renderAdvisorySignatureBadge(valid: boolean): string {
  return valid
    ? '<span class="state-badge published">valid</span>'
    : '<span class="state-badge revoked">invalid</span>';
}

function renderAdvisoryOutcomeChip(outcome: AdvisoryMatch['outcome']): string {
  const tone =
    outcome === 'reported' ? ' chip-warn' : outcome === 'not_revocable' ? ' chip-attention' : '';
  return `<span class="chip${tone}">${escapeHtml(outcome)}</span>`;
}

function renderAdvisoryReferences(references: string[]): string {
  if (references.length === 0) {
    return '<span class="muted">—</span>';
  }
  return references
    .map((reference) => `<div><code>${escapeHtml(reference)}</code> ${copyButton(reference)}</div>`)
    .join('');
}

function renderAdvisoryDetail(advisory: AdvisoryRecord): string {
  const matches =
    advisory.matches.length === 0
      ? '<div class="empty"><p>No matched publications recorded.</p></div>'
      : renderTable(
          [
            'Publication URN',
            'Logical key',
            'Version',
            'Entity',
            'Matched by',
            'Status',
            'Outcome',
          ],
          advisory.matches.map((match) => [
            `<code>${escapeHtml(match.publication_urn)}</code> ${copyButton(match.publication_urn)}`,
            `<code>${escapeHtml(match.logical_key)}</code>`,
            `<code>${escapeHtml(String(match.version))}</code>`,
            escapeHtml(match.entity_type),
            escapeHtml(match.matched_by),
            escapeHtml(match.status),
            renderAdvisoryOutcomeChip(match.outcome),
          ]),
          '',
          'advisory-matches-table',
        );
  return `
    <section class="panel">
      <div class="version-head">
        <h2>Selected advisory <code>${escapeHtml(advisory.advisory_id)}</code></h2>
        ${renderAdvisorySeverityBadge(advisory.severity)}
        ${renderAdvisoryModeChip(advisory.mode)}
      </div>
      <div class="kv">
        ${kvRow('Advisory ID', `<code>${escapeHtml(advisory.advisory_id)}</code> ${copyButton(advisory.advisory_id)}`)}
        ${kvRow('Advisory URN', `<code>${escapeHtml(advisory.advisory_urn)}</code> ${copyButton(advisory.advisory_urn)}`)}
        ${kvRow('Advisory SHA-256', renderDigestValue(advisory.advisory_sha256))}
        ${kvRow('Source', escapeHtml(advisory.source))}
        ${kvRow('Severity', renderAdvisorySeverityBadge(advisory.severity))}
        ${kvRow('Mode', renderAdvisoryModeChip(advisory.mode))}
        ${kvRow('Signature valid', renderAdvisorySignatureBadge(advisory.signature_valid))}
        ${kvRow('Signer', `<code>${escapeHtml(advisory.signer)}</code>`)}
        ${kvRow('Key ref', `<code>${escapeHtml(advisory.key_ref)}</code>`)}
        ${kvRow('Algorithm', `<code>${escapeHtml(advisory.algorithm)}</code>`)}
        ${kvRow('Published at', renderNullableText(advisory.published_at))}
        ${kvRow('Ingested at', escapeHtml(advisory.ingested_at))}
        ${kvRow('Summary', escapeHtml(advisory.summary))}
        ${kvRow('References', renderAdvisoryReferences(advisory.references))}
      </div>
      <h3>Matched publications</h3>
      ${matches}
      <p class="button-row">
        <a role="button" class="secondary" href="/advisories">Clear selection</a>
      </p>
    </section>`;
}

export function renderAdvisories(input: {
  advisories?: AdvisoryRecord[];
  selectedAdvisory?: AdvisoryRecord;
  error?: string;
  values?: { advisoryId?: string; limit?: string; offset?: string };
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const intro = `
    <section class="panel">
      <h2>Read-only threat-intel advisories</h2>
      <p class="hero-sub">Inspect recorded signed threat-intel advisories, signature verification state, and matched publication outcomes through the anonymous advisory GET routes.</p>
      <p class="muted">Nothing on this page ingests, signs, enforces, revokes, or otherwise writes advisories; no ingest or enforcement controls are exposed. Reported outcomes await an operator decision; enforce-mode outcomes are recorded evidence.</p>
      <form method="get" action="/advisories">
        <label for="advisory-id">Advisory ID (optional, up to 200 characters)</label>
        <input id="advisory-id" name="advisory_id" type="text" maxlength="200" value="${escapeHtml(
          values.advisoryId ?? '',
        )}" placeholder="GHSA-xxxx-xxxx-xxxx" />
        <label for="advisory-limit">Advisory list limit (1–200, default 100)</label>
        <input id="advisory-limit" name="limit" type="number" min="1" max="200" step="1" value="${escapeHtml(
          values.limit ?? '',
        )}" placeholder="100" />
        <label for="advisory-offset">Advisory list offset (≥0, default 0)</label>
        <input id="advisory-offset" name="offset" type="number" min="0" step="1" value="${escapeHtml(
          values.offset ?? '',
        )}" placeholder="0" />
        <button type="submit">Inspect</button>
      </form>
    </section>`;
  const advisories = input.advisories;
  const listSection =
    advisories === undefined
      ? ''
      : `<section class="panel">
          <h2>Advisory records</h2>
          <p class="muted">${escapeHtml(String(advisories.length))} advisory record${
            advisories.length === 1 ? '' : 's'
          } returned (limit up to 200, default 100). Select an advisory ID to inspect its signature state and matched publications.</p>
          ${
            advisories.length === 0
              ? '<div class="empty"><p>No advisories are recorded.</p></div>'
              : renderTable(
                  ['Advisory', 'Severity', 'Source', 'Mode', 'Signature', 'Matches', 'Ingested'],
                  advisories.map((advisory) => {
                    const href = `/advisories?advisory_id=${encodeURIComponent(advisory.advisory_id)}`;
                    return [
                      `<a href="${escapeHtml(href)}"><code>${escapeHtml(advisory.advisory_id)}</code></a><div class="muted"><code>${escapeHtml(advisory.advisory_urn)}</code></div>`,
                      renderAdvisorySeverityBadge(advisory.severity),
                      escapeHtml(advisory.source),
                      renderAdvisoryModeChip(advisory.mode),
                      renderAdvisorySignatureBadge(advisory.signature_valid),
                      `<code>${escapeHtml(String(advisory.matches.length))}</code>`,
                      escapeHtml(advisory.ingested_at),
                    ];
                  }),
                  '',
                  'advisories-table',
                )
          }
        </section>`;
  const selectedSection = input.selectedAdvisory
    ? renderAdvisoryDetail(input.selectedAdvisory)
    : '';
  return renderPage(
    'Advisories',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Advisories</p>
      ${renderError(input.error)}
      ${intro}
      ${listSection}
      ${selectedSection}
    `,
    input.page,
  );
}

function renderGovernanceEventRow(event: GovernanceEvent): string[] {
  return [
    `<code>${escapeHtml(String(event.position))}</code>`,
    `<span class="chip">${escapeHtml(event.event_type)}</span><div class="muted">${escapeHtml(
      event.entity_type,
    )}</div>`,
    `<code>${escapeHtml(event.occurred_at)}</code>`,
    escapeHtml(event.actor),
    `<div><code>${escapeHtml(event.publication_urn)}</code>${
      event.publication_urn ? ` ${copyButton(event.publication_urn)}` : ''
    }</div><div class="muted"><code>${escapeHtml(event.logical_urn)}</code></div>`,
    `<code>${escapeHtml(event.task_urn)}</code>${
      event.task_urn ? ` ${copyButton(event.task_urn)}` : ''
    }`,
    `<div><span class="muted">digest</span> ${renderDigestValue(event.event_sha256)}</div>
     <div class="muted"><code>${escapeHtml(event.event_artifact_urn)}</code>${
       event.event_artifact_urn ? ` ${copyButton(event.event_artifact_urn)}` : ''
     }</div>
     ${event.policy_version ? `<div class="muted">policy <code>${escapeHtml(event.policy_version)}</code></div>` : ''}
     ${event.ontology_version ? `<div class="muted">ontology <code>${escapeHtml(event.ontology_version)}</code></div>` : ''}
     ${event.envelope_sha256 ? `<div class="muted">envelope ${renderDigestValue(event.envelope_sha256)}</div>` : ''}
     ${event.job_origin ? `<div class="muted">job origin <code>${escapeHtml(event.job_origin)}</code>${event.job_id ? ` · <code>${escapeHtml(event.job_id)}</code>` : ''}${event.job_window_key ? ` · window <code>${escapeHtml(event.job_window_key)}</code>` : ''}</div>` : ''}
     ${event.policy_snapshot_sha256 ? `<div class="muted">policy snapshot ${renderDigestValue(event.policy_snapshot_sha256)}</div>` : ''}`,
  ];
}

export function renderEvents(input: {
  result?: GovernanceEventPage;
  error?: string;
  values?: {
    eventType?: string;
    publicationUrn?: string;
    logicalKey?: string;
    since?: string;
    until?: string;
    afterPosition?: string;
    limit?: string;
  };
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const filterForm = `
    <section class="panel">
      <h2>Read-only governance event feed</h2>
      <p class="hero-sub">Inspect lifecycle governance events through <code>GET /v1/events</code> with their Merkle log positions, event digests, publication lineage, and task references.</p>
      <p class="muted">Read-only: newest-first by default, or ascending with <code>after_position</code>. <code>since</code>/<code>until</code> are inclusive bounds on newest-first reads and are ignored when <code>after_position</code> is set. No events are written and the SSE stream remains API-only.</p>
      <form method="get" action="/events">
        <label for="event-type">Event type (optional, up to 100 characters)</label>
        <input id="event-type" name="event_type" type="text" maxlength="100" value="${escapeHtml(
          values.eventType ?? '',
        )}" placeholder="publish" />
        <label for="event-publication-urn">Publication URN (optional, up to 500 characters)</label>
        <input id="event-publication-urn" name="publication_urn" type="text" maxlength="500" value="${escapeHtml(
          values.publicationUrn ?? '',
        )}" placeholder="urn:sg:skill-version:skill:demo@v1" />
        <label for="event-logical-key">Logical key (optional, up to 500 characters)</label>
        <input id="event-logical-key" name="logical_key" type="text" maxlength="500" value="${escapeHtml(
          values.logicalKey ?? '',
        )}" placeholder="skill:demo" />
        <label for="event-since">Since (optional ISO timestamp, newest-first reads only)</label>
        <input id="event-since" name="since" type="text" maxlength="100" value="${escapeHtml(
          values.since ?? '',
        )}" placeholder="2026-12-01T00:00:00.000Z" />
        <label for="event-until">Until (optional ISO timestamp, newest-first reads only)</label>
        <input id="event-until" name="until" type="text" maxlength="100" value="${escapeHtml(
          values.until ?? '',
        )}" placeholder="2026-12-31T23:59:59.999Z" />
        <label for="event-after-position">After position (optional ascending cursor, ≥0)</label>
        <input id="event-after-position" name="after_position" type="number" min="0" step="1" value="${escapeHtml(
          values.afterPosition ?? '',
        )}" placeholder="0" />
        <label for="event-limit">Limit (1–200, API default 50)</label>
        <input id="event-limit" name="limit" type="number" min="1" max="200" step="1" value="${escapeHtml(
          values.limit ?? '',
        )}" placeholder="50" />
        <div class="button-row">
          <button type="submit">Apply filters</button>
          <a role="button" class="secondary" href="/events">Reset filters</a>
        </div>
      </form>
    </section>`;
  const result = input.result;
  const ascending = Boolean(values.afterPosition);
  const summary = result
    ? `<div class="graph-meta">
        <span class="chip">Events returned: ${escapeHtml(String(result.events.length))}</span>
        <span class="chip">Latest position: ${
          result.latest_position === null ? 'none' : escapeHtml(String(result.latest_position))
        }</span>
        <span class="chip">${
          ascending
            ? `Ascending after position ${escapeHtml(values.afterPosition ?? '')}`
            : 'Newest first'
        }</span>
      </div>`
    : '';
  const eventsSection =
    result === undefined
      ? ''
      : `<section class="panel">
          <h2>Governance events</h2>
          <p class="muted">${escapeHtml(String(result.events.length))} event${
            result.events.length === 1 ? '' : 's'
          } returned${
            result.latest_position !== null
              ? ` (latest log position ${escapeHtml(String(result.latest_position))})`
              : ''
          }. ${
            ascending
              ? 'Ascending after the supplied position; since/until are not applied with after_position.'
              : 'Newest-first order.'
          }</p>
          ${
            result.events.length === 0
              ? `<div class="empty"><p>${
                  result.latest_position === null
                    ? 'No governance events recorded yet.'
                    : 'No governance events matched these filters.'
                }</p></div>`
              : renderTable(
                  [
                    'Position',
                    'Event',
                    'Occurred',
                    'Actor',
                    'Publication / logical',
                    'Task',
                    'Evidence',
                  ],
                  result.events.map(renderGovernanceEventRow),
                  '',
                  'governance-events-table',
                )
          }
        </section>`;
  return renderPage(
    'Governance events',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Governance events</p>
      ${renderError(input.error)}
      ${filterForm}
      ${summary}
      ${eventsSection}
    `,
    input.page,
  );
}

function renderTufValidityBadge(valid: boolean): string {
  return valid
    ? '<span class="state-badge published">valid</span>'
    : '<span class="state-badge revoked">invalid</span>';
}

function renderTufDigestBadge(verified: boolean): string {
  return verified
    ? '<span class="state-badge published">verified</span>'
    : '<span class="state-badge revoked">unverified</span>';
}

function renderTufOptionalCode(value: number | undefined): string {
  return value === undefined ? '<span class="muted">—</span>' : `<code>${escapeHtml(String(value))}</code>`;
}

function renderTufExpiryPosture(label: string, posture: TufExpiryPosture | undefined): string {
  if (!posture) return '';
  const badgeClass = posture.state === 'ok' ? 'published' : 'revoked';
  return kvRow(
    label,
    `<span class="state-badge ${badgeClass}">${escapeHtml(posture.state)}</span> expires <code>${escapeHtml(posture.expires)}</code> (${escapeHtml(String(posture.remaining_seconds))}s remaining)`,
  );
}

function renderTufStatusPanel(status: TufRepositoryStatus): string {
  const roles = ['root', 'targets', 'snapshot', 'timestamp', 'mirrors'] as const;
  const details = roles
    .map((role) => status[role])
    .filter((entry): entry is TufMetadataDetails => entry !== undefined);
  const detailsTable =
    details.length === 0
      ? '<div class="empty"><p>No TUF metadata accepted for this repository.</p></div>'
      : renderTable(
          [
            'Role',
            'Version',
            'Document SHA-256',
            'Signed SHA-256',
            'Length',
            'Expires',
            'Accepted at',
            'Actor',
            'Signatures',
            'Root version',
            'Root SHA-256',
          ],
          details.map((entry) => [
            `<span class="chip">${escapeHtml(entry.role)}</span>`,
            `<code>${escapeHtml(String(entry.version))}</code>`,
            renderDigestValue(entry.document_sha256),
            renderDigestValue(entry.signed_sha256),
            `<code>${escapeHtml(String(entry.length))}</code>`,
            escapeHtml(entry.expires),
            escapeHtml(entry.accepted_at),
            escapeHtml(entry.actor),
            `<code>${escapeHtml(String(entry.valid_signature_count))}/${escapeHtml(String(entry.threshold))}</code>`,
            renderTufOptionalCode(entry.root_version),
            renderDigestValue(entry.root_sha256),
          ]),
          '',
          'tuf-metadata-status-table',
        );
  return `<section class="panel">
    <div class="version-head">
      <h2>TUF repository status</h2>
      <span class="chip">profile ${escapeHtml(status.profile)}</span>
    </div>
    <p class="detail-urn">Repository <code>${escapeHtml(status.repository_id)}</code></p>
    <div class="kv">
      ${kvRow('consistent_snapshot', `<code>${status.consistent_snapshot === true ? 'true' : 'false'}</code>`)}
      ${kvRow('root_valid', renderTufValidityBadge(status.root_valid))}
      ${kvRow('targets_valid', renderTufValidityBadge(status.targets_valid))}
      ${kvRow('snapshot_valid', renderTufValidityBadge(status.snapshot_valid))}
      ${kvRow('timestamp_valid', renderTufValidityBadge(status.timestamp_valid))}
      ${kvRow('mirrors_valid', renderTufValidityBadge(status.mirrors_valid))}
      ${renderTufExpiryPosture('timestamp_expiry', status.expiry_posture?.timestamp)}
      ${renderTufExpiryPosture('snapshot_expiry', status.expiry_posture?.snapshot)}
      ${renderTufExternalUpdater(status.external_updater)}
    </div>
    <h3>Accepted metadata</h3>
    ${detailsTable}
    ${renderTufDelegatedPanel(status.delegated_targets ?? [])}
  </section>`;
}

function renderTufExternalUpdater(
  external: TufRepositoryStatus['external_updater'],
): string {
  if (!external) return '';
  const blockers = external.blockers.length > 0
    ? external.blockers.map((blocker) => `<code>${escapeHtml(blocker)}</code>`).join(' ')
    : 'none';
  return [
    kvRow('external_updater', renderTufValidityBadge(external.compatible)),
    kvRow('external_updater_blockers', blockers),
    kvRow('external_updater_metadata_path', `<code>${escapeHtml(external.metadata_base_path)}</code>`),
    kvRow('external_updater_target_path', `<code>${escapeHtml(external.target_base_path)}</code>`),
    kvRow('external_updater_target_layout', `<code>${escapeHtml(external.target_filename_style)}</code>`),
  ].join('\n');
}

function renderTufDelegatedPanel(delegated: TufDelegatedTargetsStatus[]): string {
  if (delegated.length === 0) return '';
  return `<h3>Delegated targets metadata</h3>
    ${renderTable(
      ['Role', 'Valid', 'Version', 'Document SHA-256', 'Expires', 'Signatures'],
      delegated.map((entry) => [
        `<span class="chip">${escapeHtml(entry.role_name)}</span>`,
        renderTufValidityBadge(entry.valid),
        `<code>${escapeHtml(String(entry.details.version))}</code>`,
        renderDigestValue(entry.details.document_sha256),
        escapeHtml(entry.details.expires),
        `<code>${escapeHtml(String(entry.details.valid_signature_count))}/${escapeHtml(String(entry.details.threshold))}</code>`,
      ]),
      '',
      'tuf-delegated-targets-table',
    )}`;
}

function renderTufMetadataPanel(metadata: TufMetadataFetch): string {
  return `<section class="panel">
    <div class="version-head">
      <h2>Metadata document <code>${escapeHtml(metadata.role)}</code></h2>
      ${renderTufDigestBadge(metadata.digest_verified)}
    </div>
    <div class="kv">
      ${kvRow('Repository', `<code>${escapeHtml(metadata.repository_id)}</code>`)}
      ${kvRow('Role', `<code>${escapeHtml(metadata.role)}</code>`)}
      ${metadata.role_name ? kvRow('Delegated role', `<code>${escapeHtml(metadata.role_name)}</code>`) : ''}
      ${kvRow('SHA-256', renderDigestValue(metadata.sha256))}
      ${kvRow('Content-Digest', `<code>${escapeHtml(metadata.content_digest)}</code>`)}
      ${kvRow('Digest verified', renderTufDigestBadge(metadata.digest_verified))}
    </div>
    <h3>Signed metadata JSON</h3>
    <pre class="code-block">${escapeHtml(JSON.stringify(metadata.document, null, 2))}</pre>
  </section>`;
}

function renderTufTargetContentPanel(targetContent: TufTargetContentFetch): string {
  return `<section class="panel">
    <div class="version-head">
      <h2>Target content <code>${escapeHtml(targetContent.target_path)}</code></h2>
      ${renderTufDigestBadge(targetContent.digest_verified)}
    </div>
    <div class="kv">
      ${kvRow('Repository', `<code>${escapeHtml(targetContent.repository_id)}</code>`)}
      ${kvRow('Target path', `<code>${escapeHtml(targetContent.target_path)}</code>`)}
      ${kvRow('SHA-256', renderDigestValue(targetContent.sha256))}
      ${kvRow('Content-Digest', `<code>${escapeHtml(targetContent.content_digest)}</code>`)}
      ${kvRow('Digest verified', renderTufDigestBadge(targetContent.digest_verified))}
    </div>
    <h3>Signed target JSON</h3>
    <pre class="code-block">${escapeHtml(JSON.stringify(targetContent.document, null, 2))}</pre>
  </section>`;
}

function renderTufVerificationPanel(verification: TufTargetVerification): string {
  const checks = verification.artifact_digest_checks ?? [];
  const checksSection =
    checks.length === 0
      ? '<p class="muted">No artifact digest checks recorded.</p>'
      : renderTable(
          ['Artifact SHA-256', 'Valid'],
          checks.map((check) => [
            renderDigestValue(check.sha256),
            renderTufValidityBadge(check.valid),
          ]),
          '',
          'tuf-artifact-digest-checks-table',
        );
  return `<section class="panel">
    <div class="version-head">
      <h2>Target verification <code>${escapeHtml(verification.target_path)}</code></h2>
      ${renderTufValidityBadge(verification.valid)}
    </div>
    <div class="kv">
      ${kvRow('Repository', `<code>${escapeHtml(verification.repository_id)}</code>`)}
      ${kvRow('Target path', `<code>${escapeHtml(verification.target_path)}</code>`)}
      ${kvRow('Valid', renderTufValidityBadge(verification.valid))}
      ${kvRow('Reason', escapeHtml(verification.reason))}
      ${kvRow('Root version', renderTufOptionalCode(verification.root_version))}
      ${verification.targets_role ? kvRow('Targets role', `<code>${escapeHtml(verification.targets_role)}</code>`) : ''}
      ${kvRow('Targets version', renderTufOptionalCode(verification.targets_version))}
      ${kvRow('Target SHA-256', renderDigestValue(verification.target_sha256))}
      ${kvRow('Publication URN', renderNullableText(verification.publication_urn))}
      ${kvRow('Publication verification', renderNullableText(verification.publication_verification_status))}
    </div>
    <h3>Artifact digest checks</h3>
    ${checksSection}
  </section>`;
}

export function renderTuf(input: {
  status?: TufRepositoryStatus;
  metadata?: TufMetadataFetch;
  targetContent?: TufTargetContentFetch;
  verification?: TufTargetVerification;
  error?: string;
  values?: {
    repositoryId?: string;
    role?: string;
    version?: string;
    roleName?: string;
    targetPath?: string;
  };
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const selectedRole =
    values.role &&
    ['root', 'targets', 'snapshot', 'timestamp', 'mirrors'].includes(values.role)
      ? values.role
      : '';
  const form = `
    <section class="panel">
      <h2>Read-only TUF inspection</h2>
      <p class="hero-sub">Inspect TUF repository status, raw metadata documents, signed target content, and target verification verdicts through the anonymous TUF GET routes.</p>
      <p class="muted">Read-only: no bootstrap, root rotation, or targets/snapshot/timestamp/mirrors publication controls are exposed; TUF writes remain API-only. Raw metadata and target reads are verified locally against required Content-Digest headers and fail closed on mismatch or invalid JSON.</p>
      <form method="get" action="/tuf">
        <label for="tuf-repository-id">Repository ID (3-63 lowercase letters, digits, or dashes, starting with a letter)</label>
        <input id="tuf-repository-id" name="repository_id" type="text" maxlength="63" value="${escapeHtml(
          values.repositoryId ?? '',
        )}" placeholder="signet" required />
        <label for="tuf-role">Metadata role (optional; status only when omitted)</label>
        <select id="tuf-role" name="role">
          ${renderSelectOptions(
            [
              ['', 'Status only'],
              ['root', 'root'],
              ['targets', 'targets'],
              ['snapshot', 'snapshot'],
              ['timestamp', 'timestamp'],
              ['mirrors', 'mirrors'],
            ],
            selectedRole,
          )}
        </select>
        <label for="tuf-version">Metadata version (optional, 1-2147483647; requires a role)</label>
        <input id="tuf-version" name="version" type="number" min="1" max="2147483647" step="1" value="${escapeHtml(
          values.version ?? '',
        )}" placeholder="latest" />
        <label for="tuf-role-name">Delegated role name (optional; requires role targets)</label>
        <input id="tuf-role-name" name="role_name" type="text" maxlength="64" value="${escapeHtml(
          values.roleName ?? '',
        )}" placeholder="skill-targets" />
        <label for="tuf-target-path">Target path (optional; 1-16 safe relative segments, total up to 512 characters)</label>
        <input id="tuf-target-path" name="target_path" type="text" maxlength="512" value="${escapeHtml(
          values.targetPath ?? '',
        )}" placeholder="skill-demo" />
        <div class="button-row">
          <button type="submit">Inspect TUF repository</button>
          <a role="button" class="secondary" href="/tuf">Reset</a>
        </div>
      </form>
    </section>`;
  const resultSections =
    input.status !== undefined
      ? `${renderTufStatusPanel(input.status)}
         ${input.metadata !== undefined ? renderTufMetadataPanel(input.metadata) : ''}
         ${input.targetContent !== undefined ? renderTufTargetContentPanel(input.targetContent) : ''}
         ${input.verification !== undefined ? renderTufVerificationPanel(input.verification) : ''}`
      : '';
  return renderPage(
    'TUF inspection',
    `
      <p class="breadcrumb"><a href="/">Home</a> / TUF inspection</p>
      ${renderError(input.error)}
      ${form}
      ${resultSections}
    `,
    input.page,
  );
}

function renderGovernanceLogConsistencyBadge(consistent: boolean): string {
  return consistent
    ? '<span class="state-badge published">consistent</span>'
    : '<span class="state-badge revoked">inconsistent</span>';
}

function renderGovernanceLogStatePanel(state: GovernanceLogState): string {
  const leaves =
    state.leaves.length === 0
      ? '<div class="empty"><p>No leaves recorded in the governance log.</p></div>'
      : renderTable(
          ['Leaf index', 'Leaf hash', 'Event artifact URN'],
          state.leaves.map((leaf) => [
            `<code>${escapeHtml(String(leaf.leaf_index))}</code>`,
            renderDigestValue(leaf.leaf_hash),
            leaf.event_artifact_urn
              ? `<code>${escapeHtml(leaf.event_artifact_urn)}</code> ${copyButton(leaf.event_artifact_urn)}`
              : '<span class="muted">—</span>',
          ]),
          '',
          'governance-log-leaves-table',
        );
  return `<section class="panel">
    <div class="version-head">
      <h2>Governance log state</h2>
      <span class="chip">log ${escapeHtml(state.log_id)}</span>
    </div>
    <div class="kv">
      ${kvRow('Log ID', `<code>${escapeHtml(state.log_id)}</code>`)}
      ${kvRow('Tree size', `<code>${escapeHtml(String(state.tree_size))}</code>`)}
      ${kvRow('Root hash', renderDigestValue(state.root_hash))}
      ${state.updated_at !== undefined ? kvRow('Updated at', escapeHtml(state.updated_at)) : ''}
    </div>
    <h3>Leaves</h3>
    ${leaves}
  </section>`;
}

function renderGovernanceLogReplayPanel(replay: GovernanceLogReplay): string {
  return `<section class="panel">
    <div class="version-head">
      <h2>Replay consistency</h2>
      ${renderGovernanceLogConsistencyBadge(replay.consistent)}
    </div>
    <p class="muted">Root recomputed from the stored leaf hashes during this read; recorded and recomputed roots must match.</p>
    <div class="kv">
      ${kvRow('Log ID', `<code>${escapeHtml(replay.log_id)}</code>`)}
      ${kvRow('Tree size', `<code>${escapeHtml(String(replay.tree_size))}</code>`)}
      ${kvRow('Recorded root hash', renderDigestValue(replay.recorded_root_hash))}
      ${kvRow('Recomputed root hash', renderDigestValue(replay.recomputed_root_hash))}
      ${kvRow('Consistent', renderGovernanceLogConsistencyBadge(replay.consistent))}
    </div>
  </section>`;
}

function renderGovernanceLogProofPanel(proof: GovernanceLogProof): string {
  const hashes =
    proof.proof_hashes.length === 0
      ? '<p class="muted">No sibling hashes (the leaf covers the log tree).</p>'
      : renderTable(
          ['Step', 'Sibling hash'],
          proof.proof_hashes.map((hash, index) => [
            `<code>${escapeHtml(String(index))}</code>`,
            `<code>${escapeHtml(hash)}</code> ${copyButton(hash)}`,
          ]),
          '',
          'governance-log-proof-hashes-table',
        );
  return `<section class="panel">
    <div class="version-head">
      <h2>Inclusion proof for leaf <code>${escapeHtml(String(proof.leaf_index))}</code></h2>
      <span class="chip">RFC 6962</span>
    </div>
    <div class="kv">
      ${kvRow('Log ID', `<code>${escapeHtml(proof.log_id)}</code>`)}
      ${kvRow('Leaf index', `<code>${escapeHtml(String(proof.leaf_index))}</code>`)}
      ${kvRow('Tree size', `<code>${escapeHtml(String(proof.tree_size))}</code>`)}
      ${kvRow('Leaf hash', `<code>${escapeHtml(proof.leaf_hash)}</code> ${copyButton(proof.leaf_hash)}`)}
      ${kvRow('Root hash', renderDigestValue(proof.root_hash))}
      ${kvRow(
        'Event artifact URN',
        proof.event_artifact_urn
          ? `<code>${escapeHtml(proof.event_artifact_urn)}</code> ${copyButton(proof.event_artifact_urn)}`
          : '<span class="muted">—</span>',
      )}
    </div>
    <h3>Proof hashes</h3>
    ${hashes}
  </section>`;
}

export function renderGovernanceLog(input: {
  state?: GovernanceLogState;
  replay?: GovernanceLogReplay;
  proof?: GovernanceLogProof;
  error?: string;
  values?: { leafIndex?: string };
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const form = `
    <section class="panel">
      <h2>Read-only governance Merkle log</h2>
      <p class="hero-sub">Inspect the internal append-only governance Merkle log state, per-leaf RFC 6962 inclusion proof, and root replay consistency through the anonymous governance-log GET routes.</p>
      <p class="muted">Read-only: no leaves are appended and no log state is written; governance events are appended by lifecycle operations. Only an optional leaf index is accepted to request one inclusion proof.</p>
      <form method="get" action="/governance-log">
        <label for="governance-log-leaf-index">Leaf index for inclusion proof (optional, integer ≥0)</label>
        <input id="governance-log-leaf-index" name="leaf_index" type="number" min="0" step="1" value="${escapeHtml(
          values.leafIndex ?? '',
        )}" placeholder="0" />
        <div class="button-row">
          <button type="submit">Inspect log</button>
          <a role="button" class="secondary" href="/governance-log">Reset</a>
        </div>
      </form>
    </section>`;
  const summary = input.state
    ? `<div class="graph-meta">
        <span class="chip">Log: ${escapeHtml(input.state.log_id)}</span>
        <span class="chip">Tree size: ${escapeHtml(String(input.state.tree_size))}</span>
        <span class="chip">Leaves returned: ${escapeHtml(String(input.state.leaves.length))}</span>
        ${
          input.state.updated_at !== undefined
            ? `<span class="chip">Updated: ${escapeHtml(input.state.updated_at)}</span>`
            : ''
        }
      </div>`
    : '';
  return renderPage(
    'Governance log',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Governance log</p>
      ${renderError(input.error)}
      ${form}
      ${summary}
      ${input.state !== undefined ? renderGovernanceLogStatePanel(input.state) : ''}
      ${input.replay !== undefined ? renderGovernanceLogReplayPanel(input.replay) : ''}
      ${input.proof !== undefined ? renderGovernanceLogProofPanel(input.proof) : ''}
    `,
    input.page,
  );
}

function renderPublicKeyDetail(
  selectedKey: TrustedPublicKeyDetails,
  fallbackKeyRef: string,
): string {
  const properties = selectedKey.public_key.properties;
  const rawKeyRef = properties['key_ref'];
  const keyRef =
    fallbackKeyRef ||
    (typeof rawKeyRef === 'string' && rawKeyRef.length > 0
      ? rawKeyRef
      : selectedKey.public_key.urn);
  const rawTrustStatus = properties['trust_status'];
  const trustStatus =
    typeof rawTrustStatus === 'string' && rawTrustStatus.length > 0
      ? rawTrustStatus
      : undefined;
  const artifacts =
    selectedKey.artifacts.length === 0
      ? '<div class="empty"><p>No linked artifacts recorded.</p></div>'
      : renderTable(
          ['Artifact URN', 'SHA-256'],
          selectedKey.artifacts.map((artifact) => [
            `<code>${escapeHtml(artifact.artifact_urn)}</code> ${copyButton(
              artifact.artifact_urn,
            )}`,
            renderDigestValue(artifact.sha256),
          ]),
          '',
          'public-key-artifacts-table',
        );
  return `<section class="panel">
    <div class="version-head">
      <h2>Selected public key <code>${escapeHtml(keyRef)}</code></h2>
      ${trustStatus ? renderTrustStatusBadge(trustStatus) : ''}
    </div>
    <p class="detail-urn">Public key URN <code>${escapeHtml(selectedKey.public_key.urn)}</code> ${copyButton(
      selectedKey.public_key.urn,
    )}</p>
    <h3>Public key properties</h3>
    ${renderPropertiesTable(properties)}
    <h3>Linked artifacts</h3>
    ${artifacts}
    <p class="button-row">
      <a role="button" class="secondary" href="/public-keys">Clear selection</a>
    </p>
  </section>`;
}

export function renderPublicKeys(input: {
  publicKeys?: TrustedPublicKeySummary[];
  selectedKey?: TrustedPublicKeyDetails;
  error?: string;
  values?: { keyRef?: string; limit?: string; offset?: string };
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const intro = `
    <section class="panel">
      <h2>Read-only trusted public key records</h2>
      <p class="hero-sub">Inspect paginated trusted public-key summaries and exact-reference records with linked artifact references through the anonymous public-key GET routes.</p>
      <p class="muted">Nothing on this page registers, rotates, or revokes keys; no key-management controls are exposed.</p>
      <form method="get" action="/public-keys">
        <label for="public-key-ref">Key reference (optional, up to 500 characters)</label>
        <input id="public-key-ref" name="key_ref" type="text" maxlength="500" value="${escapeHtml(
          values.keyRef ?? '',
        )}" placeholder="kms://registry/key" />
        <label for="public-key-limit">Key list limit (1–500, default 100)</label>
        <input id="public-key-limit" name="limit" type="number" min="1" max="500" step="1" value="${escapeHtml(
          values.limit ?? '',
        )}" placeholder="100" />
        <label for="public-key-offset">Key list offset (≥0, default 0)</label>
        <input id="public-key-offset" name="offset" type="number" min="0" step="1" value="${escapeHtml(
          values.offset ?? '',
        )}" placeholder="0" />
        <button type="submit">Inspect</button>
      </form>
    </section>`;
  const keys = input.publicKeys;
  const listSection =
    keys === undefined
      ? ''
      : `<section class="panel">
          <h2>Trusted public keys</h2>
          <p class="muted">${escapeHtml(String(keys.length))} public key record${
            keys.length === 1 ? '' : 's'
          } returned (limit up to 500, default 100). Select a key reference to inspect its exact record and linked artifacts.</p>
          ${
            keys.length === 0
              ? '<div class="empty"><p>No trusted public keys are registered.</p></div>'
              : renderTable(
                  ['Key', 'Algorithm', 'Trust status', 'Owner'],
                  keys.map((key) => {
                    const href = `/public-keys?key_ref=${encodeQueryComponent(key.key_ref)}`;
                    return [
                      `<a href="${escapeHtml(href)}"><code>${escapeHtml(key.key_ref)}</code></a><div class="muted"><code>${escapeHtml(key.key_urn)}</code></div>`,
                      `<code>${escapeHtml(key.algorithm)}</code>`,
                      key.trust_status
                        ? renderTrustStatusBadge(key.trust_status)
                        : '<span class="muted">—</span>',
                      renderNullableText(key.owner),
                    ];
                  }),
                  '',
                  'public-keys-table',
                )
          }
        </section>`;
  const selectedSection =
    input.selectedKey !== undefined
      ? renderPublicKeyDetail(input.selectedKey, values.keyRef ?? '')
      : '';
  return renderPage(
    'Public keys',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Public keys</p>
      ${renderError(input.error)}
      ${intro}
      ${listSection}
      ${selectedSection}
    `,
    input.page,
  );
}

const POLICY_GATE_BOOLEAN_FIELDS = [
  'require_human_review',
  'require_validation',
  'require_signature',
  'require_trusted_publisher',
  'require_build_provenance',
  'require_sbom',
  'require_pqc_signature',
] as const;

function formatPackageDocument(value: unknown): string {
  if (typeof value === 'string') return value;
  const serialized = JSON.stringify(value, null, 2);
  return serialized ?? '';
}

function renderPackageDocument(title: string, value: unknown, emptyLabel: string): string {
  const empty = value === undefined || value === null || value === '';
  return `<h3>${escapeHtml(title)}</h3>${
    empty
      ? `<p class="muted">${escapeHtml(emptyLabel)}</p>`
      : `<pre class="code-block">${escapeHtml(formatPackageDocument(value))}</pre>`
  }`;
}

function renderPolicyGateSummary(gates: PolicyPackageGates | null): string {
  if (gates === null) {
    return '<span class="muted" title="Lifecycle gates could not be normalized from this package">unavailable</span>';
  }
  const chips = POLICY_GATE_BOOLEAN_FIELDS.filter((field) => gates[field]).map(
    (field) => `<code>${escapeHtml(field)}</code>`,
  );
  if (gates.required_ontology_version) {
    chips.push(`ontology <code>${escapeHtml(gates.required_ontology_version)}</code>`);
  }
  return chips.length > 0 ? chips.join(' ') : '<span class="muted">none</span>';
}

function renderPolicyPackageDetail(
  selectedPolicy: PolicyPackageDetails,
  requestedVersion: string,
  clearHref: string,
): string {
  const version = selectedPolicy.policy_version || requestedVersion;
  const gates = selectedPolicy.gates;
  const reclamationApproval = selectedPolicy.reclamation_approval ?? null;
  const renewalRule = selectedPolicy.recertification_renewal ?? null;
  const renewalSection = renewalRule
    ? `<div class="kv">
        ${kvRow('auto_renew', `<code>${escapeHtml(String(renewalRule.auto_renew))}</code>`)}
        ${kvRow(
          'max_certifications_per_run',
          renewalRule.max_certifications_per_run !== undefined
            ? `<code>${escapeHtml(String(renewalRule.max_certifications_per_run))}</code>`
            : '<span class="muted">—</span>',
        )}
        ${kvRow(
          'minimum_days_since_certified',
          `<code>${escapeHtml(String(renewalRule.minimum_days_since_certified))}</code>`,
        )}
        ${kvRow('require_review', `<code>${escapeHtml(String(renewalRule.require_review))}</code>`)}
        ${kvRow(
          'allowed_entities',
          renewalRule.allowed_entities.length > 0
            ? renewalRule.allowed_entities
                .map((entity) => `<code>${escapeHtml(entity)}</code>`)
                .join(', ')
            : '<span class="muted">—</span>',
        )}
        ${kvRow(
          'expiry_window_days',
          renewalRule.expiry_window_days !== undefined
            ? `<code>${escapeHtml(String(renewalRule.expiry_window_days))}</code>`
            : '<span class="muted">—</span>',
        )}
        ${kvRow(
          'allow_ontology_drift',
          `<code>${escapeHtml(String(renewalRule.allow_ontology_drift))}</code>`,
        )}
      </div>`
    : '<p class="muted">No automatic recertification renewal rule declared.</p>';
  const reclamationApprovalSection = reclamationApproval
    ? `<div class="kv">
        ${kvRow('Quorum', escapeHtml(String(reclamationApproval.quorum)))}
        ${kvRow(
          'Signed approvals required',
          escapeHtml(String(reclamationApproval.require_signed_approvals)),
        )}
        ${kvRow(
          'Allowed approver key refs',
          reclamationApproval.allowed_approver_key_refs &&
            reclamationApproval.allowed_approver_key_refs.length > 0
            ? reclamationApproval.allowed_approver_key_refs
                .map((keyRef) => `<code>${escapeHtml(keyRef)}</code>`)
                .join(', ')
            : '<span class="muted">—</span>',
        )}
      </div>`
    : '<p class="muted">No GC reclamation approval rule declared.</p>';
  const gatesSection =
    gates === null
      ? '<p class="muted">Lifecycle gates could not be normalized from this package.</p>'
      : `<div class="kv">
          ${POLICY_GATE_BOOLEAN_FIELDS.map((field) =>
            kvRow(field, `<code>${escapeHtml(String(gates[field]))}</code>`),
          ).join('')}
          ${kvRow(
            'required_ontology_version',
            gates.required_ontology_version
              ? `<code>${escapeHtml(gates.required_ontology_version)}</code> ${copyButton(
                  gates.required_ontology_version,
                )}`
              : '<span class="muted">—</span>',
          )}
        </div>`;
  return `<section class="panel">
    <div class="version-head">
      <h2>Selected policy package <code>${escapeHtml(version)}</code></h2>
      <code>${escapeHtml(selectedPolicy.shapes_format)}</code>
    </div>
    <div class="kv">
      ${kvRow(
        'Policy version',
        `<code>${escapeHtml(selectedPolicy.policy_version)}</code> ${copyButton(
          selectedPolicy.policy_version,
        )}`,
      )}
      ${kvRow(
        'Artifact URN',
        `<code>${escapeHtml(selectedPolicy.artifact_urn)}</code> ${copyButton(
          selectedPolicy.artifact_urn,
        )}`,
      )}
      ${kvRow('Package SHA-256', renderDigestValue(selectedPolicy.sha256))}
      ${kvRow('Shapes format', `<code>${escapeHtml(selectedPolicy.shapes_format)}</code>`)}
      ${kvRow(
        'Created',
        `${escapeHtml(selectedPolicy.created_at)} · ${escapeHtml(selectedPolicy.created_by)}`,
      )}
      ${kvRow('Description', renderNullableText(selectedPolicy.description))}
    </div>
    <h3>Lifecycle gates</h3>
    ${gatesSection}
    <h3>GC reclamation approval rule</h3>
    ${reclamationApprovalSection}
    <h3>Automatic recertification renewal rule</h3>
    ${renewalSection}
    ${renderPackageDocument('Shapes document', selectedPolicy.shapes, 'No shapes document recorded.')}
    <p class="button-row">
      <a role="button" class="secondary" href="${escapeHtml(clearHref)}">Clear selection</a>
    </p>
  </section>`;
}

function renderOntologyPackageDetail(
  selectedOntology: OntologyPackageDetails,
  requestedVersion: string,
  clearHref: string,
): string {
  const version = selectedOntology.ontology_version || requestedVersion;
  const supersedes = selectedOntology.supersedes_ontology_version
    ? `<a href="/packages?ontology_version=${escapeHtml(
        encodeQueryComponent(selectedOntology.supersedes_ontology_version),
      )}"><code>${escapeHtml(selectedOntology.supersedes_ontology_version)}</code></a>`
    : '<span class="muted">—</span>';
  const supersededBy =
    selectedOntology.superseded_by_ontology_versions.length === 0
      ? '<span class="muted">—</span>'
      : selectedOntology.superseded_by_ontology_versions
          .map(
            (superseder) =>
              `<div><a href="/packages?ontology_version=${escapeHtml(
                encodeQueryComponent(superseder),
              )}"><code>${escapeHtml(superseder)}</code></a></div>`,
          )
          .join('');
  return `<section class="panel">
    <div class="version-head">
      <h2>Selected ontology package <code>${escapeHtml(version)}</code></h2>
      <code>${escapeHtml(selectedOntology.ontology_kind)}</code>
    </div>
    <div class="kv">
      ${kvRow(
        'Ontology version',
        `<code>${escapeHtml(selectedOntology.ontology_version)}</code> ${copyButton(
          selectedOntology.ontology_version,
        )}`,
      )}
      ${kvRow('Ontology kind', `<code>${escapeHtml(selectedOntology.ontology_kind)}</code>`)}
      ${kvRow('Ontology format', `<code>${escapeHtml(selectedOntology.ontology_format)}</code>`)}
      ${kvRow(
        'Reasoning profile',
        `<code>${escapeHtml(selectedOntology.reasoning_profile)}</code>`,
      )}
      ${kvRow(
        'Normalized axiom counts',
        `<code>${escapeHtml(
          JSON.stringify(selectedOntology.normalized_axiom_counts),
        )}</code>`,
      )}
      ${kvRow(
        'Imports',
        selectedOntology.imports.length > 0
          ? selectedOntology.imports.map((entry) => `<code>${escapeHtml(entry)}</code>`).join(' ')
          : '<span class="muted">—</span>',
      )}
      ${kvRow(
        'Artifact URN',
        `<code>${escapeHtml(selectedOntology.artifact_urn)}</code> ${copyButton(
          selectedOntology.artifact_urn,
        )}`,
      )}
      ${kvRow('Package SHA-256', renderDigestValue(selectedOntology.sha256))}
      ${kvRow('Canonical RDF SHA-256', renderDigestValue(selectedOntology.canonical_rdf_sha256))}
      ${kvRow(
        'Canonical RDF artifact URN',
        `<code>${escapeHtml(selectedOntology.canonical_rdf_artifact_urn)}</code> ${copyButton(
          selectedOntology.canonical_rdf_artifact_urn,
        )}`,
      )}
      ${kvRow('Supersedes', supersedes)}
      ${kvRow('Superseded by', supersededBy)}
      ${kvRow(
        'Created',
        `${escapeHtml(selectedOntology.created_at)} · ${escapeHtml(selectedOntology.created_by)}`,
      )}
      ${kvRow('Description', renderNullableText(selectedOntology.description))}
    </div>
    ${renderPackageDocument('Ontology document', selectedOntology.ontology, 'No ontology document recorded.')}
    <p class="button-row">
      <a role="button" class="secondary" href="${escapeHtml(clearHref)}">Clear selection</a>
    </p>
  </section>`;
}

export function renderPackages(input: {
  policies?: PolicyPackageDetails[];
  ontologyPackages?: OntologyPackageDetails[];
  selectedPolicy?: PolicyPackageDetails;
  selectedOntology?: OntologyPackageDetails;
  error?: string;
  values?: { policyVersion?: string; ontologyVersion?: string };
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const intro = `
    <section class="panel">
      <h2>Read-only policy and ontology packages</h2>
      <p class="hero-sub">Inspect registered policy and ontology packages, exact-version records, lifecycle gates, shapes/ontology documents, digests, and lineage through the anonymous package GET routes.</p>
      <p class="muted">Nothing on this page registers, mutates, or executes packages; no package-management controls are exposed.</p>
      <form method="get" action="/packages">
        <label for="package-policy-version">Policy version (optional, up to 200 characters)</label>
        <input id="package-policy-version" name="policy_version" type="text" maxlength="200" value="${escapeHtml(
          values.policyVersion ?? '',
        )}" placeholder="policy-v1.0.0" />
        <label for="package-ontology-version">Ontology version (optional, up to 200 characters)</label>
        <input id="package-ontology-version" name="ontology_version" type="text" maxlength="200" value="${escapeHtml(
          values.ontologyVersion ?? '',
        )}" placeholder="skill-area-v1.0.0" />
        <button type="submit">Inspect</button>
      </form>
    </section>`;

  const policies =
    input.policies === undefined
      ? undefined
      : [...input.policies].sort((a, b) => a.policy_version.localeCompare(b.policy_version));
  const policyListSection =
    policies === undefined
      ? ''
      : `<section class="panel">
          <h2>Policy packages</h2>
          <p class="muted">${escapeHtml(String(policies.length))} policy package${
            policies.length === 1 ? '' : 's'
          } returned. Select a policy version to inspect its exact record, lifecycle gates, and shapes document.</p>
          ${
            policies.length === 0
              ? '<div class="empty"><p>No policy packages are registered.</p></div>'
              : renderTable(
                  ['Policy version', 'Shapes format', 'Gates', 'Registered', 'By', 'Digest'],
                  policies.map((policy) => [
                    `<a href="/packages?policy_version=${escapeHtml(
                      encodeQueryComponent(policy.policy_version),
                    )}"><code>${escapeHtml(policy.policy_version)}</code></a>`,
                    `<code>${escapeHtml(policy.shapes_format)}</code>`,
                    renderPolicyGateSummary(policy.gates),
                    escapeHtml(policy.created_at),
                    escapeHtml(policy.created_by),
                    renderDigestValue(policy.sha256),
                  ]),
                  '',
                  'policy-packages-table',
                )
          }
        </section>`;

  const ontologyPackages =
    input.ontologyPackages === undefined
      ? undefined
      : [...input.ontologyPackages].sort((a, b) =>
          a.ontology_version.localeCompare(b.ontology_version),
        );
  const ontologyListSection =
    ontologyPackages === undefined
      ? ''
      : `<section class="panel">
          <h2>Ontology packages</h2>
          <p class="muted">${escapeHtml(String(ontologyPackages.length))} ontology package${
            ontologyPackages.length === 1 ? '' : 's'
          } returned. Select an ontology version to inspect its exact record, lineage, canonical RDF digests, and ontology document.</p>
          ${
            ontologyPackages.length === 0
              ? '<div class="empty"><p>No ontology packages are registered.</p></div>'
              : renderTable(
                  ['Ontology version', 'Kind', 'Format', 'Supersedes', 'Registered', 'By', 'Digest'],
                  ontologyPackages.map((pkg) => [
                    `<a href="/packages?ontology_version=${escapeHtml(
                      encodeQueryComponent(pkg.ontology_version),
                    )}"><code>${escapeHtml(pkg.ontology_version)}</code></a>`,
                    `<code>${escapeHtml(pkg.ontology_kind)}</code>`,
                    `<code>${escapeHtml(pkg.ontology_format)}</code>`,
                    pkg.supersedes_ontology_version
                      ? `<a href="/packages?ontology_version=${escapeHtml(
                          encodeQueryComponent(pkg.supersedes_ontology_version),
                        )}"><code>${escapeHtml(pkg.supersedes_ontology_version)}</code></a>`
                      : '<span class="muted">—</span>',
                    escapeHtml(pkg.created_at),
                    escapeHtml(pkg.created_by),
                    renderDigestValue(pkg.sha256),
                  ]),
                  '',
                  'ontology-packages-table',
                )
          }
        </section>`;

  const clearPolicyHref = values.ontologyVersion
    ? `/packages?ontology_version=${encodeQueryComponent(values.ontologyVersion)}`
    : '/packages';
  const clearOntologyHref = values.policyVersion
    ? `/packages?policy_version=${encodeQueryComponent(values.policyVersion)}`
    : '/packages';
  const selectedPolicySection =
    input.selectedPolicy !== undefined
      ? renderPolicyPackageDetail(
          input.selectedPolicy,
          values.policyVersion ?? '',
          clearPolicyHref,
        )
      : '';
  const selectedOntologySection =
    input.selectedOntology !== undefined
      ? renderOntologyPackageDetail(
          input.selectedOntology,
          values.ontologyVersion ?? '',
          clearOntologyHref,
        )
      : '';

  return renderPage(
    'Packages',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Packages</p>
      ${renderError(input.error)}
      ${intro}
      ${policyListSection}
      ${selectedPolicySection}
      ${ontologyListSection}
      ${selectedOntologySection}
    `,
    input.page,
  );
}

const DE_FACTO_TERM_STATUSES = ['candidate', 'promoted', 'rejected'] as const;
const DE_FACTO_ANALYSIS_ORIGINS = [
  '',
  'all',
  'draft_validation',
  'runtime_observation',
] as const;

const DE_FACTO_TOTAL_ROWS: Array<[keyof DeFactoVocabularyAnalysis['totals'], string]> = [
  ['versions_analyzed', 'versions_analyzed'],
  ['versions_with_claims', 'versions_with_claims'],
  ['versions_without_ontology', 'versions_without_ontology'],
  ['claims_total', 'claims_total'],
  ['distinct_claims', 'distinct_claims'],
  ['bound_claims', 'bound_claims'],
  ['unbound_claims', 'unbound_claims'],
];

function renderDeFactoSourceCounts(sources: {
  mcp_search: number;
  api_search: number;
  mcp_load: number;
  custom: number;
}): string {
  return `<code>mcp_search=${escapeHtml(String(sources.mcp_search))}</code>, <code>api_search=${escapeHtml(
    String(sources.api_search),
  )}</code>, <code>mcp_load=${escapeHtml(String(sources.mcp_load))}</code>, <code>custom=${escapeHtml(
    String(sources.custom),
  )}</code>`;
}

function renderDeFactoStatusBadge(status: DeFactoTermDetails['status']): string {
  const tone = status === 'promoted' ? 'published' : status === 'rejected' ? 'revoked' : 'pending';
  return `<span class="state-badge ${tone}">${escapeHtml(status)}</span>`;
}

function renderDeFactoCodeList(values: string[]): string {
  if (values.length === 0) return '<span class="muted">—</span>';
  return values
    .map((value) => `<div><code>${escapeHtml(value)}</code> ${copyButton(value)}</div>`)
    .join('');
}

export function renderDeFactoTerms(input: {
  terms?: DeFactoTermDetails[];
  analysis?: DeFactoVocabularyAnalysis;
  error?: string;
  values?: {
    status?: string;
    ontologyVersion?: string;
    origin?: string;
    since?: string;
    until?: string;
    windowDays?: string;
  };
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const selectedStatus = (DE_FACTO_TERM_STATUSES as readonly string[]).includes(
    values.status ?? '',
  )
    ? (values.status ?? '')
    : '';
  const selectedOrigin = (DE_FACTO_ANALYSIS_ORIGINS as readonly string[]).includes(
    values.origin ?? '',
  )
    ? (values.origin ?? '')
    : '';
  const statusOptions: Array<[string, string]> = [
    ['', 'All statuses'],
    ...DE_FACTO_TERM_STATUSES.map((status): [string, string] => [status, status]),
  ];
  const originOptions: Array<[string, string]> = [
    ['', 'All origins'],
    ['all', 'all'],
    ['draft_validation', 'draft_validation'],
    ['runtime_observation', 'runtime_observation'],
  ];
  const filterForm = `
    <section class="panel">
      <h2>Inspect de facto vocabulary</h2>
      <p class="hero-sub">Read-only de facto term records and advisory corpus analysis over the anonymous de-facto vocabulary GET routes, including merged runtime observation summaries.</p>
      <p class="muted">Nothing on this page records candidates, reviews or promotes terms, mutates ontologies, or writes state; no term-review controls are exposed.</p>
      <form method="get" action="/de-facto-terms">
        <label for="de-facto-status">Term status (optional)</label>
        <select id="de-facto-status" name="status">
          ${renderSelectOptions(statusOptions, selectedStatus)}
        </select>
        <label for="de-facto-ontology-version">Ontology version filter (optional, up to 200 characters)</label>
        <input id="de-facto-ontology-version" name="ontology_version" type="text" maxlength="200" value="${escapeHtml(
          values.ontologyVersion ?? '',
        )}" placeholder="skill-area/v1" />
        <label for="de-facto-origin">Analysis origin (optional)</label>
        <select id="de-facto-origin" name="origin">
          ${renderSelectOptions(originOptions, selectedOrigin)}
        </select>
        <label for="de-facto-since">Observed since (optional ISO timestamp, up to 100 characters)</label>
        <input id="de-facto-since" name="since" type="text" maxlength="100" value="${escapeHtml(
          values.since ?? '',
        )}" placeholder="2026-01-01T00:00:00.000Z" />
        <label for="de-facto-until">Observed until (optional ISO timestamp, up to 100 characters)</label>
        <input id="de-facto-until" name="until" type="text" maxlength="100" value="${escapeHtml(
          values.until ?? '',
        )}" placeholder="2026-12-31T23:59:59.999Z" />
        <label for="de-facto-window-days">Runtime window days (optional, 1-365)</label>
        <input id="de-facto-window-days" name="window_days" type="text" maxlength="3" value="${escapeHtml(
          values.windowDays ?? '',
        )}" placeholder="90" />
        <button type="submit">Inspect</button>
      </form>
    </section>`;

  const terms =
    input.terms === undefined
      ? undefined
      : [...input.terms].sort((a, b) => a.term.localeCompare(b.term));
  const termsSection =
    terms === undefined
      ? ''
      : `<section class="panel">
          <h2>De facto terms</h2>
          <p class="muted">${escapeHtml(String(terms.length))} de facto term${
            terms.length === 1 ? '' : 's'
          } returned${
            selectedStatus ? ` for status <code>${escapeHtml(selectedStatus)}</code>` : ''
          }. Rows are sorted by term; review and promotion actions stay on the ontology page.</p>
          ${
            terms.length === 0
              ? '<div class="empty"><p>No de facto terms recorded.</p></div>'
              : renderTable(
                  [
                    'Term',
                    'Status',
                    'Origin',
                    'Seen',
                    'Runtime observations',
                    'First seen',
                    'Last seen',
                    'Reviewed',
                    'Promoted into',
                    'Example publication URNs',
                  ],
                  terms.map((term) => [
                    `<code>${escapeHtml(term.term)}</code> ${copyButton(
                      term.term,
                    )}<div class="muted"><code>${escapeHtml(term.urn)}</code></div>`,
                    renderDeFactoStatusBadge(term.status),
                    escapeHtml(
                      term.origin ??
                        ((term.runtime_observation_count ?? 0) > 0
                          ? 'runtime_observation'
                          : 'draft_validation'),
                    ),
                    `<code>${escapeHtml(String(term.seen_count))}</code>`,
                    `<code>${escapeHtml(String(term.runtime_observation_count ?? 0))}</code>`,
                    escapeHtml(term.first_seen_at),
                    escapeHtml(term.last_seen_at),
                    term.reviewed_by || term.reviewed_at
                      ? `${escapeHtml(term.reviewed_by ?? '—')} · ${escapeHtml(term.reviewed_at ?? '—')}`
                      : '<span class="muted">—</span>',
                    term.promoted_into_ontology_version
                      ? `<a href="/packages?ontology_version=${escapeHtml(
                          encodeQueryComponent(term.promoted_into_ontology_version),
                        )}"><code>${escapeHtml(term.promoted_into_ontology_version)}</code></a>`
                      : '<span class="muted">—</span>',
                    renderDeFactoCodeList(term.example_publication_urns),
                  ]),
                  '',
                  'de-facto-terms-table',
                )
          }
        </section>`;

  const analysis = input.analysis;
  let analysisSection = '';
  if (analysis !== undefined) {
    const totalsGrid = `<div class="kv">${DE_FACTO_TOTAL_ROWS.map(([key, label]) =>
      kvRow(label, `<code>${escapeHtml(String(analysis.totals[key]))}</code>`),
    ).join('')}</div>`;
    const candidateSection =
      analysis.candidates.length === 0
        ? '<div class="empty"><p>No candidate terms recorded for this analysis.</p></div>'
        : renderTable(
            [
              'Term',
              'Origin',
              'Occurrences',
              'Runtime observations',
              'Runtime sources',
              'Runtime first observed',
              'Runtime last observed',
              'Runtime principals',
              'Bound in',
              'Unbound in',
              'Example version URNs',
            ],
            analysis.candidates.map((candidate) => [
              `<code>${escapeHtml(candidate.term)}</code> ${copyButton(candidate.term)}`,
              escapeHtml(
                candidate.origin ??
                  ((candidate.runtime_observations ?? 0) > 0
                    ? 'runtime_observation'
                    : 'draft_validation'),
              ),
              `<code>${escapeHtml(String(candidate.occurrences))}</code>`,
              `<code>${escapeHtml(String(candidate.runtime_observations ?? 0))}</code>`,
              renderDeFactoSourceCounts(
                candidate.runtime_sources ?? {
                  mcp_search: 0,
                  api_search: 0,
                  mcp_load: 0,
                  custom: 0,
                },
              ),
              escapeHtml(candidate.runtime_first_observed_at ?? '—'),
              escapeHtml(candidate.runtime_last_observed_at ?? '—'),
              `<code>${escapeHtml(candidate.runtime_distinct_principals ?? '0')}</code>`,
              renderDeFactoCodeList(candidate.bound_in),
              renderDeFactoCodeList(candidate.unbound_in),
              renderDeFactoCodeList(candidate.example_version_urns),
            ]),
            '',
            'de-facto-candidates-table',
          );
    const ontologyAnalysisSection =
      analysis.ontology_versions.length === 0
        ? '<div class="empty"><p>No ontology versions analyzed.</p></div>'
        : renderTable(
            [
              'Ontology version',
              'Versions analyzed',
              'Claims total',
              'Distinct claims',
              'Unbound claims',
              'Unbound terms',
            ],
            analysis.ontology_versions.map((entry) => [
              `<a href="/packages?ontology_version=${escapeHtml(
                encodeQueryComponent(entry.ontology_version),
              )}"><code>${escapeHtml(entry.ontology_version)}</code></a>`,
              `<code>${escapeHtml(String(entry.versions_analyzed))}</code>`,
              `<code>${escapeHtml(String(entry.claims_total))}</code>`,
              `<code>${escapeHtml(String(entry.distinct_claims))}</code>`,
              `<code>${escapeHtml(String(entry.unbound_claims))}</code>`,
              renderDeFactoCodeList(entry.unbound_terms),
            ]),
            '',
            'de-facto-ontology-analysis-table',
          );
    const filterNote = values.ontologyVersion
      ? ` Filtered to ontology version <code>${escapeHtml(values.ontologyVersion)}</code>.`
      : '';
    const runtime = analysis.runtime_observations;
    let runtimeSection = '';
    if (runtime) {
      const runtimeTotals = `<div class="kv">${kvRow(
        'total_observations',
        `<code>${escapeHtml(String(runtime.total_observations))}</code>`,
      )}${kvRow(
        'distinct_terms',
        `<code>${escapeHtml(String(runtime.distinct_terms))}</code>`,
      )}${kvRow('sources', renderDeFactoSourceCounts(runtime.sources))}${kvRow(
        'first_observed_at',
        escapeHtml(runtime.first_observed_at ?? '—'),
      )}${kvRow(
        'last_observed_at',
        escapeHtml(runtime.last_observed_at ?? '—'),
      )}${kvRow(
        'distinct_principals',
        `<code>${escapeHtml(runtime.distinct_principals)}</code>`,
      )}${kvRow(
        'window_days',
        runtime.window_days === null
          ? '<span class="muted">—</span>'
          : `<code>${escapeHtml(String(runtime.window_days))}</code>`,
      )}${kvRow('since', escapeHtml(runtime.since ?? '—'))}${kvRow(
        'until',
        escapeHtml(runtime.until ?? '—'),
      )}</div>`;
      const runtimeOntologySection =
        runtime.ontology_versions.length === 0
          ? '<div class="empty"><p>No runtime ontology-version observations in this window.</p></div>'
          : renderTable(
              [
                'Ontology version',
                'Observations',
                'Bound observations',
                'Unbound observations',
                'Unclassified observations',
                'Distinct terms',
              ],
              runtime.ontology_versions.map((entry) => [
                `<a href="/packages?ontology_version=${escapeHtml(
                  encodeQueryComponent(entry.ontology_version),
                )}"><code>${escapeHtml(entry.ontology_version)}</code></a>`,
                `<code>${escapeHtml(String(entry.observations))}</code>`,
                `<code>${escapeHtml(String(entry.bound_observations))}</code>`,
                `<code>${escapeHtml(String(entry.unbound_observations))}</code>`,
                `<code>${escapeHtml(String(entry.unclassified_observations))}</code>`,
                `<code>${escapeHtml(String(entry.distinct_terms))}</code>`,
              ]),
              '',
              'de-facto-runtime-ontology-table',
            );
      runtimeSection = `<h3>Runtime observations (advisory)</h3>
        <p class="muted">Bounded runtime observation aggregates from the API-only feed; distinct principals are privacy-bucketed and never listed. Observations never mutate ontologies or trigger promotion.</p>
        ${runtimeTotals}
        ${runtimeOntologySection}`;
    }
    analysisSection = `<section class="panel">
      <h2>Advisory corpus analysis</h2>
      <p class="muted">Advisory corpus mining results from read-only capability-claim analysis.${filterNote} Nothing here records candidates, reviews or promotes terms, mutates ontologies, or writes state.</p>
      <h3>Totals</h3>
      ${totalsGrid}
      <h3>Candidate terms</h3>
      ${candidateSection}
      <h3>Per-ontology analysis</h3>
      ${ontologyAnalysisSection}
      ${runtimeSection}
    </section>`;
  }

  return renderPage(
    'De facto terms',
    `
      <p class="breadcrumb"><a href="/">Home</a> / De facto terms</p>
      ${renderError(input.error)}
      ${filterForm}
      ${termsSection}
      ${analysisSection}
    `,
    input.page,
  );
}

type TimeAwareFormValues = {
  validAt?: string;
  transactionAsOf?: string;
  commitUrn?: string;
  baseCommitUrn?: string;
  commitId?: string;
  baseCommitId?: string;
  otherCommitId?: string;
  maxDepth?: string;
  maxNodes?: string;
  pointerKind?: string;
  pointerName?: string;
  author?: string;
  since?: string;
  until?: string;
  limit?: string;
  offset?: string;
  refName?: string;
  tagName?: string;
  workspaceId?: string;
};

const TIME_AWARE_FIELDS: Array<{
  key: keyof TimeAwareFormValues;
  name: string;
  label: string;
  placeholder: string;
  maxLength: number;
}> = [
  {
    key: 'validAt',
    name: 'valid_at',
    label: 'Valid at (ISO-like datetime, optional)',
    placeholder: '2026-03-03T00:00:00Z',
    maxLength: 100,
  },
  {
    key: 'transactionAsOf',
    name: 'transaction_as_of',
    label: 'Transaction as of (ISO-like datetime, optional)',
    placeholder: '2026-03-10T00:00:00Z',
    maxLength: 100,
  },
  {
    key: 'commitUrn',
    name: 'commit_urn',
    label: 'Commit URN filter for refs/tags (optional)',
    placeholder: 'urn:sg:commit:c1',
    maxLength: 500,
  },
  {
    key: 'baseCommitUrn',
    name: 'base_commit_urn',
    label: 'Base commit URN filter for workspaces (optional)',
    placeholder: 'urn:sg:commit:c1',
    maxLength: 500,
  },
  {
    key: 'commitId',
    name: 'commit_id',
    label: 'Commit id (optional exact detail)',
    placeholder: 'c1',
    maxLength: 500,
  },
  {
    key: 'baseCommitId',
    name: 'base_commit_id',
    label: 'Base commit id for diff/range (optional; diff defaults to the single parent)',
    placeholder: 'c0',
    maxLength: 500,
  },
  {
    key: 'otherCommitId',
    name: 'other_commit_id',
    label: 'Other commit id for merge base (optional; requires commit id)',
    placeholder: 'c0',
    maxLength: 500,
  },
  {
    key: 'maxDepth',
    name: 'max_depth',
    label: 'Commit graph max depth for ancestry/descendants/merge-base/range (1..25, optional)',
    placeholder: '10',
    maxLength: 2,
  },
  {
    key: 'maxNodes',
    name: 'max_nodes',
    label: 'Commit graph max nodes for ancestry/descendants/merge-base/range (1..500, optional)',
    placeholder: '200',
    maxLength: 3,
  },
  {
    key: 'pointerKind',
    name: 'pointer_kind',
    label: 'Timeline pointer kind (ref | workspace, optional)',
    placeholder: 'ref',
    maxLength: 20,
  },
  {
    key: 'pointerName',
    name: 'pointer_name',
    label: 'Timeline pointer name filter (optional)',
    placeholder: 'main',
    maxLength: 500,
  },
  {
    key: 'author',
    name: 'author',
    label: 'Timeline author filter (optional)',
    placeholder: 'pablo',
    maxLength: 200,
  },
  {
    key: 'since',
    name: 'since',
    label: 'Timeline recorded since (ISO-like datetime, optional)',
    placeholder: '2026-03-01T00:00:00Z',
    maxLength: 100,
  },
  {
    key: 'until',
    name: 'until',
    label: 'Timeline recorded until (ISO-like datetime, optional)',
    placeholder: '2026-03-10T00:00:00Z',
    maxLength: 100,
  },
  {
    key: 'limit',
    name: 'limit',
    label: 'Timeline limit (1..200, optional)',
    placeholder: '50',
    maxLength: 3,
  },
  {
    key: 'offset',
    name: 'offset',
    label: 'Timeline offset (>=0, optional)',
    placeholder: '0',
    maxLength: 9,
  },
  {
    key: 'refName',
    name: 'ref_name',
    label: 'Ref name (optional exact detail)',
    placeholder: 'main',
    maxLength: 500,
  },
  {
    key: 'tagName',
    name: 'tag_name',
    label: 'Tag name (optional exact detail)',
    placeholder: 'v1',
    maxLength: 500,
  },
  {
    key: 'workspaceId',
    name: 'workspace_id',
    label: 'Workspace id (optional exact detail)',
    placeholder: 'ws-1',
    maxLength: 500,
  },
];

function buildTimeAwareHref(
  values: TimeAwareFormValues,
  overrides: Partial<TimeAwareFormValues> = {},
): string {
  const merged: TimeAwareFormValues = { ...values, ...overrides };
  const params: string[] = [];
  for (const field of TIME_AWARE_FIELDS) {
    const value = merged[field.key];
    if (value) params.push(`${field.name}=${encodeQueryComponent(value)}`);
  }
  return params.length > 0 ? `/time-aware?${params.join('&')}` : '/time-aware';
}

function timeAwareEntityId(
  summary: TimeAwareSummary,
  propertyKey: string,
  urnPrefix: string,
): string {
  const raw = summary.properties[propertyKey];
  if (typeof raw === 'string' && raw.length > 0) return raw;
  return summary.urn.startsWith(urnPrefix) ? summary.urn.slice(urnPrefix.length) : summary.urn;
}

function renderTimeAwareProperties(properties: Record<string, unknown>): string {
  const entries = Object.entries(properties);
  if (entries.length === 0) return '<span class="muted">—</span>';
  return entries
    .map(
      ([key, value]) =>
        `<div><span class="muted">${escapeHtml(key)}:</span> <code>${escapeHtml(
          stringifyValue(value),
        )}</code></div>`,
    )
    .join('');
}

function renderTimeAwareSummaryTable(
  title: string,
  items: TimeAwareSummary[],
  tableId: string,
  emptyLabel: string,
): string {
  if (items.length === 0) {
    return `<h3>${escapeHtml(title)}</h3><p class="muted">${escapeHtml(emptyLabel)}</p>`;
  }
  return `<h3>${escapeHtml(title)}</h3>${renderTable(
    ['URN', 'Properties'],
    items.map((item) => [
      `<code>${escapeHtml(item.urn)}</code> ${copyButton(item.urn)}`,
      renderTimeAwareProperties(item.properties),
    ]),
    '',
    tableId,
  )}`;
}

function renderTimeAwareSummaryCard(
  title: string,
  summary: TimeAwareSummary | null,
  emptyLabel: string,
): string {
  if (!summary) {
    return `<h3>${escapeHtml(title)}</h3><p class="muted">${escapeHtml(emptyLabel)}</p>`;
  }
  return `<h3>${escapeHtml(title)}</h3>
    <p class="detail-urn">URN <code>${escapeHtml(summary.urn)}</code> ${copyButton(summary.urn)}</p>
    ${renderPropertiesTable(summary.properties)}`;
}

function renderTimeAwareListPanel(input: {
  title: string;
  description: string;
  items?: TimeAwareSummary[];
  tableId: string;
  emptyLabel: string;
  idOf: (summary: TimeAwareSummary) => string;
  hrefFor: (id: string) => string;
}): string {
  const items = input.items;
  if (items === undefined) return '';
  const rows = items.map((summary) => {
    const id = input.idOf(summary);
    return [
      `<code>${escapeHtml(summary.urn)}</code> ${copyButton(summary.urn)}`,
      renderTimeAwareProperties(summary.properties),
      `<a href="${escapeHtml(input.hrefFor(id))}">Inspect</a>`,
    ];
  });
  return `<section class="panel">
    <h2>${escapeHtml(input.title)}</h2>
    <p class="muted">${escapeHtml(input.description)} ${escapeHtml(String(items.length))} record${
      items.length === 1 ? '' : 's'
    } returned.</p>
    ${
      items.length === 0
        ? `<div class="empty"><p>${escapeHtml(input.emptyLabel)}</p></div>`
        : renderTable(['URN', 'Properties', 'Inspect'], rows, '', input.tableId)
    }
  </section>`;
}

function renderTimeAwareCommitDetail(
  details: TimeAwareCommitDetails,
  requestedId: string,
  clearHref: string,
): string {
  const commitId =
    timeAwareEntityId(details.commit, 'commit_id', 'urn:sg:commit:') || requestedId;
  return `<section class="panel">
    <h2>Selected commit <code>${escapeHtml(commitId)}</code></h2>
    <p class="detail-urn">URN <code>${escapeHtml(details.commit.urn)}</code> ${copyButton(
      details.commit.urn,
    )}</p>
    ${renderPropertiesTable(details.commit.properties)}
    ${renderTimeAwareSummaryTable(
      'Parent commits',
      details.parent_commits,
      'time-aware-commit-parents',
      'No parent commits recorded.',
    )}
    ${renderTimeAwareSummaryTable(
      'Child commits',
      details.child_commits,
      'time-aware-commit-children',
      'No child commits recorded.',
    )}
    ${renderTimeAwareSummaryTable(
      'Included manifests',
      details.manifests,
      'time-aware-commit-manifests',
      'No manifests included.',
    )}
    ${renderTimeAwareSummaryTable(
      'Resolved blobs',
      details.blobs,
      'time-aware-commit-blobs',
      'No blobs resolved.',
    )}
    ${renderTimeAwareSummaryTable(
      'Pointing refs',
      details.refs,
      'time-aware-commit-refs',
      'No refs point to this commit.',
    )}
    ${renderTimeAwareSummaryTable(
      'Pointing tags',
      details.tags,
      'time-aware-commit-tags',
      'No tags point to this commit.',
    )}
    ${renderTimeAwareSummaryTable(
      'Based-on workspaces',
      details.workspaces,
      'time-aware-commit-workspaces',
      'No workspaces are based on this commit.',
    )}
    <p class="button-row">
      <a role="button" class="secondary" href="${escapeHtml(clearHref)}">Clear selection</a>
    </p>
  </section>`;
}

function renderTimeAwareManifestDelta(manifests: TimeAwareManifestDelta): string {
  const changedRows =
    manifests.changed.length === 0
      ? '<p class="muted">No changed manifests (manifests are immutable; shared URNs are unchanged).</p>'
      : renderTable(
          ['Manifest id', 'Before', 'After'],
          manifests.changed.map((change) => [
            `<code>${escapeHtml(change.manifest_id)}</code>`,
            `<code>${escapeHtml(change.before.urn)}</code>`,
            `<code>${escapeHtml(change.after.urn)}</code>`,
          ]),
          '',
          'time-aware-manifest-diff-changed',
        );
  return `<h3>Manifest delta</h3>
    ${renderTimeAwareSummaryTable(
      'Added manifests',
      manifests.added,
      'time-aware-manifest-diff-added',
      'No manifests added.',
    )}
    ${renderTimeAwareSummaryTable(
      'Removed manifests',
      manifests.removed,
      'time-aware-manifest-diff-removed',
      'No manifests removed.',
    )}
    ${changedRows}
    ${renderTimeAwareSummaryTable(
      'Unchanged manifests',
      manifests.unchanged,
      'time-aware-manifest-diff-unchanged',
      'No manifests unchanged.',
    )}`;
}

function renderTimeAwareBlobDelta(blobs: TimeAwareBlobDelta): string {
  const changedRows =
    blobs.changed.length === 0
      ? '<p class="muted">No blobs changed at the same original path.</p>'
      : renderTable(
          ['Original path', 'Before', 'After'],
          blobs.changed.map((change) => [
            `<code>${escapeHtml(change.original_path)}</code>`,
            `<code>${escapeHtml(change.before.urn)}</code>`,
            `<code>${escapeHtml(change.after.urn)}</code>`,
          ]),
          '',
          'time-aware-blob-diff-changed',
        );
  return `<h3>Blob delta</h3>
    ${renderTimeAwareSummaryTable(
      'Added blobs',
      blobs.added,
      'time-aware-blob-diff-added',
      'No blobs added.',
    )}
    ${renderTimeAwareSummaryTable(
      'Removed blobs',
      blobs.removed,
      'time-aware-blob-diff-removed',
      'No blobs removed.',
    )}
    ${changedRows}
    ${renderTimeAwareSummaryTable(
      'Unchanged blobs',
      blobs.unchanged,
      'time-aware-blob-diff-unchanged',
      'No blobs unchanged.',
    )}`;
}

function renderTimeAwareCommitDiffPanel(input: {
  diff: TimeAwareCommitDiff;
  requestedCommitId: string;
  requestedBaseCommitId: string;
}): string {
  const commitId =
    timeAwareEntityId(input.diff.commit, 'commit_id', 'urn:sg:commit:') ||
    input.requestedCommitId;
  const baseId = input.diff.base_commit
    ? timeAwareEntityId(input.diff.base_commit, 'commit_id', 'urn:sg:commit:')
    : input.requestedBaseCommitId;
  return `<section class="panel" id="time-aware-commit-diff-panel">
    <h2>Manifest-first commit diff <code>${escapeHtml(commitId)}</code>${
      input.diff.base_commit
        ? ` against <code>${escapeHtml(baseId || input.diff.base_commit.urn)}</code>`
        : ' against an empty baseline'
    }</h2>
    <p class="muted">Deterministic read-only delta of manifests and blobs; content changes with the same original_path are paired as changed entries.</p>
    ${renderTimeAwareSummaryCard(
      'Base commit',
      input.diff.base_commit,
      'No base commit (diff against an empty baseline).',
    )}
    ${renderTimeAwareManifestDelta(input.diff.manifests)}
    ${renderTimeAwareBlobDelta(input.diff.blobs)}
  </section>`;
}

function renderTimeAwareCommitAncestryPanel(input: {
  ancestry: TimeAwareCommitAncestry;
  requestedCommitId: string;
}): string {
  const commitId =
    timeAwareEntityId(input.ancestry.commit, 'commit_id', 'urn:sg:commit:') ||
    input.requestedCommitId;
  const ancestors =
    input.ancestry.ancestors.length === 0
      ? '<p class="muted">No ancestor commits within the requested bounds.</p>'
      : renderTable(
          ['Depth', 'Commit URN', 'Properties'],
          input.ancestry.ancestors.map((entry) => [
            escapeHtml(String(entry.depth)),
            `<code>${escapeHtml(entry.commit.urn)}</code> ${copyButton(entry.commit.urn)}`,
            renderTimeAwareProperties(entry.commit.properties),
          ]),
          '',
          'time-aware-commit-ancestry-ancestors',
        );
  const edges =
    input.ancestry.parent_edges.length === 0
      ? '<p class="muted">No parent edges among included commits.</p>'
      : renderTable(
          ['Commit URN', 'Parent commit URN'],
          input.ancestry.parent_edges.map((edge) => [
            `<code>${escapeHtml(edge.commit_urn)}</code>`,
            `<code>${escapeHtml(edge.parent_commit_urn)}</code>`,
          ]),
          '',
          'time-aware-commit-ancestry-edges',
        );
  return `<section class="panel" id="time-aware-commit-ancestry-panel">
    <h2>Commit ancestry graph <code>${escapeHtml(commitId)}</code></h2>
    <p class="muted">Bounded breadth-first ancestors (max depth ${escapeHtml(
      String(input.ancestry.max_depth),
    )}, max nodes ${escapeHtml(String(input.ancestry.max_nodes))})${
      input.ancestry.truncated
        ? '; result truncated by the requested bounds.'
        : '; no matching ancestors fell outside the requested bounds.'
    } Optional temporal filters apply to the focus commit and ancestor visibility.</p>
    <h3>Ancestors</h3>
    ${ancestors}
    <h3>Parent edges</h3>
    ${edges}
  </section>`;
}

function renderTimeAwareCommitDescendantsPanel(input: {
  descendants: TimeAwareCommitDescendants;
  requestedCommitId: string;
}): string {
  const commitId =
    timeAwareEntityId(input.descendants.commit, 'commit_id', 'urn:sg:commit:') ||
    input.requestedCommitId;
  const descendants =
    input.descendants.descendants.length === 0
      ? '<p class="muted">No descendant commits within the requested bounds.</p>'
      : renderTable(
          ['Depth', 'Commit URN', 'Properties'],
          input.descendants.descendants.map((entry) => [
            escapeHtml(String(entry.depth)),
            `<code>${escapeHtml(entry.commit.urn)}</code> ${copyButton(entry.commit.urn)}`,
            renderTimeAwareProperties(entry.commit.properties),
          ]),
          '',
          'time-aware-commit-descendants-descendants',
        );
  const edges =
    input.descendants.child_edges.length === 0
      ? '<p class="muted">No child edges among included commits.</p>'
      : renderTable(
          ['Parent commit URN', 'Child commit URN'],
          input.descendants.child_edges.map((edge) => [
            `<code>${escapeHtml(edge.parent_commit_urn)}</code>`,
            `<code>${escapeHtml(edge.child_commit_urn)}</code>`,
          ]),
          '',
          'time-aware-commit-descendants-edges',
        );
  return `<section class="panel" id="time-aware-commit-descendants-panel">
    <h2>Commit descendants graph <code>${escapeHtml(commitId)}</code></h2>
    <p class="muted">Bounded breadth-first reverse-lineage descendants (max depth ${escapeHtml(
      String(input.descendants.max_depth),
    )}, max nodes ${escapeHtml(String(input.descendants.max_nodes))})${
      input.descendants.truncated
        ? '; result truncated by the requested bounds.'
        : '; no matching descendants fell outside the requested bounds.'
    } Optional temporal filters apply to the focus commit and descendant visibility.</p>
    <h3>Descendants</h3>
    ${descendants}
    <h3>Child edges</h3>
    ${edges}
  </section>`;
}

function renderTimeAwareCommitMergeBasePanel(input: {
  mergeBase: TimeAwareCommitMergeBase;
  requestedCommitId: string;
  requestedOtherCommitId: string;
}): string {
  const commitId =
    timeAwareEntityId(input.mergeBase.commit, 'commit_id', 'urn:sg:commit:') ||
    input.requestedCommitId;
  const otherCommitId =
    timeAwareEntityId(input.mergeBase.other_commit, 'commit_id', 'urn:sg:commit:') ||
    input.requestedOtherCommitId;
  const mergeBases =
    input.mergeBase.merge_bases.length === 0
      ? '<p class="muted">No common ancestor within the requested bounds.</p>'
      : renderTable(
          ['Commit URN', 'Depth from first', 'Depth from other', 'Properties'],
          input.mergeBase.merge_bases.map((entry) => [
            `<code>${escapeHtml(entry.commit.urn)}</code> ${copyButton(entry.commit.urn)}`,
            escapeHtml(String(entry.depth_from_commit)),
            escapeHtml(String(entry.depth_from_other)),
            renderTimeAwareProperties(entry.commit.properties),
          ]),
          '',
          'time-aware-commit-merge-base',
        );
  return `<section class="panel" id="time-aware-commit-merge-base-panel">
    <h2>Commit merge base <code>${escapeHtml(commitId)}</code> and <code>${escapeHtml(
      otherCommitId,
    )}</code></h2>
    <p class="muted">Bounded breadth-first lowest common ancestors (max depth ${escapeHtml(
      String(input.mergeBase.max_depth),
    )}, max nodes ${escapeHtml(String(input.mergeBase.max_nodes))})${
      input.mergeBase.truncated
        ? '; result truncated by the requested bounds.'
        : '; no matching ancestors fell outside the requested bounds.'
    } Optional temporal filters apply to commit visibility.</p>
    ${mergeBases}
  </section>`;
}

function renderTimeAwareCommitRangePanel(input: {
  range: TimeAwareCommitRange;
  requestedCommitId: string;
  requestedBaseCommitId: string;
}): string {
  const commitId =
    timeAwareEntityId(input.range.commit, 'commit_id', 'urn:sg:commit:') ||
    input.requestedCommitId;
  const baseCommitId =
    timeAwareEntityId(input.range.base_commit, 'commit_id', 'urn:sg:commit:') ||
    input.requestedBaseCommitId;
  const commits =
    input.range.commits.length === 0
      ? '<p class="muted">No commits in the requested range within the traversal bounds.</p>'
      : renderTable(
          ['Commit URN', 'Depth from commit', 'Properties'],
          input.range.commits.map((entry) => [
            `<code>${escapeHtml(entry.commit.urn)}</code> ${copyButton(entry.commit.urn)}`,
            escapeHtml(String(entry.depth)),
            renderTimeAwareProperties(entry.commit.properties),
          ]),
          '',
          'time-aware-commit-range',
        );
  return `<section class="panel" id="time-aware-commit-range-panel">
    <h2>Commit range <code>${escapeHtml(baseCommitId)}</code>..<code>${escapeHtml(
      commitId,
    )}</code></h2>
    <p class="muted">Bounded breadth-first commits reachable from the commit and excluding the base commit and its reachable ancestors (max depth ${escapeHtml(
      String(input.range.max_depth),
    )}, max nodes ${escapeHtml(String(input.range.max_nodes))})${
      input.range.truncated
        ? '; result truncated by the requested bounds.'
        : '; no matching commits fell outside the requested bounds.'
    } Optional temporal filters apply to commit/base visibility and ancestor traversal.</p>
    ${commits}
  </section>`;
}

function renderTimeAwarePointerTimelinePanel(input: {
  timeline: TimeAwarePointerTimeline;
  values: TimeAwareFormValues;
}): string {
  const entries = input.timeline.entries;
  const table =
    entries.length === 0
      ? '<p class="muted">No pointer history entries match the requested filters.</p>'
      : renderTable(
          [
            'Recorded at',
            'Kind',
            'Pointer',
            'Version',
            'Operation',
            'Author',
            'Target commit',
            'Previous target',
            'Status transition',
            'History entry',
          ],
          entries.map((entry) => {
            const pointerHref =
              entry.pointer_kind === 'ref'
                ? buildTimeAwareHref(input.values, { refName: entry.pointer_name })
                : buildTimeAwareHref(input.values, { workspaceId: entry.pointer_name });
            return [
              escapeHtml(entry.recorded_at),
              escapeHtml(entry.pointer_kind),
              `<a href="${escapeHtml(pointerHref)}">${escapeHtml(entry.pointer_name)}</a> <code>${escapeHtml(
                entry.pointer_urn,
              )}</code>`,
              escapeHtml(String(entry.pointer_version)),
              escapeHtml(entry.operation),
              escapeHtml(entry.author),
              entry.target_commit_urn
                ? `<code>${escapeHtml(entry.target_commit_urn)}</code>`
                : '<span class="muted">—</span>',
              entry.previous_target_urn
                ? `<code>${escapeHtml(entry.previous_target_urn)}</code>`
                : '<span class="muted">—</span>',
              entry.status
                ? `${escapeHtml(entry.previous_status ?? '—')} → ${escapeHtml(entry.status)}`
                : '<span class="muted">—</span>',
              `<code>${escapeHtml(entry.history_entry.urn)}</code>`,
            ];
          }),
          '',
          'time-aware-pointer-timeline-table',
        );
  return `<section class="panel" id="time-aware-pointer-timeline-panel">
    <h2>Pointer activity timeline</h2>
    <p class="muted">Newest-first immutable ref move and workspace lifecycle history records. Showing ${escapeHtml(
      String(entries.length),
    )} of ${escapeHtml(String(input.timeline.total))} matching entries (limit ${escapeHtml(
      String(input.timeline.limit),
    )}, offset ${escapeHtml(String(input.timeline.offset))}${
      input.timeline.has_more ? ', more entries available' : ', no more entries'
    }). Optional temporal filters apply to pointer and target commit visibility; recorded_at bounds are inclusive.</p>
    ${table}
  </section>`;
}

function renderTimeAwareManifestDiffPanel(input: {
  diff: TimeAwareArtifactManifestDiff;
  requestedManifestId: string;
  requestedBaseManifestId: string;
}): string {
  const manifestId =
    timeAwareEntityId(input.diff.manifest, 'manifest_id', 'urn:sg:artifact-manifest:') ||
    input.requestedManifestId;
  const baseId = input.diff.base_manifest
    ? timeAwareEntityId(
        input.diff.base_manifest,
        'manifest_id',
        'urn:sg:artifact-manifest:',
      )
    : input.requestedBaseManifestId;
  return `<section class="panel" id="retention-manifest-diff-panel">
    <h2>Artifact manifest blob diff <code>${escapeHtml(manifestId)}</code>${
      input.diff.base_manifest
        ? ` against <code>${escapeHtml(baseId || input.diff.base_manifest.urn)}</code>`
        : ' against an empty baseline'
    }</h2>
    <p class="muted">Deterministic read-only blob delta; content changes with the same original_path are paired as changed entries.</p>
    ${renderTimeAwareSummaryCard(
      'Base manifest',
      input.diff.base_manifest,
      'No base manifest (diff against an empty baseline).',
    )}
    ${renderTimeAwareBlobDelta(input.diff.blobs)}
  </section>`;
}

function renderTimeAwarePointerDetail(input: {
  kindLabel: string;
  headingId: string;
  summary: TimeAwareSummary;
  targetLabel: string;
  target: TimeAwareSummary | null;
  targetEmpty: string;
  parentsTitle: string;
  parents: TimeAwareSummary[];
  parentsTableId: string;
  parentsEmpty: string;
  clearHref: string;
}): string {
  return `<section class="panel">
    <h2>Selected ${escapeHtml(input.kindLabel)} <code>${escapeHtml(input.headingId)}</code></h2>
    <p class="detail-urn">URN <code>${escapeHtml(input.summary.urn)}</code> ${copyButton(
      input.summary.urn,
    )}</p>
    ${renderPropertiesTable(input.summary.properties)}
    ${renderTimeAwareSummaryCard(input.targetLabel, input.target, input.targetEmpty)}
    ${renderTimeAwareSummaryTable(
      input.parentsTitle,
      input.parents,
      input.parentsTableId,
      input.parentsEmpty,
    )}
    <p class="button-row">
      <a role="button" class="secondary" href="${escapeHtml(input.clearHref)}">Clear selection</a>
    </p>
  </section>`;
}

export function renderTimeAware(input: {
  commits?: TimeAwareSummary[];
  refs?: TimeAwareSummary[];
  tags?: TimeAwareSummary[];
  workspaces?: TimeAwareSummary[];
  selectedCommit?: TimeAwareCommitDetails;
  selectedCommitDiff?: TimeAwareCommitDiff;
  selectedCommitAncestry?: TimeAwareCommitAncestry;
  selectedCommitDescendants?: TimeAwareCommitDescendants;
  selectedCommitMergeBase?: TimeAwareCommitMergeBase;
  selectedCommitRange?: TimeAwareCommitRange;
  pointerTimeline?: TimeAwarePointerTimeline;
  selectedRef?: TimeAwareRefDetails;
  selectedRefHistory?: TimeAwareRefHistory;
  selectedTag?: TimeAwareTagDetails;
  selectedWorkspace?: TimeAwareWorkspaceDetails;
  selectedWorkspaceHistory?: TimeAwareWorkspaceHistory;
  error?: string;
  values?: TimeAwareFormValues;
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const formInputs = TIME_AWARE_FIELDS.map((field) => {
    const id = `time-aware-${field.name.replaceAll('_', '-')}`;
    return `
      <label for="${id}">${escapeHtml(field.label)}</label>
      <input id="${id}" name="${field.name}" type="text" maxlength="${field.maxLength}" value="${escapeHtml(
        values[field.key] ?? '',
      )}" placeholder="${escapeHtml(field.placeholder)}" />`;
  }).join('');
  const intro = `
    <section class="panel">
      <h2>Read-only time-aware navigation</h2>
      <p class="hero-sub">Browse commits, refs, tags, and workspaces with optional valid-at/transaction-as-of temporal filters and inspect exact detail records through the anonymous time-aware GET routes.</p>
      <p class="muted">Nothing on this page creates commits, refs, tags, workspaces, GC jobs, or drafts, and no GC execution controls are exposed.</p>
      <form method="get" action="/time-aware">
        ${formInputs}
        <div class="button-row">
          <button type="submit">Inspect</button>
          <a role="button" class="secondary" href="/time-aware">Reset</a>
        </div>
      </form>
    </section>`;

  const commitSection = renderTimeAwareListPanel({
    title: 'Commits',
    description:
      'Commits returned by the time-aware commit list; optional temporal filters apply.',
    ...(input.commits !== undefined ? { items: input.commits } : {}),
    tableId: 'time-aware-commits-table',
    emptyLabel: 'No commits recorded.',
    idOf: (summary) => timeAwareEntityId(summary, 'commit_id', 'urn:sg:commit:'),
    hrefFor: (id) => buildTimeAwareHref(values, { commitId: id }),
  });
  const refSection = renderTimeAwareListPanel({
    title: 'Refs',
    description:
      'Refs returned by the time-aware ref list; optional commit URN and temporal filters apply.',
    ...(input.refs !== undefined ? { items: input.refs } : {}),
    tableId: 'time-aware-refs-table',
    emptyLabel: 'No refs recorded.',
    idOf: (summary) => timeAwareEntityId(summary, 'ref_name', 'urn:sg:ref:'),
    hrefFor: (id) => buildTimeAwareHref(values, { refName: id }),
  });
  const tagSection = renderTimeAwareListPanel({
    title: 'Tags',
    description:
      'Tags returned by the time-aware tag list; optional commit URN and temporal filters apply.',
    ...(input.tags !== undefined ? { items: input.tags } : {}),
    tableId: 'time-aware-tags-table',
    emptyLabel: 'No tags recorded.',
    idOf: (summary) => timeAwareEntityId(summary, 'tag_name', 'urn:sg:tag:'),
    hrefFor: (id) => buildTimeAwareHref(values, { tagName: id }),
  });
  const workspaceSection = renderTimeAwareListPanel({
    title: 'Workspaces',
    description:
      'Workspaces returned by the time-aware workspace list; optional base commit URN and temporal filters apply.',
    ...(input.workspaces !== undefined ? { items: input.workspaces } : {}),
    tableId: 'time-aware-workspaces-table',
    emptyLabel: 'No workspaces recorded.',
    idOf: (summary) => timeAwareEntityId(summary, 'workspace_id', 'urn:sg:workspace:'),
    hrefFor: (id) => buildTimeAwareHref(values, { workspaceId: id }),
  });

  const selectedCommitSection = input.selectedCommit
    ? renderTimeAwareCommitDetail(
        input.selectedCommit,
        values.commitId ?? '',
        buildTimeAwareHref(values, { commitId: '' }),
      )
    : '';
  const selectedCommitDiffSection = input.selectedCommitDiff
    ? renderTimeAwareCommitDiffPanel({
        diff: input.selectedCommitDiff,
        requestedCommitId: values.commitId ?? '',
        requestedBaseCommitId: values.baseCommitId ?? '',
      })
    : '';
  const selectedCommitAncestrySection = input.selectedCommitAncestry
    ? renderTimeAwareCommitAncestryPanel({
        ancestry: input.selectedCommitAncestry,
        requestedCommitId: values.commitId ?? '',
      })
    : '';
  const selectedCommitDescendantsSection = input.selectedCommitDescendants
    ? renderTimeAwareCommitDescendantsPanel({
        descendants: input.selectedCommitDescendants,
        requestedCommitId: values.commitId ?? '',
      })
    : '';
  const selectedCommitMergeBaseSection = input.selectedCommitMergeBase
    ? renderTimeAwareCommitMergeBasePanel({
        mergeBase: input.selectedCommitMergeBase,
        requestedCommitId: values.commitId ?? '',
        requestedOtherCommitId: values.otherCommitId ?? '',
      })
    : '';
  const selectedCommitRangeSection = input.selectedCommitRange
    ? renderTimeAwareCommitRangePanel({
        range: input.selectedCommitRange,
        requestedCommitId: values.commitId ?? '',
        requestedBaseCommitId: values.baseCommitId ?? '',
      })
    : '';
  const pointerTimelineSection = input.pointerTimeline
    ? renderTimeAwarePointerTimelinePanel({
        timeline: input.pointerTimeline,
        values,
      })
    : '';
  const selectedRefSection = input.selectedRef
    ? renderTimeAwarePointerDetail({
        kindLabel: 'ref',
        headingId:
          timeAwareEntityId(input.selectedRef.ref, 'ref_name', 'urn:sg:ref:') ||
          values.refName ||
          input.selectedRef.ref.urn,
        summary: input.selectedRef.ref,
        targetLabel: 'Target commit',
        target: input.selectedRef.target_commit,
        targetEmpty: 'No target commit recorded.',
        parentsTitle: 'Target commit parents',
        parents: input.selectedRef.target_commit_parents,
        parentsTableId: 'time-aware-ref-target-parents',
        parentsEmpty: 'No target commit parents recorded.',
        clearHref: buildTimeAwareHref(values, { refName: '' }),
      })
    : '';
  const selectedRefHistorySection = input.selectedRefHistory
    ? `<section class="panel" id="time-aware-ref-history-panel">
        <h2>Ref pointer history <code>${escapeHtml(
          timeAwareEntityId(input.selectedRefHistory.ref, 'ref_name', 'urn:sg:ref:') ||
            input.selectedRef?.ref.urn ||
            input.selectedRefHistory.ref.urn,
        )}</code></h2>
        <p class="muted">Current pointer version ${escapeHtml(
          String(input.selectedRefHistory.pointer_version),
        )}; ${escapeHtml(String(input.selectedRefHistory.history.length))} recorded snapshot${
          input.selectedRefHistory.history.length === 1 ? '' : 's'
        } (version ascending). Optional temporal filters apply to history snapshot metadata and target commit visibility.</p>
        ${renderTimeAwareSummaryTable(
          'Pointer history',
          input.selectedRefHistory.history,
          'time-aware-ref-history',
          'No pointer history recorded.',
        )}
      </section>`
    : '';
  const selectedTagSection = input.selectedTag
    ? renderTimeAwarePointerDetail({
        kindLabel: 'tag',
        headingId:
          timeAwareEntityId(input.selectedTag.tag, 'tag_name', 'urn:sg:tag:') ||
          values.tagName ||
          input.selectedTag.tag.urn,
        summary: input.selectedTag.tag,
        targetLabel: 'Target commit',
        target: input.selectedTag.target_commit,
        targetEmpty: 'No target commit recorded.',
        parentsTitle: 'Target commit parents',
        parents: input.selectedTag.target_commit_parents,
        parentsTableId: 'time-aware-tag-target-parents',
        parentsEmpty: 'No target commit parents recorded.',
        clearHref: buildTimeAwareHref(values, { tagName: '' }),
      })
    : '';
  const selectedWorkspaceSection = input.selectedWorkspace
    ? renderTimeAwarePointerDetail({
        kindLabel: 'workspace',
        headingId:
          timeAwareEntityId(
            input.selectedWorkspace.workspace,
            'workspace_id',
            'urn:sg:workspace:',
          ) ||
          values.workspaceId ||
          input.selectedWorkspace.workspace.urn,
        summary: input.selectedWorkspace.workspace,
        targetLabel: 'Base commit',
        target: input.selectedWorkspace.base_commit,
        targetEmpty: 'No base commit recorded.',
        parentsTitle: 'Base commit parents',
        parents: input.selectedWorkspace.base_commit_parents,
        parentsTableId: 'time-aware-workspace-base-parents',
        parentsEmpty: 'No base commit parents recorded.',
        clearHref: buildTimeAwareHref(values, { workspaceId: '' }),
      })
    : '';
  const selectedWorkspaceHistorySection = input.selectedWorkspaceHistory
    ? `<section class="panel" id="time-aware-workspace-history-panel">
        <h2>Workspace lifecycle history <code>${escapeHtml(
          timeAwareEntityId(
            input.selectedWorkspaceHistory.workspace,
            'workspace_id',
            'urn:sg:workspace:',
          ) ||
            input.selectedWorkspace?.workspace.urn ||
            input.selectedWorkspaceHistory.workspace.urn,
        )}</code></h2>
        <p class="muted">Current workspace version ${escapeHtml(
          String(input.selectedWorkspaceHistory.pointer_version),
        )}; ${escapeHtml(String(input.selectedWorkspaceHistory.history.length))} recorded snapshot${
          input.selectedWorkspaceHistory.history.length === 1 ? '' : 's'
        } (version ascending). Optional temporal filters apply to history snapshot metadata and base commit visibility.</p>
        ${renderTimeAwareSummaryTable(
          'Lifecycle history',
          input.selectedWorkspaceHistory.history,
          'time-aware-workspace-history',
          'No lifecycle history recorded.',
        )}
      </section>`
    : '';

  return renderPage(
    'Time-aware',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Time-aware</p>
      ${renderError(input.error)}
      ${intro}
      ${commitSection}
      ${selectedCommitSection}
      ${selectedCommitDiffSection}
      ${selectedCommitAncestrySection}
      ${selectedCommitDescendantsSection}
      ${selectedCommitMergeBaseSection}
      ${selectedCommitRangeSection}
      ${pointerTimelineSection}
      ${refSection}
      ${selectedRefSection}
      ${selectedRefHistorySection}
      ${tagSection}
      ${selectedTagSection}
      ${workspaceSection}
      ${selectedWorkspaceSection}
      ${selectedWorkspaceHistorySection}
    `,
    input.page,
  );
}

type RetentionFormValues = {
  validAt?: string;
  transactionAsOf?: string;
  rootId?: string;
  manifestId?: string;
  baseManifestId?: string;
  gcJobId?: string;
};

function buildRetentionHref(
  values: RetentionFormValues,
  overrides: Partial<RetentionFormValues> = {},
): string {
  const merged: RetentionFormValues = { ...values, ...overrides };
  const params: string[] = [];
  if (merged.validAt) params.push(`valid_at=${encodeQueryComponent(merged.validAt)}`);
  if (merged.transactionAsOf) {
    params.push(`transaction_as_of=${encodeQueryComponent(merged.transactionAsOf)}`);
  }
  if (merged.rootId) params.push(`root_id=${encodeQueryComponent(merged.rootId)}`);
  if (merged.manifestId) params.push(`manifest_id=${encodeQueryComponent(merged.manifestId)}`);
  if (merged.baseManifestId) {
    params.push(`base_manifest_id=${encodeQueryComponent(merged.baseManifestId)}`);
  }
  if (merged.gcJobId) params.push(`gc_job_id=${encodeQueryComponent(merged.gcJobId)}`);
  return params.length > 0 ? `/retention?${params.join('&')}` : '/retention';
}

function retentionRootId(summary: TimeAwareSummary): string {
  return timeAwareEntityId(summary, 'root_id', 'urn:sg:retention-root:');
}

function retentionManifestId(summary: TimeAwareSummary): string {
  return timeAwareEntityId(summary, 'manifest_id', 'urn:sg:artifact-manifest:');
}

function retentionGcJobId(summary: TimeAwareSummary): string {
  return timeAwareEntityId(summary, 'job_id', 'urn:sg:gc-job:');
}

function renderTimeAwareGcReasons(reasons: TimeAwareGcPlanReason[]): string {
  if (reasons.length === 0) return '<span class="muted">—</span>';
  return reasons
    .map((reason) => {
      const related =
        reason.related_urns.length === 0
          ? ''
          : `<div class="muted">related: ${reason.related_urns
              .map((urn) => `<code>${escapeHtml(urn)}</code>`)
              .join(', ')}</div>`;
      return `<div><code>${escapeHtml(reason.code)}</code> ${escapeHtml(reason.detail)}${related}</div>`;
    })
    .join('');
}

function renderTimeAwareGcItemTable(
  title: string,
  items: TimeAwareGcPlanItem[],
  tableId: string,
  emptyLabel: string,
): string {
  if (items.length === 0) {
    return `<h3>${escapeHtml(title)}</h3><p class="muted">${escapeHtml(emptyLabel)}</p>`;
  }
  return `<h3>${escapeHtml(title)}</h3>${renderTable(
    ['Object URN', 'Properties', 'Reasons'],
    items.map((item) => [
      `<code>${escapeHtml(item.object.urn)}</code> ${copyButton(item.object.urn)}`,
      renderTimeAwareProperties(item.object.properties),
      renderTimeAwareGcReasons(item.reasons),
    ]),
    '',
    tableId,
  )}`;
}

function renderTimeAwareGcBlockers(
  blockers: TimeAwareGcPlanBlocker[],
  tableId = 'retention-gc-blockers',
): string {
  if (blockers.length === 0) {
    return '<h3>GC blockers</h3><p class="muted">No GC blockers recorded.</p>';
  }
  return `<h3>GC blockers</h3>${renderTable(
    ['Blocker kind', 'Blocker URN', 'Properties', 'Reasons'],
    blockers.map((blocker) => [
      `<code>${escapeHtml(blocker.blocker_kind)}</code>`,
      `<code>${escapeHtml(blocker.blocker.urn)}</code> ${copyButton(blocker.blocker.urn)}`,
      renderTimeAwareProperties(blocker.blocker.properties),
      renderTimeAwareGcReasons(blocker.reasons),
    ]),
    '',
    tableId,
  )}`;
}

function renderRetentionSummaryPanel(input: {
  title: string;
  description: string;
  items?: TimeAwareSummary[];
  tableId: string;
  emptyLabel: string;
  inspectHref?: (item: TimeAwareSummary) => string;
  inspectLabel?: string;
}): string {
  const items = input.items;
  if (items === undefined) return '';
  const columns = input.inspectHref ? ['URN', 'Properties', 'Inspect'] : ['URN', 'Properties'];
  return `<section class="panel">
    <h2>${escapeHtml(input.title)}</h2>
    <p class="muted">${escapeHtml(input.description)} ${escapeHtml(String(items.length))} record${
      items.length === 1 ? '' : 's'
    } returned.</p>
    ${
      items.length === 0
        ? `<div class="empty"><p>${escapeHtml(input.emptyLabel)}</p></div>`
        : renderTable(
            columns,
            items.map((item) => [
              `<code>${escapeHtml(item.urn)}</code> ${copyButton(item.urn)}`,
              renderTimeAwareProperties(item.properties),
              ...(input.inspectHref
                ? [
                    `<a href="${escapeHtml(input.inspectHref(item))}">${escapeHtml(
                      input.inspectLabel ?? 'Inspect',
                    )}</a>`,
                  ]
                : []),
            ]),
            '',
            input.tableId,
          )
    }
  </section>`;
}

function renderRetentionManifestDetailPanel(
  details: TimeAwareArtifactManifestDetails,
  clearHref: string,
): string {
  return `<section class="panel" id="retention-manifest-detail-panel">
    <h2>Artifact manifest detail <code>${escapeHtml(
      retentionManifestId(details.manifest) || details.manifest.urn,
    )}</code></h2>
    <p class="detail-urn">URN <code>${escapeHtml(details.manifest.urn)}</code> ${copyButton(
      details.manifest.urn,
    )}</p>
    ${renderPropertiesTable(details.manifest.properties)}
    ${renderTimeAwareSummaryTable(
      'Contained blobs',
      details.blobs,
      'retention-manifest-blobs',
      'No blobs recorded.',
    )}
    ${renderTimeAwareSummaryTable(
      'Included by commits',
      details.included_by_commits,
      'retention-manifest-commits',
      'No commits include this manifest.',
    )}
    <p class="button-row">
      <a role="button" class="secondary" href="${escapeHtml(clearHref)}">Clear manifest selection</a>
    </p>
  </section>`;
}

function renderRetentionGcJobExecutionsPanel(
  input: TimeAwareGcJobExecutions,
): string {
  return `<section class="panel" id="retention-gc-job-executions-panel">
    <h2>GC job executions <code>${escapeHtml(
      retentionGcJobId(input.gc_job) || input.gc_job.urn,
    )}</code></h2>
    <p class="muted">Current execution version ${escapeHtml(
      String(input.execution_version),
    )}; ${escapeHtml(String(input.executions.length))} recorded snapshot${
      input.executions.length === 1 ? '' : 's'
    } (version ascending). Immutable plan-only execution evidence; no execution, replan, deletion, or reclamation controls are exposed.</p>
    ${renderTimeAwareSummaryTable(
      'Execution history',
      input.executions,
      'retention-gc-job-executions',
      'No GC job executions recorded.',
    )}
  </section>`;
}

function renderRetentionGcJobReclamationPreviewPanel(
  input: TimeAwareGcJobReclamationPreview,
  requestedJobId: string,
): string {
  const jobId =
    retentionGcJobId(input.gc_job) || requestedJobId || input.gc_job.urn;
  const candidateSection =
    input.candidate_blobs.length === 0
      ? '<h3>Candidate blobs</h3><p class="muted">No candidate blobs recorded.</p>'
      : `<h3>Candidate blobs</h3>${renderTable(
          ['URN', 'SHA-256', 'Size (bytes)'],
          input.candidate_blobs.map((candidate) => [
            `<code>${escapeHtml(candidate.urn)}</code> ${copyButton(candidate.urn)}`,
            `<code>${escapeHtml(candidate.sha256)}</code>`,
            escapeHtml(String(candidate.size_bytes)),
          ]),
          '',
          'retention-gc-reclamation-candidates',
        )}`;
  const guardSection =
    input.guard_blockers.length === 0
      ? '<h3>Reclamation guard blockers</h3><p class="muted">No reclamation guard blockers recorded.</p>'
      : `<h3>Reclamation guard blockers</h3>${renderTable(
          ['SHA-256', 'Code', 'Detail'],
          input.guard_blockers.map((blocker) => [
            `<code>${escapeHtml(blocker.sha256)}</code>`,
            `<code>${escapeHtml(blocker.code)}</code>`,
            escapeHtml(blocker.detail),
          ]),
          '',
          'retention-gc-reclamation-guard-blockers',
        )}`;
  const summaryRows = [
    ['Execution version', escapeHtml(String(input.execution_version))],
    ['Reclamation version', escapeHtml(String(input.reclamation_version))],
    ['Reclaimable', input.reclaimable ? 'yes' : 'no'],
    ['Approval required', input.approval_required ? 'yes' : 'no'],
    ['Approval mode', `<code>${escapeHtml(input.approval_mode)}</code>`],
    ['Approval quorum', escapeHtml(String(input.approval_quorum))],
    [
      'Qualifying approvers',
      input.approval_approvers.length > 0
        ? input.approval_approvers.map((approver) => escapeHtml(approver)).join(', ')
        : '—',
    ],
    [
      'Approval policy',
      input.approval_policy_id !== null
        ? `<code>${escapeHtml(input.approval_policy_id)}</code>`
        : '—',
    ],
    [
      'Approval policy version',
      input.approval_policy_version !== null
        ? `<code>${escapeHtml(input.approval_policy_version)}</code>`
        : '—',
    ],
    [
      'Approval policy digest',
      input.approval_policy_sha256 !== null
        ? renderDigestValue(input.approval_policy_sha256)
        : '—',
    ],
    ['Approval signatures required', input.approval_require_signatures ? 'yes' : 'no'],
    [
      'Allowed approval signer keys',
      input.approval_allowed_key_refs.length > 0
        ? input.approval_allowed_key_refs
            .map((keyRef) => `<code>${escapeHtml(keyRef)}</code>`)
            .join(', ')
        : '—',
    ],
    ['Approval satisfied', input.approval_satisfied ? 'yes' : 'no'],
    ['Candidate blobs', escapeHtml(String(input.candidate_count))],
    ['Candidate bytes', escapeHtml(String(input.candidate_bytes))],
    ['Grace period days', escapeHtml(String(input.grace_period_days))],
    ['Grace period elapsed', input.grace_period_elapsed ? 'yes' : 'no'],
    ['Plan digest', `<code>${escapeHtml(input.plan_digest)}</code>`],
  ];
  const approvalSection = input.approval
    ? `<h3>Latest approval decision</h3>${renderTable(
        ['Field', 'Value'],
        [
          ['Approval version', escapeHtml(String(input.approval.approval_version))],
          ['Execution version', escapeHtml(String(input.approval.execution_version))],
          ['Plan digest', `<code>${escapeHtml(input.approval.plan_digest)}</code>`],
          ['Approver', escapeHtml(input.approval.author)],
          ['Decision', `<code>${escapeHtml(input.approval.decision)}</code>`],
          ['Note', input.approval.note !== undefined ? escapeHtml(input.approval.note) : '—'],
          ...(input.approval.signature
            ? ([
                [
                  'Signature key',
                  `<code>${escapeHtml(input.approval.signature.key_ref)}</code>`,
                ],
                [
                  'Signature algorithm',
                  `<code>${escapeHtml(input.approval.signature.algorithm)}</code>`,
                ],
                ...(input.approval.signature.keyless
                  ? ([
                      [
                        'Signature kind',
                        '<code>keyless</code>',
                      ],
                      [
                        'Signature identity',
                        `<code>${escapeHtml(input.approval.signature.keyless.identity)}</code>`,
                      ],
                      [
                        'Signature issuer',
                        `<code>${escapeHtml(input.approval.signature.keyless.issuer)}</code>`,
                      ],
                      [
                        'Signature bundle SHA-256',
                        renderDigestValue(input.approval.signature.keyless.bundle_sha256),
                      ],
                    ] as Array<[string, string]>)
                  : []),
                [
                  'Signature payload SHA-256',
                  renderDigestValue(input.approval.signature.payload_sha256),
                ],
                [
                  'Signature verified',
                  input.approval.signature.verified ? 'yes' : 'no',
                ],
              ] as Array<[string, string]>)
            : []),
          ['Recorded at', escapeHtml(input.approval.recorded_at)],
        ],
        '',
        'retention-gc-reclamation-approval',
      )}`
    : '<h3>Latest approval decision</h3><p class="muted">No approval decision recorded.</p>';
  return `<section class="panel" id="retention-gc-job-reclamation-preview-panel">
    <h2>GC reclamation preview <code>${escapeHtml(jobId)}</code></h2>
    <p class="muted">Read-only reclamation preview computed from the GC job's retention-root plans, plan blockers, CAS reference/WORM guard blockers, grace-period state, approval posture, and deterministic plan digest. Recording approval decisions and physical reclamation remain API-only; no approval, reclaim, retry, or deletion controls are exposed.</p>
    <p class="detail-urn">GC job URN <code>${escapeHtml(input.gc_job.urn)}</code> ${copyButton(
      input.gc_job.urn,
    )}</p>
    ${renderTable(['Field', 'Value'], summaryRows, '', 'retention-gc-reclamation-summary')}
    ${approvalSection}
    ${candidateSection}
    ${renderTimeAwareGcBlockers(input.blockers, 'retention-gc-reclamation-blockers')}
    ${guardSection}
  </section>`;
}

function renderRetentionGcJobReclamationsPanel(
  input: TimeAwareGcJobReclamations,
  requestedJobId: string,
): string {
  const jobId =
    retentionGcJobId(input.gc_job) || requestedJobId || input.gc_job.urn;
  return `<section class="panel" id="retention-gc-job-reclamations-panel">
    <h2>GC job reclamations <code>${escapeHtml(jobId)}</code></h2>
    <p class="muted">Current reclamation version ${escapeHtml(
      String(input.reclamation_version),
    )}; ${escapeHtml(String(input.reclamations.length))} recorded immutable attempt${
      input.reclamations.length === 1 ? '' : 's'
    } (version ascending). Read-only history; no reclamation, retry, or deletion controls are exposed.</p>
    <p class="detail-urn">GC job URN <code>${escapeHtml(input.gc_job.urn)}</code> ${copyButton(
      input.gc_job.urn,
    )}</p>
    ${renderTimeAwareSummaryTable(
      'Reclamation history',
      input.reclamations,
      'retention-gc-job-reclamations',
      'No GC job reclamation attempts recorded.',
    )}
  </section>`;
}

function renderRetentionGcJobReclamationApprovalsPanel(
  input: TimeAwareGcJobReclamationApprovals,
  requestedJobId: string,
): string {
  const jobId =
    retentionGcJobId(input.gc_job) || requestedJobId || input.gc_job.urn;
  return `<section class="panel" id="retention-gc-job-reclamation-approvals-panel">
    <h2>GC reclamation approvals <code>${escapeHtml(jobId)}</code></h2>
    <p class="muted">Current approval version ${escapeHtml(
      String(input.approval_version),
    )}; ${escapeHtml(String(input.approvals.length))} recorded immutable decision${
      input.approvals.length === 1 ? '' : 's'
    } (version ascending). Read-only history; no approval recording, reclamation, retry, or deletion controls are exposed.</p>
    <p class="detail-urn">GC job URN <code>${escapeHtml(input.gc_job.urn)}</code> ${copyButton(
      input.gc_job.urn,
    )}</p>
    ${renderTimeAwareSummaryTable(
      'Approval history',
      input.approvals,
      'retention-gc-job-reclamation-approvals',
      'No GC job reclamation approval decisions recorded.',
    )}
  </section>`;
}

function renderRetentionGcJobDetailPanel(
  details: TimeAwareGcJobDetails,
  clearHref: string,
): string {
  return `<section class="panel" id="retention-gc-job-detail-panel">
    <h2>GC job detail <code>${escapeHtml(
      retentionGcJobId(details.gc_job) || details.gc_job.urn,
    )}</code></h2>
    <p class="detail-urn">URN <code>${escapeHtml(details.gc_job.urn)}</code> ${copyButton(
      details.gc_job.urn,
    )}</p>
    ${renderPropertiesTable(details.gc_job.properties)}
    ${renderTimeAwareSummaryTable(
      'Retention roots',
      details.retention_roots,
      'retention-gc-job-retention-roots',
      'No retention roots linked.',
    )}
    <p class="button-row">
      <a role="button" class="secondary" href="${escapeHtml(clearHref)}">Clear GC job selection</a>
    </p>
  </section>`;
}

function renderRetentionRootsPanel(
  items: TimeAwareSummary[] | undefined,
  values: RetentionFormValues,
): string {
  if (items === undefined) return '';
  const rows = items.map((root) => {
    const rootId = retentionRootId(root);
    const href = buildRetentionHref(values, { rootId });
    return [
      `<code>${escapeHtml(root.urn)}</code> ${copyButton(root.urn)}`,
      renderTimeAwareProperties(root.properties),
      `<a href="${escapeHtml(href)}">Inspect plan</a>`,
    ];
  });
  return `<section class="panel">
    <h2>Retention roots</h2>
    <p class="muted">Retention roots available for read-only reachability analysis and GC plan preview. ${escapeHtml(
      String(items.length),
    )} record${items.length === 1 ? '' : 's'} returned.</p>
    ${
      items.length === 0
        ? '<div class="empty"><p>No retention roots recorded.</p></div>'
        : renderTable(
            ['URN', 'Properties', 'Plan'],
            rows,
            '',
            'retention-roots-table',
          )
    }
  </section>`;
}

function renderRetentionAnalysisPanel(
  analysis: TimeAwareRetentionRootAnalysis,
  requestedRootId: string,
  clearHref: string,
): string {
  const rootId = retentionRootId(analysis.retention_root) || requestedRootId;
  return `<section class="panel">
    <h2>Retention root analysis <code>${escapeHtml(rootId)}</code></h2>
    <p class="detail-urn">URN <code>${escapeHtml(analysis.retention_root.urn)}</code> ${copyButton(
      analysis.retention_root.urn,
    )}</p>
    ${renderPropertiesTable(analysis.retention_root.properties)}
    ${renderTimeAwareSummaryTable(
      'Direct commits',
      analysis.direct_commits,
      'retention-direct-commits',
      'No direct commits recorded.',
    )}
    ${renderTimeAwareSummaryTable(
      'Reachable commits',
      analysis.reachable_commits,
      'retention-reachable-commits',
      'No reachable commits recorded.',
    )}
    ${renderTimeAwareSummaryTable(
      'Reachable manifests',
      analysis.reachable_manifests,
      'retention-reachable-manifests',
      'No reachable manifests recorded.',
    )}
    ${renderTimeAwareSummaryTable(
      'Direct blobs',
      analysis.direct_blobs,
      'retention-direct-blobs',
      'No direct blobs recorded.',
    )}
    ${renderTimeAwareSummaryTable(
      'Reachable blobs',
      analysis.reachable_blobs,
      'retention-reachable-blobs',
      'No reachable blobs recorded.',
    )}
    ${renderTimeAwareSummaryTable(
      'Refs',
      analysis.refs,
      'retention-analysis-refs',
      'No refs recorded.',
    )}
    ${renderTimeAwareSummaryTable(
      'Tags',
      analysis.tags,
      'retention-analysis-tags',
      'No tags recorded.',
    )}
    ${renderTimeAwareSummaryTable(
      'Workspaces',
      analysis.workspaces,
      'retention-analysis-workspaces',
      'No workspaces recorded.',
    )}
    <p class="button-row">
      <a role="button" class="secondary" href="${escapeHtml(clearHref)}">Clear root selection</a>
    </p>
  </section>`;
}

function renderGcPlanPreviewPanel(
  preview: TimeAwareGcPlanPreview,
  requestedRootId: string,
  clearHref: string | undefined,
): string {
  const rootId = retentionRootId(preview.retention_root) || requestedRootId;
  const clearAction = clearHref
    ? `<p class="button-row">
      <a role="button" class="secondary" href="${escapeHtml(clearHref)}">Clear root selection</a>
    </p>`
    : '';
  return `<section class="panel">
    <h2>GC plan preview <code>${escapeHtml(rootId)}</code></h2>
    <p class="muted">Read-only plan preview: nothing is deleted or executed from this page.</p>
    <p class="detail-urn">Retention root URN <code>${escapeHtml(preview.retention_root.urn)}</code> ${copyButton(
      preview.retention_root.urn,
    )}</p>
    ${renderPropertiesTable(preview.retention_root.properties)}
    ${renderTimeAwareGcItemTable(
      'Protected commits',
      preview.protected_commits,
      'retention-gc-protected-commits',
      'No protected commits recorded.',
    )}
    ${renderTimeAwareGcItemTable(
      'Protected manifests',
      preview.protected_manifests,
      'retention-gc-protected-manifests',
      'No protected manifests recorded.',
    )}
    ${renderTimeAwareGcItemTable(
      'Protected blobs',
      preview.protected_blobs,
      'retention-gc-protected-blobs',
      'No protected blobs recorded.',
    )}
    ${renderTimeAwareGcItemTable(
      'Candidate manifests',
      preview.candidate_manifests,
      'retention-gc-candidate-manifests',
      'No candidate manifests recorded.',
    )}
    ${renderTimeAwareGcItemTable(
      'Candidate blobs',
      preview.candidate_blobs,
      'retention-gc-candidate-blobs',
      'No candidate blobs recorded.',
    )}
    ${renderTimeAwareGcBlockers(preview.blockers)}
    ${clearAction}
  </section>`;
}

export function renderRetentionPlanning(input: {
  manifests?: TimeAwareSummary[];
  manifestDetails?: TimeAwareArtifactManifestDetails;
  manifestDiff?: TimeAwareArtifactManifestDiff;
  retentionRoots?: TimeAwareSummary[];
  gcJobs?: TimeAwareSummary[];
  gcJobDetails?: TimeAwareGcJobDetails;
  gcJobExecutions?: TimeAwareGcJobExecutions;
  gcJobReclamationPreview?: TimeAwareGcJobReclamationPreview;
  gcJobReclamations?: TimeAwareGcJobReclamations;
  gcJobReclamationApprovals?: TimeAwareGcJobReclamationApprovals;
  retentionAnalysis?: TimeAwareRetentionRootAnalysis;
  gcPlanPreview?: TimeAwareGcPlanPreview;
  error?: string;
  values?: RetentionFormValues;
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const intro = `
    <section class="panel">
      <h2>Read-only time-aware retention and GC planning</h2>
      <p class="hero-sub">Inspect artifact manifests and exact manifest details, retention roots, root reachability analysis, GC plan previews, GC jobs with exact GC job details, immutable GC job execution history, read-only GC reclamation previews, immutable GC reclamation attempt history, and immutable GC reclamation approval decision history through the anonymous time-aware GET routes.</p>
      <p class="muted">Nothing on this page creates, executes, or replans GC jobs, records reclamation approvals, reclaims blob bytes, deletes objects, or creates drafts; no write or execution controls are exposed. Optional temporal filters apply to root analysis and GC plan preview reads.</p>
      <form method="get" action="/retention">
        <label for="retention-valid-at">Valid at (ISO-like datetime, optional)</label>
        <input id="retention-valid-at" name="valid_at" type="text" maxlength="100" value="${escapeHtml(
          values.validAt ?? '',
        )}" placeholder="2026-03-03T00:00:00Z" />
        <label for="retention-transaction-as-of">Transaction as of (ISO-like datetime, optional)</label>
        <input id="retention-transaction-as-of" name="transaction_as_of" type="text" maxlength="100" value="${escapeHtml(
          values.transactionAsOf ?? '',
        )}" placeholder="2026-03-10T00:00:00Z" />
        <label for="retention-root-id">Retention root id (optional exact analysis and plan preview)</label>
        <input id="retention-root-id" name="root_id" type="text" maxlength="500" value="${escapeHtml(
          values.rootId ?? '',
        )}" placeholder="root-1" />
        <label for="retention-manifest-id">Artifact manifest id (optional exact manifest detail)</label>
        <input id="retention-manifest-id" name="manifest_id" type="text" maxlength="500" value="${escapeHtml(
          values.manifestId ?? '',
        )}" placeholder="manifest-1" />
        <label for="retention-base-manifest-id">Base manifest id for diff (optional; defaults to an empty baseline)</label>
        <input id="retention-base-manifest-id" name="base_manifest_id" type="text" maxlength="500" value="${escapeHtml(
          values.baseManifestId ?? '',
        )}" placeholder="manifest-0" />
        <label for="retention-gc-job-id">GC job id (optional exact job detail, execution history, reclamation preview, reclamation history, and approval history)</label>
        <input id="retention-gc-job-id" name="gc_job_id" type="text" maxlength="500" value="${escapeHtml(
          values.gcJobId ?? '',
        )}" placeholder="job-1" />
        <div class="button-row">
          <button type="submit">Inspect</button>
          <a role="button" class="secondary" href="/retention">Reset</a>
        </div>
      </form>
    </section>`;

  const manifestSection = renderRetentionSummaryPanel({
    title: 'Artifact manifests',
    description: 'Artifact manifests registered in the time-aware registry.',
    ...(input.manifests !== undefined ? { items: input.manifests } : {}),
    tableId: 'retention-manifests-table',
    emptyLabel: 'No artifact manifests recorded.',
    inspectHref: (item) => buildRetentionHref(values, { manifestId: retentionManifestId(item) }),
    inspectLabel: 'Inspect manifest',
  });
  const manifestDetailSection = input.manifestDetails
    ? renderRetentionManifestDetailPanel(
        input.manifestDetails,
        buildRetentionHref(values, { manifestId: '', baseManifestId: '' }),
      )
    : '';
  const manifestDiffSection = input.manifestDiff
    ? renderTimeAwareManifestDiffPanel({
        diff: input.manifestDiff,
        requestedManifestId: values.manifestId ?? '',
        requestedBaseManifestId: values.baseManifestId ?? '',
      })
    : '';
  const rootSection = renderRetentionRootsPanel(input.retentionRoots, values);
  const clearHref = buildRetentionHref(values, { rootId: '' });
  const analysisSection = input.retentionAnalysis
    ? renderRetentionAnalysisPanel(input.retentionAnalysis, values.rootId ?? '', clearHref)
    : '';
  const gcPlanSection = input.gcPlanPreview
    ? renderGcPlanPreviewPanel(
        input.gcPlanPreview,
        values.rootId ?? '',
        input.retentionAnalysis === undefined ? clearHref : undefined,
      )
    : '';
  const gcJobsSection = renderRetentionSummaryPanel({
    title: 'GC jobs',
    description: 'GC jobs recorded in the registry; creation, execution, replanning, approval recording, and physical reclamation remain API-only.',
    ...(input.gcJobs !== undefined ? { items: input.gcJobs } : {}),
    tableId: 'retention-gc-jobs-table',
    emptyLabel: 'No GC jobs recorded.',
    inspectHref: (item) => buildRetentionHref(values, { gcJobId: retentionGcJobId(item) }),
    inspectLabel: 'Inspect job',
  });
  const gcJobDetailSection = input.gcJobDetails
    ? renderRetentionGcJobDetailPanel(
        input.gcJobDetails,
        buildRetentionHref(values, { gcJobId: '' }),
      )
    : '';
  const gcJobExecutionsSection =
    input.gcJobDetails && input.gcJobExecutions
      ? renderRetentionGcJobExecutionsPanel(input.gcJobExecutions)
      : '';
  const gcJobReclamationPreviewSection =
    input.gcJobDetails && input.gcJobReclamationPreview
      ? renderRetentionGcJobReclamationPreviewPanel(
          input.gcJobReclamationPreview,
          values.gcJobId ?? '',
        )
      : '';
  const gcJobReclamationsSection =
    input.gcJobDetails && input.gcJobReclamations
      ? renderRetentionGcJobReclamationsPanel(
          input.gcJobReclamations,
          values.gcJobId ?? '',
        )
      : '';
  const gcJobReclamationApprovalsSection =
    input.gcJobDetails && input.gcJobReclamationApprovals
      ? renderRetentionGcJobReclamationApprovalsPanel(
          input.gcJobReclamationApprovals,
          values.gcJobId ?? '',
        )
      : '';

  return renderPage(
    'Retention planning',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Retention</p>
      ${renderError(input.error)}
      ${intro}
      ${manifestSection}
      ${manifestDetailSection}
      ${manifestDiffSection}
      ${rootSection}
      ${analysisSection}
      ${gcPlanSection}
      ${gcJobsSection}
      ${gcJobDetailSection}
      ${gcJobExecutionsSection}
      ${gcJobReclamationPreviewSection}
      ${gcJobReclamationsSection}
      ${gcJobReclamationApprovalsSection}
    `,
    input.page,
  );
}

function renderUsageSignalPanel(usage: RegistryUsageSignal | null): string {
  if (usage === null) {
    return `<section class="panel" id="usage-signal-panel">
      <h2>Usage signal</h2>
      <p class="muted">No usage recorded for this target.</p>
      <p class="muted">Aggregate deployment-local counts and timestamps only; no identities are stored or returned.</p>
    </section>`;
  }
  const targetRows = [
    ...(usage.publication_urn
      ? [
          kvRow(
            'Publication URN',
            `<code>${escapeHtml(usage.publication_urn)}</code> ${copyButton(usage.publication_urn)}`,
          ),
        ]
      : []),
    ...(usage.artifact_sha256
      ? [
          kvRow(
            'Artifact SHA-256',
            `<code>${escapeHtml(usage.artifact_sha256)}</code> ${copyButton(usage.artifact_sha256)}`,
          ),
        ]
      : []),
  ].join('');
  return `<section class="panel" id="usage-signal-panel">
    <h2>Usage signal <span class="chip">${escapeHtml(usage.kind)}</span></h2>
    <div class="kv">
      ${targetRows}
      ${kvRow('load_count', `<code>${escapeHtml(String(usage.load_count))}</code>`)}
      ${kvRow('artifact_fetch_count', `<code>${escapeHtml(String(usage.artifact_fetch_count))}</code>`)}
      ${kvRow('verify_count', `<code>${escapeHtml(String(usage.verify_count))}</code>`)}
      ${kvRow('verify_failure_count', `<code>${escapeHtml(String(usage.verify_failure_count))}</code>`)}
      ${kvRow('last_loaded_at', renderNullableText(usage.last_loaded_at))}
      ${kvRow('last_fetched_at', renderNullableText(usage.last_fetched_at))}
      ${kvRow('last_verified_at', renderNullableText(usage.last_verified_at))}
      ${kvRow('last_verify_failed_at', renderNullableText(usage.last_verify_failed_at))}
      ${kvRow('updated_at', renderNullableText(usage.updated_at))}
    </div>
    <p class="muted">Aggregate deployment-local counts and timestamps only; no identities are stored or returned.</p>
  </section>`;
}

function renderUsageFeedbackSummary(summary: UsageFeedbackSummary): string {
  const outcome = summary.outcomes;
  const postureClass =
    summary.recertification.posture === 'review_recommended' ? 'freshness-aging' : '';
  const environments =
    summary.environments.length === 0
      ? '<p class="muted">No environment buckets reported for this window (buckets with fewer than three distinct reporters are suppressed).</p>'
      : `<p class="muted">Environment buckets with fewer than three distinct reporters are suppressed.</p>${renderTable(
          ['Environment', 'Reports', 'Distinct reporters'],
          summary.environments.map((entry) => [
            `<code>${escapeHtml(entry.environment)}</code>`,
            `<code>${escapeHtml(String(entry.report_count))}</code>`,
            `<code>${escapeHtml(String(entry.distinct_reporters))}</code>`,
          ]),
          '',
          'usage-feedback-environments-table',
        )}`;
  return `<section class="panel" id="usage-feedback-panel">
    <h2>Consumer usage feedback <span class="chip">advisory</span> <span class="chip">${escapeHtml(
      String(summary.window_days),
    )}d</span></h2>
    <div class="kv">
      ${kvRow(
        'Publication URN',
        `<code>${escapeHtml(summary.publication_urn)}</code> ${copyButton(summary.publication_urn)}`,
      )}
      ${kvRow('Evaluated at', renderNullableText(summary.evaluated_at))}
      ${kvRow('Window days', `<code>${escapeHtml(String(summary.window_days))}</code>`)}
      ${kvRow('Advisory', `<code>${escapeHtml(String(summary.advisory))}</code>`)}
      ${kvRow('Affects trust ranking', `<code>${escapeHtml(String(summary.affects_trust_ranking))}</code>`)}
      ${kvRow('report_count', `<code>${escapeHtml(String(summary.report_count))}</code>`)}
      ${kvRow('distinct_reporters', `<code>${escapeHtml(String(summary.distinct_reporters))}</code>`)}
      ${kvRow('invocations', `<code>${escapeHtml(String(summary.invocations))}</code>`)}
      ${kvRow('outcomes.success', `<code>${escapeHtml(String(outcome.success))}</code>`)}
      ${kvRow('outcomes.partial', `<code>${escapeHtml(String(outcome.partial))}</code>`)}
      ${kvRow('outcomes.failure', `<code>${escapeHtml(String(outcome.failure))}</code>`)}
      ${kvRow('outcomes.blocked', `<code>${escapeHtml(String(outcome.blocked))}</code>`)}
      ${kvRow('adverse_report_count', `<code>${escapeHtml(String(summary.adverse_report_count))}</code>`)}
      ${kvRow(
        'distinct_adverse_reporters',
        `<code>${escapeHtml(String(summary.distinct_adverse_reporters))}</code>`,
      )}
      ${kvRow('last_reported_at', renderNullableText(summary.last_reported_at))}
      ${kvRow('last_adverse_at', renderNullableText(summary.last_adverse_at))}
      ${kvRow(
        'recertification.posture',
        `<span class="chip ${postureClass}" title="${escapeHtml(
          summary.recertification.reasons.join(', '),
        )}">${escapeHtml(summary.recertification.posture.replaceAll('_', ' '))}</span>${
          summary.recertification.reasons.length > 0
            ? ` <span class="muted">${escapeHtml(summary.recertification.reasons.join(', '))}</span>`
            : ''
        }`,
      )}
    </div>
    <h3>Environment buckets</h3>
    ${environments}
    <p class="muted">Advisory evidence only — it does not change trust ranking, freshness, lifecycle state, publication gates, or verification verdicts. Actor identities are never returned.</p>
  </section>`;
}

export function renderUsagePage(input: {
  usageSignal?: RegistryUsageSignal | null;
  usageFeedback?: UsageFeedbackSummary;
  error?: string;
  values?: { publicationUrn?: string; artifactSha256?: string; windowDays?: string };
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const selectedWindow =
    values.windowDays === '30' || values.windowDays === '90' ? values.windowDays : '';
  const windowOptions: Array<[string, string]> = [
    ['', 'Default (30 days)'],
    ['30', '30 days'],
    ['90', '90 days'],
  ];
  const intro = `
    <section class="panel">
      <h2>Read-only usage signals and reliability feedback</h2>
      <p class="hero-sub">Inspect aggregate deployment-local usage counts and bounded advisory consumer reliability feedback for an exact publication version or artifact SHA-256 through the anonymous GET routes.</p>
      <p class="muted">Nothing on this page records feedback, exposes actor identities, or mutates registry state. Consumer reliability feedback is advisory and does not change trust ranking, freshness, lifecycle state, publication gates, or verification verdicts. Usage feedback requires an exact publication URN.</p>
      <form method="get" action="/usage">
        <label for="usage-publication-urn">Publication URN (exact version; optional for signals, required for feedback)</label>
        <input id="usage-publication-urn" name="publication_urn" type="text" maxlength="500" value="${escapeHtml(
          values.publicationUrn ?? '',
        )}" placeholder="urn:sg:skill-version:skill:demo@v1" />
        <label for="usage-artifact-sha256">Artifact SHA-256 (optional signal target; 64 hex characters)</label>
        <input id="usage-artifact-sha256" name="artifact_sha256" type="text" maxlength="64" value="${escapeHtml(
          values.artifactSha256 ?? '',
        )}" placeholder="${'0'.repeat(64)}" />
        <label for="usage-window-days">Feedback window days (publication targets)</label>
        <select id="usage-window-days" name="window_days">
          ${renderSelectOptions(windowOptions, selectedWindow)}
        </select>
        <div class="button-row">
          <button type="submit">Inspect</button>
          <a role="button" class="secondary" href="/usage">Reset</a>
        </div>
      </form>
    </section>`;
  const signalSection =
    input.usageSignal !== undefined ? renderUsageSignalPanel(input.usageSignal) : '';
  const feedbackSection = input.usageFeedback
    ? renderUsageFeedbackSummary(input.usageFeedback)
    : '';
  const guidance =
    input.usageSignal === undefined &&
    input.usageFeedback === undefined &&
    input.error === undefined
      ? '<section class="panel"><p class="muted">Enter an exact publication URN or a 64-hex artifact SHA-256 to inspect aggregate usage. Consumer reliability feedback requires a publication URN.</p></section>'
      : '';
  return renderPage(
    'Usage',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Usage</p>
      ${renderError(input.error)}
      ${intro}
      ${guidance}
      ${signalSection}
      ${feedbackSection}
    `,
    input.page,
  );
}

function isTextualArtifactMediaType(mediaType: string): boolean {
  const normalized = mediaType.toLowerCase();
  if (normalized.startsWith('text/')) return true;
  return (
    normalized === 'application/json' ||
    normalized.endsWith('+json') ||
    normalized === 'application/xml' ||
    normalized.endsWith('+xml') ||
    normalized === 'application/yaml' ||
    normalized === 'application/x-yaml' ||
    normalized === 'application/toml' ||
    normalized === 'application/javascript' ||
    normalized === 'application/sql' ||
    normalized === 'application/ndjson' ||
    normalized === 'application/x-ndjson'
  );
}

function previewArtifactText(artifact: ArtifactBytesFetch): {
  text: string | null;
  truncated: boolean;
} {
  const previewBytes = artifact.preview_bytes;
  const truncated = artifact.byte_length > previewBytes.byteLength;
  const mediaType = artifact.media_type.toLowerCase();
  const explicitText = isTextualArtifactMediaType(mediaType);
  const sniff = mediaType === 'application/octet-stream' || mediaType === '';
  if (artifact.byte_length === 0 || (!explicitText && !sniff)) {
    return { text: null, truncated };
  }
  const decoded = new TextDecoder('utf-8', { fatal: false }).decode(previewBytes);
  if (explicitText) return { text: decoded, truncated };
  // Octet-stream artifacts are sniffed for safe UTF-8 text preview only:
  // replacement characters (invalid UTF-8, including partial truncation) and
  // control bytes indicate binary content and suppress the preview.
  if (
    decoded.includes('\uFFFD') ||
    /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(decoded)
  ) {
    return { text: null, truncated };
  }
  return { text: decoded, truncated };
}

function renderArtifactBytesPanel(artifact: ArtifactBytesFetch): string {
  const artifactUrn = `urn:sg:artifact:sha256:${artifact.sha256}`;
  const { text, truncated } = previewArtifactText(artifact);
  let preview: string;
  if (artifact.byte_length === 0) {
    preview = '<div class="empty"><p>Artifact is empty (0 bytes).</p></div>';
  } else if (text !== null) {
    preview = `${
      truncated
        ? `<p class="muted">Preview truncated: showing the first ${escapeHtml(
            String(ARTIFACT_PREVIEW_MAX_BYTES),
          )} of ${escapeHtml(String(artifact.byte_length))} bytes.</p>`
        : ''
    }<pre class="code-block">${escapeHtml(text)}</pre>`;
  } else {
    preview = `<p class="muted">No inline preview for media type <code>${escapeHtml(
      artifact.media_type,
    )}</code> (binary or non-text content). The bytes were fetched and verified locally; full byte transport remains on the API artifact endpoint (<code>GET /v1/artifacts/{sha256}</code>).</p>`;
  }
  return `<section class="panel" id="artifact-bytes-panel">
    <div class="version-head">
      <h2>Artifact bytes</h2>
      <span class="state-badge published">digest verified</span>
    </div>
    <div class="kv">
      ${kvRow('Artifact URN', `<code>${escapeHtml(artifactUrn)}</code> ${copyButton(artifactUrn)}`)}
      ${kvRow('SHA-256', `<code>${escapeHtml(artifact.sha256)}</code> ${copyButton(artifact.sha256)}`)}
      ${kvRow('Byte length', `<code>${escapeHtml(String(artifact.byte_length))}</code>`)}
      ${kvRow('Media type', `<code>${escapeHtml(artifact.media_type)}</code>`)}
      ${kvRow(
        'Content-Digest',
        `<code>${escapeHtml(artifact.content_digest)}</code> ${copyButton(artifact.content_digest)}`,
      )}
      ${kvRow(
        'ETag',
        artifact.etag
          ? `<code>${escapeHtml(artifact.etag)}</code>`
          : '<span class="muted">—</span>',
      )}
    </div>
    <p class="muted">Bytes were streamed from the anonymous artifact endpoint and verified locally against Content-Digest and the requested SHA-256 before rendering; only the first 64 KiB is retained for preview. Each successful fetch records the aggregate <code>artifact_fetch</code> usage signal on the API (best-effort, counts/timestamps only); nothing on this page uploads, modifies, deletes, or changes retention for artifacts.</p>
    <h3>Content preview</h3>
    ${preview}
    <p class="button-row"><a role="button" class="secondary" href="/artifact-retention?sha256=${escapeHtml(
      encodeQueryComponent(artifact.sha256),
    )}">Inspect WORM immutability</a></p>
  </section>`;
}

function renderArtifactRetentionPanel(report: RegistryArtifactRetention): string {
  const objectLock = report.object_lock;
  const objectLockSection =
    objectLock === null
      ? `<h3>Object Lock</h3><p class="muted">Object Lock reporting is not available on this backend (for example file-system dev storage). Immutability is not enforced by the backend.</p>`
      : `<h3>Object Lock</h3><div class="kv">
          ${kvRow(
            'Mode',
            objectLock.mode ? `<code>${escapeHtml(objectLock.mode)}</code>` : '<span class="muted">—</span>',
          )}
          ${kvRow('Retain until', renderNullableText(objectLock.retain_until))}
          ${kvRow(
            'Legal hold',
            objectLock.legal_hold === null
              ? '<span class="muted">—</span>'
              : `<code>${escapeHtml(String(objectLock.legal_hold))}</code>`,
          )}
        </div>`;
  const badge = report.immutability_enforced
    ? '<span class="state-badge published">enforced</span>'
    : '<span class="state-badge revoked">not enforced</span>';
  const artifactUrn = `urn:sg:artifact:sha256:${report.sha256}`;
  return `<section class="panel" id="artifact-retention-panel">
    <h2>Artifact immutability report</h2>
    <div class="kv">
      ${kvRow('Artifact URN', `<code>${escapeHtml(artifactUrn)}</code> ${copyButton(artifactUrn)}`)}
      ${kvRow('SHA-256', `<code>${escapeHtml(report.sha256)}</code> ${copyButton(report.sha256)}`)}
      ${kvRow('Present', `<code>${escapeHtml(String(report.present))}</code>`)}
      ${kvRow('Immutability enforced', `${badge} <code>${escapeHtml(String(report.immutability_enforced))}</code>`)}
    </div>
    ${objectLockSection}
    <p class="muted">Read-only report from the storage backend; nothing on this page changes retention, legal hold, or artifact bytes.</p>
    ${
      report.present
        ? `<p class="button-row"><a role="button" class="secondary" href="/artifacts?sha256=${escapeHtml(
            encodeQueryComponent(report.sha256),
          )}">Inspect bytes</a></p>`
        : ''
    }
  </section>`;
}

export function renderArtifactViewer(input: {
  artifact?: ArtifactBytesFetch;
  error?: string;
  values?: { sha256?: string; artifactUrn?: string };
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const intro = `
    <section class="panel">
      <h2>Inspect artifact bytes</h2>
      <p class="hero-sub">Fetch one content-addressed artifact's raw bytes through the anonymous artifact endpoint, verify them locally against Content-Digest and the requested SHA-256, and preview text content.</p>
      <p class="muted">The artifact itself is never modified and no artifact, upload, delete, or retention controls are exposed; the API records each successful byte fetch as an aggregate <code>artifact_fetch</code> usage signal. Bytes that fail local digest verification are never rendered.</p>
      <form method="get" action="/artifacts">
        <label for="artifacts-sha256">Artifact SHA-256 (optional; 64 lowercase hex characters)</label>
        <input id="artifacts-sha256" name="sha256" type="text" maxlength="64" value="${escapeHtml(
          values.sha256 ?? '',
        )}" placeholder="${'0'.repeat(64)}" />
        <label for="artifacts-urn">Artifact URN (optional; urn:sg:artifact:sha256:&lt;64 lowercase hex&gt;)</label>
        <input id="artifacts-urn" name="artifact_urn" type="text" maxlength="500" value="${escapeHtml(
          values.artifactUrn ?? '',
        )}" placeholder="urn:sg:artifact:sha256:${'0'.repeat(64)}" />
        <div class="button-row">
          <button type="submit">Inspect</button>
          <a role="button" class="secondary" href="/artifacts">Reset</a>
        </div>
      </form>
    </section>`;
  const guidance =
    input.artifact === undefined && input.error === undefined
      ? '<section class="panel"><p class="muted">Enter an artifact SHA-256 or artifact URN to inspect its verified bytes.</p></section>'
      : '';
  const panel = input.artifact ? renderArtifactBytesPanel(input.artifact) : '';
  return renderPage(
    'Artifacts',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Artifacts</p>
      ${renderError(input.error)}
      ${intro}
      ${guidance}
      ${panel}
    `,
    input.page,
  );
}

export function renderArtifactRetention(input: {
  retention?: RegistryArtifactRetention;
  error?: string;
  values?: { sha256?: string; artifactUrn?: string };
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const intro = `
    <section class="panel">
      <h2>Inspect artifact immutability (WORM)</h2>
      <p class="hero-sub">Read the storage backend's immutability report for one content-addressed artifact: presence, Object Lock mode/retention/legal hold, and whether immutability is currently enforced.</p>
      <p class="muted">Nothing on this page changes artifact bytes, retention, legal hold, or storage configuration; no write or management controls are exposed.</p>
      <form method="get" action="/artifact-retention">
        <label for="artifact-retention-sha256">Artifact SHA-256 (optional; 64 lowercase hex characters)</label>
        <input id="artifact-retention-sha256" name="sha256" type="text" maxlength="64" value="${escapeHtml(
          values.sha256 ?? '',
        )}" placeholder="${'0'.repeat(64)}" />
        <label for="artifact-retention-urn">Artifact URN (optional; urn:sg:artifact:sha256:&lt;64 lowercase hex&gt;)</label>
        <input id="artifact-retention-urn" name="artifact_urn" type="text" maxlength="500" value="${escapeHtml(
          values.artifactUrn ?? '',
        )}" placeholder="urn:sg:artifact:sha256:${'0'.repeat(64)}" />
        <div class="button-row">
          <button type="submit">Inspect</button>
          <a role="button" class="secondary" href="/artifact-retention">Reset</a>
        </div>
      </form>
    </section>`;
  const guidance =
    input.retention === undefined && input.error === undefined
      ? '<section class="panel"><p class="muted">Enter an artifact SHA-256 or artifact URN to inspect its immutability report.</p></section>'
      : '';
  const panel = input.retention ? renderArtifactRetentionPanel(input.retention) : '';
  return renderPage(
    'Artifact retention',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Artifact retention</p>
      ${renderError(input.error)}
      ${intro}
      ${guidance}
      ${panel}
    `,
    input.page,
  );
}

function revalidationJobId(summary: RevalidationJobSummary): string {
  return timeAwareEntityId(summary, 'job_id', 'urn:sg:revalidation-job:');
}

export function renderRevalidationJobs(input: {
  jobs?: RevalidationJobSummary[];
  selectedJob?: RevalidationJobSummary;
  error?: string;
  values?: { jobId?: string };
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const intro = `
    <section class="panel">
      <h2>Read-only revalidation jobs</h2>
      <p class="hero-sub">Inspect durable scheduled revalidation job records and one exact job's properties through the anonymous revalidation GET routes.</p>
      <p class="muted">Nothing on this page creates or executes revalidation jobs, reviews versions, or changes lifecycle or certification state; no write controls are exposed.</p>
      <form method="get" action="/revalidation">
        <label for="revalidation-job-id">Job id (optional exact detail, up to 200 characters)</label>
        <input id="revalidation-job-id" name="job_id" type="text" maxlength="200" value="${escapeHtml(
          values.jobId ?? '',
        )}" placeholder="job-1" />
        <div class="button-row">
          <button type="submit">Inspect</button>
          <a role="button" class="secondary" href="/revalidation">Reset</a>
        </div>
      </form>
    </section>`;
  const jobs = input.jobs;
  const jobsSection =
    jobs === undefined
      ? ''
      : `<section class="panel">
          <h2>Revalidation jobs</h2>
          <p class="muted">${escapeHtml(String(jobs.length))} revalidation job${
            jobs.length === 1 ? '' : 's'
          } returned. Read-only durable job records; creation and execution remain API-only.</p>
          ${
            jobs.length === 0
              ? '<div class="empty"><p>No revalidation jobs recorded.</p></div>'
              : renderTable(
                  ['Job URN', 'Properties', 'Inspect'],
                  jobs.map((job) => {
                    const jobId = revalidationJobId(job);
                    const href = `/revalidation?job_id=${encodeQueryComponent(jobId)}`;
                    return [
                      `<code>${escapeHtml(job.urn)}</code> ${copyButton(job.urn)}`,
                      renderTimeAwareProperties(job.properties),
                      `<a href="${escapeHtml(href)}">Inspect</a>`,
                    ];
                  }),
                  '',
                  'revalidation-jobs-table',
                )
          }
        </section>`;
  const selectedSection = input.selectedJob
    ? `<section class="panel" id="revalidation-job-panel">
        <h2>Selected revalidation job <code>${escapeHtml(
          revalidationJobId(input.selectedJob) || values.jobId || input.selectedJob.urn,
        )}</code></h2>
        <p class="detail-urn">URN <code>${escapeHtml(input.selectedJob.urn)}</code> ${copyButton(
          input.selectedJob.urn,
        )}</p>
        ${renderPropertiesTable(input.selectedJob.properties)}
        <p class="button-row">
          <a role="button" class="secondary" href="/revalidation">Clear selection</a>
        </p>
      </section>`
    : '';
  return renderPage(
    'Revalidation',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Revalidation</p>
      ${renderError(input.error)}
      ${intro}
      ${jobsSection}
      ${selectedSection}
    `,
    input.page,
  );
}

function renderAttestationValidityBadge(valid: boolean, labels: [string, string]): string {
  return valid
    ? `<span class="state-badge published">${escapeHtml(labels[0])}</span>`
    : `<span class="state-badge revoked">${escapeHtml(labels[1])}</span>`;
}

function versionNumberFromProperties(properties: Record<string, unknown>): number | null {
  const raw = properties.version ?? properties.version_number;
  if (typeof raw === 'number' && Number.isInteger(raw) && raw > 0) return raw;
  if (typeof raw === 'string' && /^\d+$/.test(raw)) {
    const parsed = Number(raw);
    return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
  }
  return null;
}

export function renderAttestations(input: {
  entityType?: 'skill' | 'agent';
  entityKey?: string;
  version?: number;
  attestations?: AttestationRecord[];
  error?: string;
  values?: { entityType?: string; entityKey?: string; version?: string };
  page?: PageChromeInput;
}) {
  const values = input.values ?? {};
  const selectedType =
    values.entityType === 'skill' || values.entityType === 'agent' ? values.entityType : '';
  const typeOptions: Array<[string, string]> = [
    ['', 'Select type'],
    ['skill', 'skill'],
    ['agent', 'agent'],
  ];
  const intro = `
    <section class="panel">
      <h2>Inspect publication attestations</h2>
      <p class="hero-sub">Inspect DSSE/in-toto attestations attached to one exact skill or agent version through the anonymous attestation GET routes.</p>
      <p class="muted">Nothing on this page attaches, validates, or modifies attestations; no write controls are exposed. Verification flags were recorded by the registry when each attestation was attached.</p>
      <form method="get" action="/attestations">
        <label for="attestations-entity-type">Entity type</label>
        <select id="attestations-entity-type" name="entity_type">
          ${renderSelectOptions(typeOptions, selectedType)}
        </select>
        <label for="attestations-entity-key">Entity key (up to 200 characters)</label>
        <input id="attestations-entity-key" name="entity_key" type="text" maxlength="200" value="${escapeHtml(
          values.entityKey ?? '',
        )}" placeholder="skill:demo" />
        <label for="attestations-version">Version (positive integer)</label>
        <input id="attestations-version" name="version" type="number" min="1" step="1" value="${escapeHtml(
          values.version ?? '',
        )}" placeholder="1" />
        <div class="button-row">
          <button type="submit">Inspect</button>
          <a role="button" class="secondary" href="/attestations">Reset</a>
        </div>
      </form>
    </section>`;
  const guidance =
    input.attestations === undefined && input.error === undefined
      ? '<section class="panel"><p class="muted">Enter an entity type, exact entity key, and version to inspect attached attestations.</p></section>'
      : '';
  const resultSection =
    input.attestations !== undefined &&
    input.entityType &&
    input.entityKey &&
    input.version !== undefined
      ? `<section class="panel" id="attestations-panel">
          <h2>Attestations for ${input.entityType === 'skill' ? 'skill' : 'agent'} <code>${escapeHtml(
            input.entityKey,
          )}</code> version <code>${escapeHtml(String(input.version))}</code></h2>
          <p class="muted">${escapeHtml(String(input.attestations.length))} attestation${
            input.attestations.length === 1 ? '' : 's'
          } returned. Verification flags were recorded by the registry when each attestation was attached; nothing on this page writes state.</p>
          ${
            input.attestations.length === 0
              ? '<div class="empty"><p>No attestations attached to this version.</p></div>'
              : renderTable(
                  [
                    'Predicate type',
                    'Signer / key',
                    'Verification',
                    'Subject digests',
                    'Artifact',
                    'Attached at',
                  ],
                  input.attestations.map((attestation) => [
                    `<code>${escapeHtml(attestation.predicate_type)}</code>`,
                    `${escapeHtml(attestation.signer)}<div class="muted"><code>${escapeHtml(
                      attestation.key_ref,
                    )}</code> ${copyButton(attestation.key_ref)} · <code>${escapeHtml(
                      attestation.algorithm,
                    )}</code></div>`,
                    `<div>Signature ${renderAttestationValidityBadge(attestation.signature_valid, [
                      'valid',
                      'invalid',
                    ])}</div><div>Subject ${
                      attestation.subject_digests.length === 0
                        ? '<span class="state-badge pending">no subjects</span>'
                        : renderAttestationValidityBadge(attestation.subject_bound, [
                            'bound',
                            'unbound',
                          ])
                    }</div>`,
                    attestation.subject_digests.length === 0
                      ? '<span class="muted">—</span>'
                      : attestation.subject_digests
                          .map((digest) => `<div>${renderDigestValue(digest)}</div>`)
                          .join(''),
                    `<code>${escapeHtml(attestation.artifact_urn)}</code> ${copyButton(
                      attestation.artifact_urn,
                    )}<div class="muted">${renderDigestValue(attestation.sha256)}</div>`,
                    escapeHtml(attestation.attached_at),
                  ]),
                  '',
                  'attestations-table',
                )
          }
        </section>`
      : '';
  return renderPage(
    'Attestations',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Attestations</p>
      ${renderError(input.error)}
      ${intro}
      ${guidance}
      ${resultSection}
    `,
    input.page,
  );
}

// --- reviews ----------------------------------------------------------------

export type ReviewEvidenceArtifact = {
  sha256: string;
  payload: unknown;
};

export type ReviewPropertyDiff = {
  changed: Array<{ key: string; from: string; to: string }>;
  added: string[];
  removed: string[];
};

export type ReviewQueueItem = {
  entity_type: 'SKILL_VERSION' | 'AGENT_VERSION';
  logical_key: string;
  version: number | null;
  publication_urn: string;
  lifecycle_status: string;
  review_status: string;
  policy_version?: string;
  detail_href?: string;
  diff: ReviewPropertyDiff | null;
  diff_base_version: number | null;
  evidence: ReviewEvidenceArtifact[];
  evidence_errors: string[];
  artifacts: Array<{ role: string; sha256: string }>;
  action_href: string;
};

const ATTENTION_CATEGORIES: AttentionCategory[] = [
  'trust_roots',
  'recertification',
  'ontology',
  'reviews',
  'advisories',
  'transparency',
];

const ATTENTION_SEVERITIES: AttentionSeverity[] = ['critical', 'warning', 'info'];

const ATTENTION_CATEGORY_LABELS: Record<string, string> = {
  trust_roots: 'Trust roots',
  recertification: 'Recertification',
  ontology: 'Ontology governance',
  reviews: 'Human reviews',
  advisories: 'Advisories',
  transparency: 'Transparency',
};

// Map an attention item to the operator page where it is acted on; the API
// href stays visible as the canonical evidence surface.
function attentionActionHref(item: AttentionInbox['items'][number]): string | null {
  if (item.category === 'reviews' && item.subject.startsWith('urn:sg:skill-version:')) {
    const key = item.subject.slice('urn:sg:skill-version:'.length).replace(/@v\d+$/, '');
    return `/skills/${encodeURIComponent(key)}`;
  }
  if (item.category === 'reviews' && item.subject.startsWith('urn:sg:agent-version:')) {
    const key = item.subject.slice('urn:sg:agent-version:'.length).replace(/@v\d+$/, '');
    return `/agents/${encodeURIComponent(key)}`;
  }
  if (item.category === 'trust_roots') return '/trust-roots';
  if (item.category === 'transparency') return '/transparency';
  if (item.category === 'advisories') return '/advisories';
  if (item.category === 'recertification') return '/recertification';
  if (item.category === 'ontology') return '/ontology-governance';
  if (item.category === 'reviews') return '/reviews';
  return null;
}

export function renderAttention(input: {
  inbox?: AttentionInbox | undefined;
  error?: string;
  filters?: {
    category?: string;
    severity?: string;
    expiringWithinDays?: string;
  };
  page?: PageChromeInput;
}) {
  const inbox = input.inbox;
  const filters = input.filters ?? {};
  const selectedCategory =
    filters.category && (ATTENTION_CATEGORIES as string[]).includes(filters.category)
      ? filters.category
      : '';
  const selectedSeverity =
    filters.severity && (ATTENTION_SEVERITIES as string[]).includes(filters.severity)
      ? filters.severity
      : '';
  const categoryOptions: Array<[string, string]> = [
    ['', 'All categories'],
    ...ATTENTION_CATEGORIES.map(
      (category): [string, string] => [category, ATTENTION_CATEGORY_LABELS[category] ?? category],
    ),
  ];
  const severityOptions: Array<[string, string]> = [
    ['', 'All severities'],
    ...ATTENTION_SEVERITIES.map((severity): [string, string] => [severity, severity]),
  ];
  const filterForm = `
    <section class="panel">
      <h2>Filter attention</h2>
      <p class="muted">Read-only filters forwarded to <code>GET /v1/attention</code>.</p>
      <form method="get" action="/attention">
        <label for="attention-category">Category</label>
        <select id="attention-category" name="category">
          ${renderSelectOptions(categoryOptions, selectedCategory)}
        </select>
        <label for="attention-severity">Severity</label>
        <select id="attention-severity" name="severity">
          ${renderSelectOptions(severityOptions, selectedSeverity)}
        </select>
        <label for="attention-expiring-within-days">Trust-root expiry window (days, 1–365)</label>
        <input id="attention-expiring-within-days" name="expiring_within_days" type="number" min="1" max="365" step="1" value="${escapeHtml(
          filters.expiringWithinDays ?? '',
        )}" placeholder="30" />
        <div class="button-row">
          <button type="submit">Apply filters</button>
          <a role="button" class="secondary" href="/attention">Reset filters</a>
        </div>
      </form>
    </section>`;
  const totals = inbox?.totals;
  const summaryChips = totals
    ? `<div class="graph-meta">
        <span class="chip${totals.critical > 0 ? ' chip-attention' : ''}">Critical: ${escapeHtml(String(totals.critical))}</span>
        <span class="chip${totals.warning > 0 ? ' chip-warn' : ''}">Warning: ${escapeHtml(String(totals.warning))}</span>
        <span class="chip">Info: ${escapeHtml(String(totals.info))}</span>
        ${totals.unavailable_categories > 0 ? `<span class="chip chip-warn">Unavailable sources: ${escapeHtml(String(totals.unavailable_categories))}</span>` : ''}
      </div>`
    : '';
  const categoryRows = inbox
    ? renderTable(
        ['Category', 'Status', 'Critical', 'Warning', 'Info', 'Total'],
        inbox.categories.map((entry) => [
          escapeHtml(ATTENTION_CATEGORY_LABELS[entry.category] ?? entry.category),
          entry.status === 'ok'
            ? 'ok'
            : `<span class="error">unavailable${entry.error ? ` — ${escapeHtml(entry.error)}` : ''}</span>`,
          escapeHtml(String(entry.critical)),
          escapeHtml(String(entry.warning)),
          escapeHtml(String(entry.info)),
          escapeHtml(String(entry.total)),
        ]),
      )
    : '';
  const items = inbox?.items ?? [];
  return renderPage(
    'Attention Inbox',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Attention</p>
      ${renderError(input.error)}
      <p class="hero-sub">Read-only aggregate of the registry's attention surfaces: trust-root posture, recertification queue, ontology governance (operator-current declarations, certified skill_area/registry_shape impact, and published validation-report impact), pending human reviews, threat-intel advisories, and transparency verification. Every item links to the canonical surface that produced it; nothing here is a new source of truth.</p>
      ${filterForm}
      ${summaryChips}
      ${
        inbox && items.length === 0
          ? '<div class="empty"><p>Nothing needs attention right now.</p></div>'
          : items
              .map((item) => {
                const actionHref = attentionActionHref(item);
                return `
        <section class="panel attention-item attention-${escapeHtml(item.severity)}">
          <div class="version-head">
            <h3>${escapeHtml(item.title)}</h3>
            <span class="chip${item.severity === 'critical' ? ' chip-attention' : item.severity === 'warning' ? ' chip-warn' : ''}">${escapeHtml(item.severity)}</span>
            <span class="chip">${escapeHtml(ATTENTION_CATEGORY_LABELS[item.category] ?? item.category)}</span>
          </div>
          <p>${escapeHtml(item.detail)}</p>
          <p class="detail-urn">Subject <code>${escapeHtml(item.subject)}</code> ${copyButton(item.subject)}</p>
          <p class="muted">Reason: <code>${escapeHtml(item.reason)}</code>${item.occurred_at ? ` · ${escapeHtml(item.occurred_at)}` : ''} · evaluated ${escapeHtml(inbox?.evaluated_at ?? '')}</p>
          <p class="button-row">
            ${actionHref ? `<a role="button" href="${escapeHtml(actionHref)}">Open operator page</a>` : ''}
            <a role="button" class="secondary" href="${escapeHtml(item.href)}">Canonical API surface</a>
          </p>
        </section>`;
              })
              .join('')
      }
      ${inbox ? `<details><summary>Category sources</summary>${categoryRows}</details>` : ''}
    `,
    input.page,
  );
}

export function renderReviews(input: {
  items: ReviewQueueItem[];
  flash?: string;
  error?: string;
  page?: PageChromeInput;
}) {
  const validatedCount = input.items.filter((item) => item.lifecycle_status === 'validated').length;
  return renderPage(
    'Reviews',
    `
      <p class="breadcrumb"><a href="/">Home</a> / Reviews</p>
      ${renderFlash(input.flash)}
      ${renderError(input.error)}
      <p class="hero-sub">${escapeHtml(String(input.items.length))} version${input.items.length === 1 ? '' : 's'} awaiting human review across skills and agents${
        validatedCount > 0 ? ` · ${escapeHtml(String(validatedCount))} ready to publish once approved` : ''
      }. Approvals satisfy the policy human-review gate; decisions are recorded as review evidence artifacts.</p>
      ${
        input.items.length === 0
          ? '<div class="empty"><p>Review queue is clear.</p></div>'
          : input.items.map((item) => renderReviewCard(item, input.page)).join('')
      }
    `,
    input.page,
  );
}

function renderReviewCard(item: ReviewQueueItem, page?: PageChromeInput) {
  const title = item.detail_href
    ? `<a href="${escapeHtml(item.detail_href)}">${escapeHtml(item.logical_key)}</a>`
    : escapeHtml(item.logical_key);
  const versionLabel = item.version !== null ? `Version ${escapeHtml(String(item.version))}` : escapeHtml(item.publication_urn);
  return `
    <section class="panel version-card review-card">
      <div class="version-head">
        <h3>${title} <span class="muted">·</span> ${versionLabel}</h3>
        ${renderStateBadge(item.lifecycle_status)}
        ${renderStateBadge(item.review_status)}
        ${item.policy_version ? `<span class="chip">policy: ${escapeHtml(item.policy_version)}</span>` : ''}
      </div>
      <p class="detail-urn">URN <code>${escapeHtml(item.publication_urn)}</code> ${copyButton(item.publication_urn)}</p>
      ${renderReviewDiff(item)}
      ${item.evidence.map((artifact) => renderReviewEvidence(artifact)).join('')}
      ${item.evidence_errors.map((message) => `<p class="error">${escapeHtml(message)}</p>`).join('')}
      ${
        item.artifacts.length > 0
          ? `<p class="detail-chips">${item.artifacts
              .map(
                (artifact) =>
                  `<span class="chip">${escapeHtml(artifact.role)} · <code>${escapeHtml(artifact.sha256.slice(0, 10))}…</code> ${copyButton(artifact.sha256)}</span>`,
              )
              .join(' ')}</p>`
          : ''
      }
      <form class="lifecycle-form" method="post" action="${escapeHtml(item.action_href)}">
        ${csrfHiddenField(page)}
        <div class="form-inline">
          ${renderTextInput('author', 'Reviewer', '', 'text', true)}
          ${renderTextInput('review_role', 'Review role', '', 'text')}
        </div>
        ${renderTextArea('note', 'Note', '')}
        <div class="button-row">
          <button type="submit" name="decision" value="approve">Approve</button>
          <button type="submit" name="decision" value="reject" class="secondary">Reject</button>
        </div>
      </form>
    </section>
  `;
}

function renderReviewDiff(item: ReviewQueueItem) {
  if (item.diff_base_version === null || !item.diff) {
    return `
      <details class="version-raw">
        <summary>No previous version to compare</summary>
        <p class="muted">This is the first recorded version of ${escapeHtml(item.logical_key)}.</p>
      </details>
    `;
  }
  const { changed, added, removed } = item.diff;
  const summary = `Changes vs version ${escapeHtml(String(item.diff_base_version))} · ${changed.length} changed · ${added.length} added · ${removed.length} removed`;
  const hasChanges = changed.length + added.length + removed.length > 0;
  return `
    <details class="version-raw"${hasChanges ? ' open' : ''}>
      <summary>${summary}</summary>
      ${
        hasChanges
          ? `
            ${
              changed.length > 0
                ? `<div class="kv">${changed
                    .map(
                      (change) => `
                        <div class="kv-row">
                          <span class="kv-key">${escapeHtml(change.key)}</span>
                          <div class="kv-value"><span class="muted" title="${escapeHtml(change.from)}">${escapeHtml(truncateText(change.from, 140))}</span> → <span title="${escapeHtml(change.to)}">${escapeHtml(truncateText(change.to, 140))}</span></div>
                        </div>
                      `,
                    )
                    .join('')}</div>`
                : ''
            }
            ${added.length > 0 ? `<p class="detail-chips"><span class="muted">Added:</span> ${added.map((key) => `<span class="chip">${escapeHtml(key)}</span>`).join(' ')}</p>` : ''}
            ${removed.length > 0 ? `<p class="detail-chips"><span class="muted">Removed:</span> ${removed.map((key) => `<span class="chip">${escapeHtml(key)}</span>`).join(' ')}</p>` : ''}
          `
          : '<p class="muted">Properties are identical to the previous version.</p>'
      }
    </details>
  `;
}

function renderReviewEvidence(artifact: ReviewEvidenceArtifact) {
  const unwrapped = unwrapArtifactPayload(artifact.payload);
  const shortSha = `${artifact.sha256.slice(0, 10)}…`;
  if (!unwrapped) {
    return `
      <section class="review-evidence">
        <div class="evidence-head"><h4>Evidence artifact</h4><span class="chip">sha256:${escapeHtml(shortSha)}</span></div>
        <p class="muted">Artifact content is not a structured report; inspect it by digest.</p>
      </section>
    `;
  }

  if (unwrapped['validator_kind'] === 'llm_semantic' || unwrapped['advisory'] === true || Array.isArray(unwrapped['scorecards'])) {
    return renderAdvisoryEvidence(unwrapped, shortSha);
  }

  if (Array.isArray(unwrapped['layers']) || typeof unwrapped['conforms'] === 'boolean') {
    return renderShaclEvidence(unwrapped, shortSha);
  }

  const fields = primitiveEntries(unwrapped);
  return `
    <section class="review-evidence">
      <div class="evidence-head"><h4>Evidence artifact</h4><span class="chip">sha256:${escapeHtml(shortSha)}</span></div>
      ${
        fields.length > 0
          ? `<div class="kv">${fields
              .map(
                ([label, value]) => `
                  <div class="kv-row"><span class="kv-key">${escapeHtml(label)}</span><div class="kv-value">${escapeHtml(value)}</div></div>
                `,
              )
              .join('')}</div>`
          : '<p class="muted">No structured fields to display.</p>'
      }
    </section>
  `;
}

function renderShaclEvidence(payload: Record<string, unknown>, shortSha: string) {
  const validator = typeof payload['validator'] === 'string' ? payload['validator'] : 'shacl';
  const engine = typeof payload['engine'] === 'string' ? payload['engine'] : '';
  const validatedAt = typeof payload['validated_at'] === 'string' ? payload['validated_at'] : '';
  const conforms = payload['conforms'] === true;
  const layers = Array.isArray(payload['layers']) ? payload['layers'] : [];
  const rdf = isRecord(payload['rdf']) ? payload['rdf'] : null;
  const reportJson = rdf && isRecord(rdf['report']) ? rdf['report'] : null;
  return `
    <section class="review-evidence">
      <div class="evidence-head">
        <h4>Validation report</h4>
        <span class="chip">${escapeHtml(validator)}</span>
        ${conforms ? '<span class="state-badge approved">conforms</span>' : '<span class="state-badge rejected">violations</span>'}
        ${engine ? `<span class="chip">${escapeHtml(engine)}</span>` : ''}
        ${validatedAt ? `<span class="chip muted-chip">${escapeHtml(validatedAt)}</span>` : ''}
        <span class="chip">sha256:${escapeHtml(shortSha)}</span>
      </div>
      <div class="kv">
        ${layers
          .map((layer) => {
            const record = isRecord(layer) ? layer : {};
            const name = typeof record['layer'] === 'string' ? record['layer'] : 'layer';
            const violations = Array.isArray(record['violations']) ? record['violations'] : [];
            const details = primitiveEntries(record, ['layer', 'violations']);
            const candidates = Array.isArray(record['candidates'])
              ? record['candidates'].filter((entry) => isRecord(entry))
              : [];
            return `
              <div class="kv-row">
                <span class="kv-key">${escapeHtml(name)}</span>
                <div class="kv-value">
                  ${details.length > 0 ? details.map(([label, value]) => `<span class="chip">${escapeHtml(label)}: ${escapeHtml(value)}</span>`).join(' ') : ''}
                  ${candidates.map((candidate) => renderDuplicateCandidate(candidate)).join('')}
                  ${
                    violations.length === 0
                      ? '<span class="muted">no violations</span>'
                      : violations.map((violation) => `<p class="violation">${escapeHtml(describeViolation(violation))}</p>`).join('')
                  }
                </div>
              </div>
            `;
          })
          .join('')}
      </div>
      ${
        reportJson
          ? `<details class="version-raw"><summary>Standardized sh:ValidationReport (JSON-LD)</summary><pre>${escapeHtml(JSON.stringify(reportJson, null, 2))}</pre></details>`
          : ''
      }
    </section>
  `;
}

// Advisory duplicate candidates (dedupe layer): surfaced like violations but
// in the advisory tone — evidence, never a validation failure.
function renderDuplicateCandidate(candidate: Record<string, unknown>): string {
  const key = typeof candidate['logical_key'] === 'string' ? candidate['logical_key'] : '?';
  const score = typeof candidate['score'] === 'number' ? candidate['score'] : null;
  const sharedClaims = Array.isArray(candidate['shared_claims'])
    ? candidate['shared_claims'].filter((claim): claim is string => typeof claim === 'string')
    : [];
  const parts = [
    `possible duplicate: ${key}`,
    score !== null ? `score ${score}` : '',
    sharedClaims.length > 0 ? `shares ${sharedClaims.join(', ')}` : '',
    candidate['phrase_match'] === true ? 'near-identical description' : '',
  ].filter(Boolean);
  return `<p class="advisory-line">${escapeHtml(parts.join(' · '))}</p>`;
}

function renderEvidenceSection(evidence: ReviewEvidenceArtifact[], errors: string[]): string {
  if (evidence.length === 0 && errors.length === 0) {
    return '';
  }
  return `
    <h2>Validation evidence</h2>
    ${evidence.map((artifact) => renderReviewEvidence(artifact)).join('')}
    ${errors.map((message) => `<p class="error">${escapeHtml(message)}</p>`).join('')}
  `;
}

function renderProvenanceTimeline(provenance: ProvenanceRecord): string {
  const statusChips = [
    provenance.current_provenance_signed
      ? '<span class="state-badge approved">signed · current</span>'
      : '<span class="chip muted-chip">export unsigned</span>',
    provenance.all_provenance_signatures_verified
      ? '<span class="state-badge approved">all signatures verified</span>'
      : provenance.provenance_signatures.length > 0
        ? '<span class="state-badge rejected">signature issues</span>'
        : '',
    `<span class="chip">canonical ${escapeHtml(provenance.evidence.canonical_rdf_sha256.slice(0, 12))}… ${copyButton(provenance.evidence.canonical_rdf_sha256)}</span>`,
  ]
    .filter(Boolean)
    .join(' ');

  const items = provenance.replay
    .map(
      (entry) => `
        <div class="timeline-item">
          <span class="timeline-dot" aria-hidden="true"></span>
          <div class="timeline-body">
            <div class="timeline-head">
              <strong class="timeline-op">${escapeHtml(entry.operation)}</strong>
              ${renderStateBadge(entry.status)}
              ${entry.occurred_at ? `<span class="muted">${escapeHtml(entry.occurred_at)}</span>` : ''}
            </div>
            <div class="timeline-meta">
              ${entry.actor ? `<span>by ${escapeHtml(entry.actor)}</span>` : ''}
              <span class="chip" title="${escapeHtml(entry.version_urn)}">${escapeHtml(shortVersionLabel(entry.version_urn))}</span>
            </div>
          </div>
        </div>
      `,
    )
    .join('');

  const derivation = provenance.derivation_chain.filter((entry) => entry.was_derived_from.length > 0);
  return `
    <p class="detail-chips">${statusChips}</p>
    ${provenance.replay.length > 0 ? `<div class="timeline">${items}</div>` : '<div class="empty"><p>No recorded activities yet.</p></div>'}
    ${
      derivation.length > 0
        ? `<h3>Derivation</h3>${derivation
            .map(
              (entry) => `
                <p class="detail-urn">${escapeHtml(shortVersionLabel(entry.version_urn))} ← ${entry.was_derived_from
                  .map((urn) => `<span class="chip" title="${escapeHtml(urn)}">${escapeHtml(shortVersionLabel(urn))}</span>`)
                  .join(' ')}</p>
              `,
            )
            .join('')}`
        : ''
    }
  `;
}

function shortVersionLabel(urn: string): string {
  for (const prefix of ['urn:sg:skill-version:', 'urn:sg:agent-version:']) {
    if (urn.startsWith(prefix)) return urn.slice(prefix.length);
  }
  return urn;
}

function renderAdvisoryEvidence(payload: Record<string, unknown>, shortSha: string) {
  const validator = typeof payload['validator'] === 'string' ? payload['validator'] : 'advisory';
  const confidence = typeof payload['confidence'] === 'number' ? payload['confidence'] : null;
  const scorecards = Array.isArray(payload['scorecards']) ? payload['scorecards'] : [];
  const warnings = Array.isArray(payload['warnings']) ? payload['warnings'].filter((entry) => typeof entry === 'string') : [];
  const suggestions = isRecord(payload['suggestions']) ? payload['suggestions'] : null;
  const suggestionLines: string[] = [];
  if (suggestions) {
    for (const [key, value] of Object.entries(suggestions)) {
      if (Array.isArray(value) && value.length > 0) {
        suggestionLines.push(`${key}: ${value.map((entry) => stringifyValue(entry)).join(', ')}`);
      }
    }
  }
  return `
    <section class="review-evidence">
      <div class="evidence-head">
        <h4>Advisory semantic analysis</h4>
        <span class="chip">${escapeHtml(validator)}</span>
        ${confidence !== null ? `<span class="chip">confidence ${escapeHtml(String(Math.round(confidence * 100)))}%</span>` : ''}
        <span class="chip muted-chip">advisory — never blocking</span>
        <span class="chip">sha256:${escapeHtml(shortSha)}</span>
      </div>
      ${
        scorecards.length > 0
          ? `<div class="kv">${scorecards
              .map((scorecard) => {
                const record = isRecord(scorecard) ? scorecard : {};
                const dimension = typeof record['dimension'] === 'string' ? record['dimension'] : 'dimension';
                const score = typeof record['score'] === 'number' ? record['score'] : null;
                const rationale = typeof record['rationale'] === 'string' ? record['rationale'] : '';
                return `
                  <div class="kv-row">
                    <span class="kv-key">${escapeHtml(dimension)}</span>
                    <div class="kv-value">${score !== null ? `<strong>${escapeHtml(String(score))}</strong> · ` : ''}${escapeHtml(rationale)}</div>
                  </div>
                `;
              })
              .join('')}</div>`
          : ''
      }
      ${warnings.map((warning) => `<p class="violation">warning: ${escapeHtml(warning)}</p>`).join('')}
      ${suggestionLines.map((line) => `<p class="muted">${escapeHtml(line)}</p>`).join('')}
    </section>
  `;
}

function unwrapArtifactPayload(payload: unknown): Record<string, unknown> | null {
  if (!isRecord(payload)) return null;
  const inner = payload['payload'];
  if (isRecord(inner)) return inner;
  return payload;
}

function primitiveEntries(record: Record<string, unknown>, exclude: string[] = []): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  for (const [key, value] of Object.entries(record)) {
    if (exclude.includes(key)) continue;
    if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
      out.push([key, stringifyValue(value)]);
    }
  }
  return out.sort(([left], [right]) => left.localeCompare(right));
}

function describeViolation(violation: unknown): string {
  if (!isRecord(violation)) return stringifyValue(violation);
  const severity = typeof violation['severity'] === 'string' ? violation['severity'] : '';
  const message =
    typeof violation['message'] === 'string'
      ? violation['message']
      : typeof violation['result_message'] === 'string'
        ? violation['result_message']
        : '';
  if (!severity && !message) {
    return stringifyValue(violation);
  }
  const path = typeof violation['path'] === 'string' ? violation['path'] : '';
  const focus =
    typeof violation['focus_node'] === 'string'
      ? violation['focus_node']
      : typeof violation['focusNode'] === 'string'
        ? violation['focusNode']
        : '';
  return [severity ? `${severity}:` : '', message, path ? `(${path})` : '', focus ? `@ ${focus}` : '']
    .filter(Boolean)
    .join(' ')
    .trim();
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function truncateText(value: string, maxLength: number): string {
  return value.length > maxLength ? `${value.slice(0, maxLength)}…` : value;
}

export function renderFusekiQueries(input: {
  page?: PageChromeInput;
  fusekiUrl: string;
  datasetName: string;
}) {
  const queries = [
    {
      title: 'Count Nodes By Entity Type',
      description: 'Quickly see how many agents, skills, skill versions, artifacts, and tasks are present.',
      query: `PREFIX sgmeta: <urn:sg:meta:>

SELECT ?entity_type (COUNT(?urn) AS ?count)
WHERE {
  ?urn sgmeta:entityType ?entity_type .
}
GROUP BY ?entity_type
ORDER BY ?entity_type`,
    },
    {
      title: 'List Agents',
      description: 'Show the logical agent nodes and their JSON property blobs.',
      query: `PREFIX sgmeta: <urn:sg:meta:>

SELECT ?urn ?props
WHERE {
  ?urn sgmeta:entityType "AGENT" ;
       sgmeta:properties ?props .
}
ORDER BY STR(?urn)`,
    },
    {
      title: 'List Skills',
      description: 'Show the logical skill nodes and their JSON property blobs.',
      query: `PREFIX sgmeta: <urn:sg:meta:>

SELECT ?urn ?props
WHERE {
  ?urn sgmeta:entityType "SKILL" ;
       sgmeta:properties ?props .
}
ORDER BY STR(?urn)`,
    },
    {
      title: 'List Skill Versions',
      description: 'Inspect published/draft versions and see active version metadata.',
      query: `PREFIX sgmeta: <urn:sg:meta:>

SELECT ?urn ?props
WHERE {
  ?urn sgmeta:entityType "SKILL_VERSION" ;
       sgmeta:properties ?props .
}
ORDER BY STR(?urn)`,
    },
    {
      title: 'Artifact Linking Edges',
      description: 'See which agents or skill versions point at artifacts.',
      query: `PREFIX sgmeta: <urn:sg:meta:>

SELECT ?from ?predicate ?to
WHERE {
  ?edge sgmeta:from ?from ;
        sgmeta:to ?to ;
        sgmeta:predicate ?predicate .
  FILTER (?predicate IN ("sg:implementedBy", "sg:definedBy"))
}
ORDER BY STR(?from) STR(?to)`,
    },
  ];

  return renderPage(
    'Fuseki Query Shortcuts',
    `
      <p class="breadcrumb"><a href="/">← Back</a></p>
      <p>Use these copy-paste queries in Fuseki for the current metadata backend.</p>
      <p><strong>Fuseki UI:</strong> <a href="${escapeHtml(input.fusekiUrl)}">${escapeHtml(input.fusekiUrl)}</a> <small class="muted">(cluster-internal; reachable from inside the cluster, not a browser in production)</small></p>
      <p><strong>Dataset:</strong> <code>${escapeHtml(input.datasetName)}</code></p>
      <p><strong>Full query pack:</strong> <code>docs/fuseki-query-pack.md</code></p>
      ${queries
        .map(
          (item) => `
            <section class="panel code-panel">
              <div class="code-panel-head">
                <h2>${escapeHtml(item.title)}</h2>
                <button type="button" class="copy-btn" aria-label="Copy query" title="Copy query">${ICONS.copy}</button>
              </div>
              <div class="code-panel-body">
                <p>${escapeHtml(item.description)}</p>
                <pre>${escapeHtml(item.query)}</pre>
              </div>
            </section>
          `,
        )
        .join('')}
    `,
    input.page,
  );
}

export function renderGraphPage(input: {
  graph: GraphSubgraph;
  defaults: {
    rootUrn: string;
    depth: number;
  };
  error?: string;
  rootSuggestions?: Array<{ urn: string; label: string }>;
  page?: PageChromeInput;
}) {
  // The blob carries the server-computed demo marker (single source for the
  // explorer's "Demo pack only" filter: entities seeded from the demo pack
  // carry `signet-demo` in their source_path / commit_sha / git_tag).
  const graphJson = serializeJsonForScript({
    ...input.graph,
    nodes: input.graph.nodes.map((node) => ({ ...node, demo: isDemoPackNode(node) })),
  });
  const initialNode = input.graph.nodes.find((node) => node.urn === input.graph.root_urn) ?? input.graph.nodes[0] ?? null;
  const edgePredicates = [...new Set(input.graph.edges.map((edge) => edge.predicate))].sort();
  const edgeLegend =
    edgePredicates.length > 0
      ? `
      <fieldset class="toolbar" id="graph-edge-legend" aria-label="Filter edge types">
        ${edgePredicates
          .map(
            (predicate) =>
              `<label><input type="checkbox" data-edge-predicate="${escapeHtml(predicate)}" checked /> ${escapeHtml(predicate)}</label>`,
          )
          .join('')}
      </fieldset>`
      : '';
  const suggestions =
    input.rootSuggestions && input.rootSuggestions.length > 0
      ? `<p>Pick an existing root:</p><ul>${input.rootSuggestions
          .map(
            (entry) =>
              `<li><a href="/graph?root_urn=${encodeURIComponent(entry.urn)}">${escapeHtml(entry.label)}</a> <code>${escapeHtml(entry.urn)}</code></li>`,
          )
          .join('')}</ul>`
      : '';
  return renderPage(
    'Graph Explorer',
    `
      <p class="breadcrumb"><a href="/">← Back</a></p>
      ${renderError(input.error)}
      ${suggestions}
      <p>Thin visual explorer for the current registry graph read model. This view is rooted and curated through <code>service/api</code>, not a raw browser-to-Fuseki integration.</p>
      <form class="graph-controls" method="get" action="/graph">
        <div>${renderTextInput('root_urn', 'Root URN', input.defaults.rootUrn, 'text', true)}</div>
        <div>${renderTextInput('depth', 'Depth (1-5)', String(input.defaults.depth), 'number', true)}</div>
        <div><button type="submit">Load graph</button></div>
      </form>
      <div class="graph-meta">
        <span class="chip" id="graph-node-count">Nodes: ${escapeHtml(String(input.graph.nodes.length))}</span>
        <span class="chip" id="graph-edge-count">Edges: ${escapeHtml(String(input.graph.edges.length))}</span>
        <span class="chip" id="graph-selection-count">Selected: 0</span>
      </div>
      <div class="graph-tools">
        <label class="graph-search-label" for="graph-search">Search nodes</label>
        <input type="search" id="graph-search" placeholder="Label, URN, type, or property value…" autocomplete="off" />
        <span class="muted" id="graph-search-status" role="status"></span>
        <button type="button" id="graph-export-visible" class="secondary">Export visible subgraph</button>
        <button type="button" id="graph-export-selected" class="secondary">Export selected nodes</button>
        <button type="button" id="graph-clear-selection" class="secondary">Clear selection</button>
        <span class="muted" id="graph-export-status" role="status"></span>
      </div>
      <p class="muted graph-hint">Search highlights matching nodes (Enter jumps to the first match). Click selects a node; shift-click adds to the selection. Exports download the loaded subgraph as JSON with full node properties.</p>
      <fieldset class="toolbar" id="graph-legend" aria-label="Filter node types">
        <label><input type="checkbox" data-node-type="AGENT" checked /> Agent</label>
        <label><input type="checkbox" data-node-type="SKILL" checked /> Skill</label>
        <label><input type="checkbox" data-node-type="SKILL_VERSION" checked /> Version</label>
        <label><input type="checkbox" data-node-type="ARTIFACT" checked /> Artifact</label>
        <label><input type="checkbox" data-node-type="HARNESS" checked /> Harness</label>
        <label title="Hide skills/agents/versions that are not part of the demo pack">
          <input type="checkbox" id="graph-demo-filter" /> Demo pack only
        </label>
      </fieldset>
      ${edgeLegend}
      <div class="graph-layout">
        <div id="graph-canvas" class="graph-canvas"></div>
        <aside id="graph-detail-panel" class="panel graph-detail-panel">
          <h2>Selected Node</h2>
          ${
            initialNode
              ? renderGraphNodeDetail(initialNode, input.defaults.depth)
              : '<p>No node selected.</p>'
          }
        </aside>
      </div>
      <p><strong>Root:</strong> <code>${escapeHtml(input.graph.root_urn)}</code></p>
      <details>
        <summary>Node summary</summary>
        ${renderTable(
          ['Label', 'Entity Type', 'URN'],
          input.graph.nodes.map((node) => [
            escapeHtml(node.label),
            escapeHtml(node.entity_type),
            `<code>${escapeHtml(node.urn)}</code>`,
          ]),
        )}
      </details>
      <details>
        <summary>Edge summary</summary>
        ${renderTable(
          ['From', 'Predicate', 'To'],
          input.graph.edges.map((edge) => [
            `<code>${escapeHtml(edge.from_urn)}</code>`,
            escapeHtml(edge.predicate),
            `<code>${escapeHtml(edge.to_urn)}</code>`,
          ]),
        )}
      </details>
      <script type="application/json" id="graph-data">${graphJson}</script>
      <script src="/assets/cytoscape.min.js"></script>
      <script>${GRAPH_EXPLORER_SCRIPT}</script>
    `,
    input.page,
  );
}

function navItem(href: string, label: string, active: string, key: string) {
  const current = active === key ? ' aria-current="page"' : '';
  return `<a class="nav-link" href="${href}"${current}>${label}</a>`;
}

function activeNavKey(path?: string): string {
  if (!path || path === '/') return 'home';
  if (path.startsWith('/agents')) return 'agents';
  if (path.startsWith('/skills')) return 'skills';
  if (path.startsWith('/reviews')) return 'reviews';
  if (path.startsWith('/recertification')) return 'recertification';
  if (path.startsWith('/attention')) return 'attention';
  if (path.startsWith('/trust-roots')) return 'trust-roots';
  if (path.startsWith('/public-keys')) return 'public-keys';
  if (path.startsWith('/packages')) return 'packages';
  if (path.startsWith('/de-facto-terms')) return 'de-facto-terms';
  if (path.startsWith('/time-aware')) return 'time-aware';
  if (path.startsWith('/retention')) return 'retention';
  if (path.startsWith('/artifact-retention')) return 'artifact-retention';
  if (path.startsWith('/artifacts')) return 'artifacts';
  if (path.startsWith('/revalidation')) return 'revalidation';
  if (path.startsWith('/attestations')) return 'attestations';
  if (path.startsWith('/usage')) return 'usage';
  if (path.startsWith('/transparency')) return 'transparency';
  if (path.startsWith('/tuf')) return 'tuf';
  if (path.startsWith('/advisories')) return 'advisories';
  if (path.startsWith('/webhooks')) return 'webhooks';
  if (path.startsWith('/activity')) return 'activity';
  if (path.startsWith('/events')) return 'events';
  if (path.startsWith('/governance-log')) return 'governance-log';
  if (path.startsWith('/policy-playground')) return 'policy-playground';
  if (path.startsWith('/graph')) return 'graph';
  if (path.startsWith('/ontology')) return 'ontology';
  if (path.startsWith('/fuseki')) return 'fuseki';
  return '';
}

function renderPage(title: string, body: string, page?: PageChromeInput) {
  const active = activeNavKey(page?.path);
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${escapeHtml(title)} · Signet</title>
    <link rel="stylesheet" href="/assets/app.css" />
    <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Ccircle cx='8' cy='8' r='7' fill='%237c3aed'/%3E%3Cpath d='M5.2 8.4l1.9 1.9 3.7-4.1' stroke='white' stroke-width='1.6' fill='none' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E" />
  </head>
  <body>
    <a class="skip-link" href="#content">Skip to content</a>
    <header class="app-header">
      <div class="container app-header-inner">
        <a class="brand" href="/">
          <span class="brand-logo" aria-hidden="true">${SEAL_SVG}</span>
          <span class="brand-name">Signet</span>
        </a>
        <nav class="app-nav" aria-label="Primary">
          ${navItem('/', 'Home', active, 'home')}
          ${navItem('/agents', 'Agents', active, 'agents')}
          ${navItem('/skills', 'Skills', active, 'skills')}
          ${navItem('/reviews', 'Reviews', active, 'reviews')}
          ${navItem('/recertification', 'Recertification', active, 'recertification')}
          ${navItem('/revalidation', 'Revalidation', active, 'revalidation')}
          ${navItem('/attention', 'Attention', active, 'attention')}
          ${navItem('/trust-roots', 'Trust roots', active, 'trust-roots')}
          ${navItem('/public-keys', 'Public keys', active, 'public-keys')}
          ${navItem('/packages', 'Packages', active, 'packages')}
          ${navItem('/attestations', 'Attestations', active, 'attestations')}
          ${navItem('/transparency', 'Transparency', active, 'transparency')}
          ${navItem('/tuf', 'TUF', active, 'tuf')}
          ${navItem('/advisories', 'Advisories', active, 'advisories')}
          ${navItem('/webhooks', 'Webhooks', active, 'webhooks')}
          ${navItem('/activity', 'Activity', active, 'activity')}
          ${navItem('/events', 'Events', active, 'events')}
          ${navItem('/governance-log', 'Governance log', active, 'governance-log')}
          ${navItem('/time-aware', 'Time-aware', active, 'time-aware')}
          ${navItem('/retention', 'Retention', active, 'retention')}
          ${navItem('/artifacts', 'Artifacts', active, 'artifacts')}
          ${navItem('/artifact-retention', 'Artifact WORM', active, 'artifact-retention')}
          ${navItem('/usage', 'Usage', active, 'usage')}
          ${navItem('/policy-playground', 'Playground', active, 'policy-playground')}
          ${navItem('/graph', 'Graph', active, 'graph')}
          ${navItem('/ontology-projects', 'Ontology', active, 'ontology')}
          ${navItem('/de-facto-terms', 'De facto', active, 'de-facto-terms')}
          ${navItem('/fuseki-queries', 'Fuseki', active, 'fuseki')}
        </nav>
        <div class="app-header-right">
          ${page?.session?.principalLabel ? `<p title="${escapeHtml(page.session.principalLabel)}">${escapeHtml(page.session.principalLabel)}</p>` : ''}
          ${
            page?.session?.authenticated
              ? `<form method="post" action="/session/logout">${csrfHiddenField(page)}<input type="hidden" name="return_to" value="${escapeHtml(page.session.returnTo)}" /><button type="submit" class="secondary">Sign out</button></form>`
              : '<a role="button" class="secondary" href="/login">Sign in</a>'
          }
        </div>
      </div>
    </header>
    <main class="container page" id="content">
      <h1 class="page-title">${escapeHtml(title)}</h1>
      ${page ? renderBanner(page.session) : ''}
      ${body}
    </main>
    <footer class="container app-footer">
      <div class="footer-inner">
        <small>Signet registry · internal beta</small>
        <small class="muted">Sealed · logged · verifiable</small>
      </div>
    </footer>
    <script>${SHARED_PAGE_SCRIPT}</script>
  </body>
</html>`;
}

function renderStateBadge(state: string | undefined) {
  if (!state) return '';
  const key = String(state).toLowerCase().replace(/[^a-z_]/g, '');
  const label = key === 'none' ? 'no active version' : String(state);
  return `<span class="state-badge ${escapeHtml(key)}">${escapeHtml(label)}</span>`;
}

// Compact trust-rank indicator: the score with the components (tier,
// lifecycle status, recency) exposed in the tooltip — never a black box.
function renderTrustCell(trust: TrustScore | undefined) {
  if (!trust) {
    return '<span class="muted">—</span>';
  }
  const parts = [`tier ${trust.tier_weight} (${trust.lifecycle_status})`];
  if (trust.recency_days !== null) {
    parts.push(`${trust.recency_days}d since certification/publication`);
  } else {
    parts.push('no certification/publication timestamp');
  }
  if (trust.usage_loads !== null) {
    parts.push(`${trust.usage_loads} recorded load${trust.usage_loads === 1 ? '' : 's'}`);
  }
  parts.push(`score ${trust.score}`);
  return `<span class="chip" title="${escapeHtml(parts.join(' · '))}">${escapeHtml(trust.score.toFixed(1))}</span>`;
}

// Staleness signal (build plan 2.1). Renders nothing when the version has no
// verification timestamp — "never verified" is not the same as "stale".
function renderFreshnessChip(freshness: Freshness | undefined): string {
  if (!freshness) return '';
  const label = freshness.certification_expired
    ? `expired · ${freshness.age_days}d`
    : freshness.freshness === 'stale'
      ? `stale · ${freshness.age_days}d`
      : freshness.freshness === 'aging'
        ? `aging · ${freshness.age_days}d`
        : `verified ${freshness.age_days}d ago`;
  const parts = [
    `freshness: ${freshness.freshness}`,
    `verified ${freshness.age_days}d ago (${freshness.verification_basis})`,
  ];
  if (freshness.certification_expires_at) {
    parts.push(
      freshness.certification_expired
        ? `certification expired ${Math.abs(freshness.expires_in_days ?? 0)}d ago`
        : `certification expires in ${freshness.expires_in_days}d`,
    );
  }
  if (freshness.reasons.length > 0) {
    parts.push(`reasons: ${freshness.reasons.join(',')}`);
  }
  return `<span class="chip freshness-chip freshness-${freshness.freshness}" title="${escapeHtml(parts.join(' · '))}">${escapeHtml(label)}</span>`;
}

// Aggregate usage chip (build plan 3.1). Counts only — never identities.
function renderUsageChip(usage: RegistryUsageSignal | null | undefined): string {
  if (!usage || usage.load_count <= 0) return '';
  const parts = [`${usage.load_count} recorded loads (aggregate, no identities)`];
  if (usage.last_loaded_at) parts.push(`last loaded ${usage.last_loaded_at}`);
  if (usage.verify_failure_count > 0) parts.push(`${usage.verify_failure_count} verify failure(s)`);
  return `<span class="chip" title="${escapeHtml(parts.join(' · '))}">loaded ${usage.load_count}×</span>`;
}

function renderUsageFeedbackPanel(summary: UsageFeedbackSummary | undefined): string {
  if (!summary || summary.report_count === 0) return '';
  const outcome = summary.outcomes;
  const postureClass = summary.recertification.posture === 'review_recommended' ? 'freshness-aging' : '';
  return `
    <section class="panel feedback-panel" aria-label="Consumer usage feedback">
      <h2>Consumer usage feedback <span class="chip">advisory</span> <span class="chip">${summary.window_days}d</span></h2>
      <p>${summary.report_count} report(s) from ${summary.distinct_reporters} distinct reporter(s) · ${summary.invocations} invocation(s) · ${summary.adverse_report_count} adverse report(s).
        ${summary.last_adverse_at ? `Last adverse report ${escapeHtml(summary.last_adverse_at)}.` : ''}</p>
      <div class="detail-chips">
        <span class="chip">success ${outcome.success}</span>
        <span class="chip">partial ${outcome.partial}</span>
        <span class="chip freshness-${outcome.failure > 0 ? 'stale' : 'fresh'}">failure ${outcome.failure}</span>
        <span class="chip">blocked ${outcome.blocked}</span>
        <span class="chip ${postureClass}" title="${escapeHtml(summary.recertification.reasons.join(', '))}">${escapeHtml(summary.recertification.posture.replaceAll('_', ' '))}</span>
      </div>
      ${
        summary.environments.length > 0
          ? `<p class="muted">Environments (privacy-suppressed below 3 distinct reporters): ${summary.environments
              .map((entry) => `${escapeHtml(entry.environment)} ${entry.report_count} reports / ${entry.distinct_reporters} reporters`).join(' · ')}</p>`
          : ''
      }
      <p class="muted">Advisory evidence only — it does not change trust ranking, freshness, lifecycle state, publication gates, or verification verdicts. Actor identities are never returned.</p>
    </section>`;
}

function stringArrayProperty(properties: Record<string, unknown>, key: string): string[] {
  const value = properties[key];
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === 'string') : [];
}

// Tags are the curation primitive; chips link into the tag-filtered list.
function renderTagCell(tags: string[] | undefined, basePath: string) {
  if (!tags || tags.length === 0) {
    return '<span class="muted">—</span>';
  }
  const visible = tags
    .slice(0, 2)
    .map((tag) => `<a class="chip" href="${basePath}?tag=${encodeURIComponent(tag)}">${escapeHtml(tag)}</a>`);
  const overflow = tags.length > 2 ? ` <span class="muted">+${tags.length - 2}</span>` : '';
  return `${visible.join(' ')}${overflow}`;
}

function renderTagChips(tags: string[], basePath: string, label = 'tags'): string {
  if (tags.length === 0) return '';
  return `<div class="detail-chips"><span class="muted">${escapeHtml(label)}:</span> ${tags
    .map((tag) => `<span class="chip"><a href="${basePath}?tag=${encodeURIComponent(tag)}">${escapeHtml(tag)}</a></span>`)
    .join(' ')}</div>`;
}

function renderTagFilter(tagFilter: string | undefined, basePath: string): string {
  if (!tagFilter) return '';
  return `<p class="detail-chips"><span class="muted">filtered by tag:</span> <span class="chip">${escapeHtml(tagFilter)}</span> <a href="${basePath}">clear</a></p>`;
}

function renderSearchForm(input: {
  action: string;
  query: string;
  mode: 'keyword' | 'semantic';
  placeholder: string;
}) {
  return `
    <form class="search-form" method="get" action="${input.action}">
      <input type="search" name="q" value="${escapeHtml(input.query)}" placeholder="${escapeHtml(input.placeholder)}" aria-label="Search query" />
      <select name="mode" aria-label="Search mode">
        <option value="semantic"${input.mode === 'semantic' ? ' selected' : ''}>Semantic</option>
        <option value="keyword"${input.mode === 'keyword' ? ' selected' : ''}>Keyword</option>
      </select>
      <button type="submit">Search</button>
    </form>
  `;
}

function renderSearchStatus(search: SearchContext | undefined) {
  if (!search) return '';
  if (search.error) {
    return renderError(search.error);
  }
  const count = search.resultCount ?? 0;
  const modeLabel = search.mode === 'semantic' ? 'semantic' : 'keyword';
  return `<p class="muted">${escapeHtml(String(count))} ${modeLabel} match${count === 1 ? '' : 'es'} for “${escapeHtml(search.query)}”${
    search.mode === 'semantic' ? ' · relevance-ordered, trust score as tie-breaker' : ' · trust-ordered'
  }.</p>`;
}

// Match indicator for search results: matched concept claims plus the mode
// and score with terms in the tooltip.
function renderMatchCell(match: SearchMatch | undefined) {
  if (!match) {
    return '<span class="muted">—</span>';
  }
  const title = [
    `score ${match.score}`,
    match.base_score !== undefined ? `base score ${match.base_score}` : '',
    match.expansion_score !== undefined ? `ontology expansion +${match.expansion_score}` : '',
    match.phrase_match ? 'phrase match' : '',
    match.matched_terms.length > 0 ? `terms: ${match.matched_terms.join(', ')}` : '',
  ]
    .filter(Boolean)
    .join(' · ');
  const claimChips = match.matched_claims
    .slice(0, 2)
    .map((claim) => `<span class="chip">${escapeHtml(claim)}</span> `)
    .join('');
  const expansionChips = (match.ontology_expansion?.matches ?? [])
    .slice(0, 2)
    .map(
      (match) =>
        `<span class="chip freshness-aging" title="${escapeHtml(
          `${match.matched_surface}: ${match.matched_text} · ${match.path.join(' → ')}${match.relation === 'claim_is_superclass_of_query' ? ' (broader)' : ''}`,
        )}">ontology: ${escapeHtml(match.query_concept_id)} → ${escapeHtml(match.claim_id)}</span> `,
    )
    .join('');
  return `${claimChips}${expansionChips}<span class="chip" title="${escapeHtml(title)}">${escapeHtml(match.mode)} ${escapeHtml(String(match.score))}</span>`;
}

function renderTable(headers: string[], rows: string[][], emptyAction = '', tableId = '') {
  if (rows.length === 0) {
    return `<div class="empty"><p>No entries found.</p>${emptyAction}</div>`;
  }
  const idAttr = tableId ? ` id="${tableId}"` : '';
  return `
    <div class="table-scroll">
      <table class="striped"${idAttr}>
        <thead>
          <tr>${headers.map((header) => `<th>${escapeHtml(header)}</th>`).join('')}</tr>
        </thead>
        <tbody>
          ${rows
            .map((row) => `<tr>${row.map((cell) => `<td>${cell}</td>`).join('')}</tr>`)
            .join('')}
        </tbody>
      </table>
    </div>
  `;
}

function renderPropertiesTable(properties: Record<string, unknown>) {
  const rows = Object.entries(properties)
    .map(([key, value]) => {
      const text = stringifyValue(value);
      const mono = typeof value !== 'string' || isMonoValue(text);
      return `
        <div class="kv-row">
          <span class="kv-key">${escapeHtml(key)}</span>
          <div class="kv-value${mono ? ' mono' : ''}">${escapeHtml(text)}${copyButton(text)}</div>
        </div>
      `;
    })
    .join('');
  if (!rows) {
    return '<div class="empty"><p>No properties.</p></div>';
  }
  return `<div class="kv">${rows}</div>`;
}

function renderArtifactsTable(artifacts: Array<{ artifact_urn: string; sha256?: string }>) {
  return renderTable(
    ['Artifact URN', 'SHA256', 'Inspect'],
    artifacts.map((artifact) => [
      `<code>${escapeHtml(artifact.artifact_urn)}</code> ${copyButton(artifact.artifact_urn)}`,
      artifact.sha256
        ? `<code>${escapeHtml(artifact.sha256)}</code> ${copyButton(artifact.sha256)}`
        : '<span class="muted">—</span>',
      artifact.sha256
        ? `<a href="/artifacts?sha256=${escapeHtml(encodeQueryComponent(artifact.sha256))}">Inspect bytes</a>`
        : '<span class="muted">—</span>',
    ]),
  );
}

function renderGraphNodeDetail(node: GraphSubgraph['nodes'][number], depth: number) {
  const detailHref = graphEntityDetailHref(node);
  const rerootHref = `/graph?root_urn=${encodeURIComponent(node.urn)}&depth=${depth}`;
  return `
    <p><strong>Label:</strong> ${escapeHtml(node.label)}</p>
    <p><strong>Entity Type:</strong> ${escapeHtml(node.entity_type)}</p>
    <p><strong>URN:</strong> <code>${escapeHtml(node.urn)}</code> ${copyButton(node.urn)}</p>
    <p class="toolbar">
      <button type="button" data-expand-neighbors="${escapeHtml(node.urn)}">Expand neighbors</button>
      <a role="button" class="secondary" href="${escapeHtml(rerootHref)}">Re-root here</a>
      ${detailHref ? `<a role="button" class="secondary" href="${escapeHtml(detailHref)}">Open canonical detail page</a>` : ''}
    </p>
    <p class="muted" data-expand-status></p>
    ${renderPropertiesTable(node.properties)}
  `;
}

// Demo-pack provenance marker: seeded entities carry `signet-demo` in their
// source_path / commit_sha / git_tag properties. The explorer's "Demo pack
// only" filter uses this for the node classes a human browses (skills,
// agents, versions); structural nodes stay as context.
function isDemoPackNode(node: { properties: Record<string, unknown> }): boolean {
  return Object.values(node.properties ?? {}).some(
    (value) => typeof value === 'string' && value.includes('signet-demo'),
  );
}

function graphEntityDetailHref(node: {
  urn: string;
  entity_type: string;
  properties: Record<string, unknown>;
}) {
  if (node.entity_type === 'AGENT') {
    const agentKey = stringProperty(node.properties, 'agent_key');
    return agentKey ? `/agents/${encodeURIComponent(agentKey)}` : null;
  }
  if (node.entity_type === 'SKILL' || node.entity_type === 'SKILL_VERSION') {
    const skillKey = stringProperty(node.properties, 'skill_key');
    return skillKey ? `/skills/${encodeURIComponent(skillKey)}` : null;
  }
  return null;
}

function serializeJsonForScript(value: unknown) {
  return JSON.stringify(value)
    .replaceAll('<', '\\u003c')
    .replaceAll('>', '\\u003e')
    .replaceAll('&', '\\u0026')
    .replaceAll('\u2028', '\\u2028')
    .replaceAll('\u2029', '\\u2029');
}

function renderSkillVersionsList(input: {
  skillKey: string;
  versions: SkillVersionDetails[];
  defaults: SkillVersionOperationInput;
  gateHintsByVersion?: Record<number, PublicationGateHints>;
  page?: PageChromeInput;
}) {
  if (input.versions.length === 0) {
    return '<p>No versions found.</p>';
  }

  const ordered = [...input.versions].sort((left, right) => skillVersionNumber(right) - skillVersionNumber(left));
  return ordered
    .map((version) => {
      const versionNumber = skillVersionNumber(version);
      const availableActions = lifecycleActions(version);

      return `
        <section class="version-card${isVersionActive(version) ? ' is-active' : ''}">
          <div class="version-head">
            <h3>Version ${escapeHtml(String(versionNumber))}</h3>
            ${renderStateBadge(skillLifecycleStatus(version))}
            ${isVersionActive(version) ? '<span class="state-badge published">active</span>' : ''}
          </div>
          ${renderSkillVersionSummary(version)}
          ${
            versionNumber > 0
              ? `<p class="button-row"><a role="button" class="secondary" href="/attestations?entity_type=skill&entity_key=${escapeHtml(
                  encodeQueryComponent(input.skillKey),
                )}&version=${versionNumber}">Inspect attestations</a></p>`
              : ''
          }
          ${renderGateHintsPanel(input.gateHintsByVersion?.[versionNumber])}
          ${renderSkillVersionCard(version)}
          ${
            availableActions.length > 0
              ? renderLifecycleActionForm({
                  skillKey: input.skillKey,
                  versionNumber,
                  defaults: input.defaults,
                  actions: availableActions,
                  ...(input.page ? { page: input.page } : {}),
                })
              : '<p class="muted">No lifecycle actions available for this version.</p>'
          }
        </section>
      `;
    })
    .join('');
}

function renderSkillVersionCard(version: SkillVersionDetails) {
  return `
    <p class="detail-urn"><strong>Version URN:</strong> <code>${escapeHtml(version.skill_version.urn)}</code> ${copyButton(version.skill_version.urn)}</p>
    <details class="version-raw">
      <summary>Version metadata &amp; artifacts</summary>
      ${renderPropertiesTable(version.skill_version.properties)}
      <h3>Artifacts</h3>
      ${renderArtifactsTable(version.artifacts)}
      <h3>Upstream Versions</h3>
      ${renderTable(
        ['Skill Version URN'],
        version.upstream_versions.map((upstream) => [`<code>${escapeHtml(upstream.skill_version_urn)}</code>`]),
      )}
    </details>
  `;
}

function renderSkillVersionSummary(version: SkillVersionDetails) {
  const tags = [
    `status:${skillLifecycleStatus(version)}`,
    `active:${isVersionActive(version) ? 'yes' : 'no'}`,
    `certified:${isVersionCertified(version) ? 'yes' : 'no'}`,
    `artifacts:${version.artifacts.length}`,
    `upstream:${version.upstream_versions.length}`,
  ];

  const certifiedBy = stringProperty(version.skill_version.properties, 'certified_by');
  const certifiedAt = stringProperty(version.skill_version.properties, 'certified_at');
  if (certifiedBy) tags.push(`certified_by:${certifiedBy}`);
  if (certifiedAt) tags.push(`certified_at:${certifiedAt}`);
  const certScope = stringProperty(version.skill_version.properties, 'certification_scope');
  const certEnvironment = stringProperty(version.skill_version.properties, 'certification_environment');
  const certTrustTier = stringProperty(version.skill_version.properties, 'certification_trust_tier');
  if (certScope) tags.push(`certification_scope:${certScope}`);
  if (certEnvironment) tags.push(`certification_environment:${certEnvironment}`);
  if (certTrustTier) tags.push(`certification_trust_tier:${certTrustTier}`);
  const certSystems = version.skill_version.properties['certification_systems'];
  if (Array.isArray(certSystems) && certSystems.length > 0) {
    tags.push(`certification_systems:${certSystems.filter((entry) => typeof entry === 'string').join(', ')}`);
  }

  const freshness = version.freshness ? `<li>${renderFreshnessChip(version.freshness)}</li>` : '';
  return `<ul class="summary-list">${tags.map((tag) => `<li>${escapeHtml(tag)}</li>`).join('')}${freshness}</ul>`;
}

function renderLifecycleActionForm(input: {
  skillKey: string;
  versionNumber: number;
  defaults: SkillVersionOperationInput;
  actions: Array<'validate' | 'revalidate' | 'publish' | 'promote' | 'deprecate' | 'certify' | 'recertify'>;
  page?: PageChromeInput;
}) {
  const expiryField = input.actions.includes('recertify')
    ? renderTextInput('certification_expires_at', 'New certification expiry (optional)', '', 'date')
    : '';
  const scopeFields =
    input.actions.includes('certify') || input.actions.includes('recertify')
      ? `
        ${renderTextInput('certification_scope', 'Certification scope (optional)', '', 'text')}
        ${renderTextInput('certification_environment', 'Environment verified (optional)', '', 'text')}
        ${renderTextInput('certification_trust_tier', 'Trust tier (optional)', '', 'text')}
        ${renderTextArea('certification_systems', 'Supported connectors / systems (optional, one per line)', '')}
      `
      : '';
  return `
    <form class="lifecycle-form" method="post" action="/skills/${encodeURIComponent(input.skillKey)}/versions/${input.versionNumber}/${input.actions[0]}">
      ${csrfHiddenField(input.page)}
      <div class="form-inline">
        ${renderTextInput('author', 'Author', input.defaults.author ?? '', 'text', true)}
        ${renderTextArea('note', 'Note', input.defaults.note ?? '')}
        ${expiryField}
        ${scopeFields}
      </div>
      <div class="button-row">
        ${input.actions
          .map(
            (action) =>
              `<button type="submit" formaction="/skills/${encodeURIComponent(input.skillKey)}/versions/${input.versionNumber}/${action}">${escapeHtml(
                lifecycleActionLabel(action),
              )}</button>`,
          )
          .join('')}
      </div>
    </form>
  `;
}

function renderBanner(input: PageChromeInput['session']) {
  const flash = renderFlash(input.flash);
  const error = renderError(input.error);
  if (!flash && !error) return '';
  return `<section class="panel">${flash}${error}</section>`;
}

export function renderLoginPage(input: {
  page?: PageChromeInput;
  accessIdentity?: { email?: string; reason?: string };
}) {
  const session = input.page?.session;
  return renderPage(
    'Sign in',
    `
      <div class="auth-shell">
        <div class="auth-card">
          <span class="auth-logo" aria-hidden="true">${SEAL_SVG}</span>
          ${session ? renderUnauthenticatedSessionPanel(session, input.accessIdentity) : '<p>Sign in is not configured.</p>'}
        </div>
      </div>
    `,
    input.page,
  );
}

function renderUnauthenticatedSessionPanel(
  input: PageChromeInput['session'],
  accessIdentity?: { email?: string; reason?: string },
) {
  if (input.authMode === 'access') {
    const email = accessIdentity?.email;
    if (email) {
      return `
      <h2>Sign in to Signet</h2>
      <p class="auth-hint">Cloudflare Access verified your Google identity at the edge. Continue to open an operator session as <strong>${escapeHtml(email)}</strong>.</p>
      <form method="post" action="/session/login">
        <input type="hidden" name="return_to" value="${escapeHtml(input.returnTo)}" />
        <button type="submit">Continue as ${escapeHtml(email)}</button>
      </form>
    `;
    }
    return `
      <h2>Sign in to Signet</h2>
      <p class="auth-hint">Cloudflare Access did not provide a verifiable identity${accessIdentity?.reason ? ` (${escapeHtml(accessIdentity.reason)})` : ''}. Sign in through Cloudflare Access and reload this page.</p>
    `;
  }

  if (input.authMode === 'api_key') {
    return `
      <h2>Sign in to Signet</h2>
      <p class="auth-hint">Local API-key mode is enabled. Sign in with a bearer token minted by <code>service/api</code>. The webapp stores it server-side behind an HttpOnly cookie.</p>
      <form method="post" action="/session/login">
        <input type="hidden" name="return_to" value="${escapeHtml(input.returnTo)}" />
        ${renderTextInput('api_token', 'API bearer token', '', 'password', true)}
        <button type="submit">Start session</button>
      </form>
    `;
  }

  if (input.oktaMode === 'mock') {
    return `
      <h2>Sign in to Signet</h2>
      <p class="auth-hint">Mock Okta mode is enabled. Start a simulated internal-user session over the same <code>service/api</code> auth boundary.</p>
      <form method="post" action="/session/login">
        <input type="hidden" name="return_to" value="${escapeHtml(input.returnTo)}" />
        <button type="submit">Start mock Okta session</button>
      </form>
    `;
  }

  return `
    <h2>Sign in to Signet</h2>
    <p class="auth-hint">Use the internal Okta login path to acquire a browser session aligned to the <code>service/api</code> access-token flow.</p>
    <form method="post" action="/session/login">
      <input type="hidden" name="return_to" value="${escapeHtml(input.returnTo)}" />
      <button type="submit">Sign in with Okta</button>
    </form>
  `;
}

function skillVersionNumber(version: SkillVersionDetails) {
  const raw = version.skill_version.properties.version ?? version.skill_version.properties.version_number;
  if (typeof raw === 'number') return raw;
  if (typeof raw === 'string') {
    const parsed = Number(raw);
    return Number.isFinite(parsed) ? parsed : 0;
  }
  return 0;
}

function skillLifecycleStatus(version: SkillVersionDetails) {
  const raw = version.skill_version.properties.lifecycle_status ?? version.skill_version.properties.lifecycle_state;
  return typeof raw === 'string' && raw.length > 0 ? raw : 'unknown';
}

function isVersionActive(version: SkillVersionDetails) {
  return version.skill_version.properties.active === true;
}

function isVersionCertified(version: SkillVersionDetails) {
  return version.skill_version.properties.certified === true;
}

function lifecycleActions(
  version: SkillVersionDetails,
): Array<'validate' | 'revalidate' | 'publish' | 'promote' | 'deprecate' | 'certify' | 'recertify'> {
  const status = skillLifecycleStatus(version);
  const active = isVersionActive(version);
  const certified = isVersionCertified(version);

  if (status === 'draft') return ['validate'];
  if (status === 'validated') return ['publish'];
  if (status === 'published') {
    const actions: Array<'validate' | 'revalidate' | 'publish' | 'promote' | 'deprecate' | 'certify' | 'recertify'> = [];
    if (!active) actions.push('promote');
    actions.push('deprecate');
    if (!certified) actions.push('certify');
    actions.push('revalidate');
    return actions;
  }
  if (status === 'certified') return ['revalidate', 'recertify'];

  return [];
}

function lifecycleActionLabel(
  action: 'validate' | 'revalidate' | 'publish' | 'promote' | 'deprecate' | 'certify' | 'recertify',
) {
  switch (action) {
    case 'validate':
      return 'Validate';
    case 'revalidate':
      return 'Revalidate';
    case 'publish':
      return 'Publish';
    case 'promote':
      return 'Promote';
    case 'deprecate':
      return 'Deprecate';
    case 'certify':
      return 'Certify';
    case 'recertify':
      return 'Recertify';
  }
}

function stringProperty(properties: Record<string, unknown>, key: string) {
  const value = properties[key];
  return typeof value === 'string' ? value : '';
}

function renderTextInput(
  name: string,
  label: string,
  value: string,
  type = 'text',
  required = false,
) {
  return `
    <label for="${escapeHtml(name)}">${escapeHtml(label)}</label>
    <input id="${escapeHtml(name)}" name="${escapeHtml(name)}" type="${escapeHtml(type)}" value="${escapeHtml(value)}" ${
      required ? 'required' : ''
    } />
  `;
}

function renderTextArea(name: string, label: string, value: string, required = false) {
  return `
    <label for="${escapeHtml(name)}">${escapeHtml(label)}</label>
    <textarea id="${escapeHtml(name)}" name="${escapeHtml(name)}" ${required ? 'required' : ''}>${escapeHtml(value)}</textarea>
  `;
}

function renderFlash(message?: string) {
  return message ? `<p class="flash">${escapeHtml(message)}</p>` : '';
}

function renderError(message?: string) {
  return message ? `<p class="error">${escapeHtml(message)}</p>` : '';
}

function stringifyValue(value: unknown) {
  if (typeof value === 'string') return value;
  const serialized = JSON.stringify(value);
  return serialized ?? '';
}

function escapeHtml(value: string) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function encodeQueryComponent(value: string) {
  const wellFormed = Array.from(value)
    .map((char) => {
      const codePoint = char.codePointAt(0) ?? 0;
      return codePoint >= 0xd800 && codePoint <= 0xdfff ? '\uFFFD' : char;
    })
    .join('');
  return encodeURIComponent(wellFormed);
}
