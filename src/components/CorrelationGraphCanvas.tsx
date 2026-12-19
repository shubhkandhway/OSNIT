import cytoscape, { type Core, type ElementDefinition } from 'cytoscape';
import {
  Download,
  Expand,
  FileImage,
  Maximize2,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import React, {
  forwardRef,
  useEffect,
  useImperativeHandle,
  useMemo,
  useRef,
  useState,
} from 'react';
import type { CorrelationEdge, CorrelationNode, CorrelationNodeType } from '../types/osint';

export type GraphLayoutMode = 'cose' | 'concentric' | 'breadthfirst' | 'grid';

export interface CorrelationGraphHandle {
  capturePngDataUrl: () => string | null;
  downloadPng: () => void;
  downloadSvg: () => void;
  fitView: () => void;
}

interface CorrelationGraphCanvasProps {
  nodes: CorrelationNode[];
  edges: CorrelationEdge[];
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  searchQuery: string;
  onSelectNode: (node: CorrelationNode | null) => void;
  onSelectEdge: (edge: CorrelationEdge | null) => void;
  onExpandNode?: (node: CorrelationNode) => void;
}

export const NODE_STYLE_MAP: Record<
  CorrelationNodeType,
  { color: string; bg: string; shape: string; label: string }
> = {
  identity: { color: '#C084FC', bg: '#2E1065', shape: 'diamond', label: 'Public Identity' },
  username: { color: '#22D3EE', bg: '#083344', shape: 'round-rectangle', label: 'Username' },
  email: { color: '#FBBF24', bg: '#451A03', shape: 'hexagon', label: 'Email' },
  domain: { color: '#60A5FA', bg: '#0F2557', shape: 'ellipse', label: 'Domain' },
  ip: { color: '#34D399', bg: '#064E3B', shape: 'octagon', label: 'IP Address' },
  url: { color: '#818CF8', bg: '#1E1B4B', shape: 'round-tag', label: 'URL' },
  social_profile: { color: '#F472B6', bg: '#500724', shape: 'round-rectangle', label: 'Social Profile' },
  organisation: { color: '#38BDF8', bg: '#0C4A6E', shape: 'barrel', label: 'Organisation' },
  infrastructure: { color: '#94A3B8', bg: '#1E293B', shape: 'cut-rectangle', label: 'DNS / TLS Infra' },
};

function makeIconSvgDataUri(type: CorrelationNodeType, stroke: string): string {
  const paths: Record<CorrelationNodeType, string> = {
    identity: '<circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-6 8-6s8 2 8 6"/>',
    username: '<circle cx="12" cy="12" r="4"/><path d="M16 12v1.5a2.5 2.5 0 0 0 5 0V12a9 9 0 1 0-4 7.5"/>',
    email: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
    domain: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
    ip: '<rect x="4" y="4" width="16" height="16" rx="2"/><circle cx="9" cy="9" r="1.2"/><circle cx="15" cy="9" r="1.2"/><circle cx="9" cy="15" r="1.2"/><circle cx="15" cy="15" r="1.2"/>',
    url: '<path d="M10 13a5 5 0 0 0 7.5.5l2-2a5 5 0 0 0-7-7l-1.5 1.5"/><path d="M14 11a5 5 0 0 0-7.5-.5l-2 2a5 5 0 0 0 7 7l1.5-1.5"/>',
    social_profile: '<rect x="3" y="4" width="18" height="16" rx="3"/><circle cx="9" cy="10" r="2"/><path d="M6 16c0-1.8 1.5-2.5 3-2.5s3 .7 3 2.5M14 9h4M14 13h4"/>',
    organisation: '<path d="M3 21h18M5 21V7l7-4 7 4v14M9 10h2M13 10h2M9 14h2M13 14h2"/>',
    infrastructure: '<rect x="4" y="4" width="16" height="6" rx="1"/><rect x="4" y="14" width="16" height="6" rx="1"/><circle cx="8" cy="7" r="1"/><circle cx="8" cy="17" r="1"/>',
  };
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="${stroke}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${paths[type]}</svg>`;
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
}

function runLayout(cy: Core, mode: GraphLayoutMode) {
  const optionsMap: Record<GraphLayoutMode, cytoscape.LayoutOptions> = {
    cose: {
      name: 'cose',
      animate: true,
      animationDuration: 350,
      fit: true,
      padding: 40,
      nodeRepulsion: () => 9500,
      idealEdgeLength: () => 135,
      edgeElasticity: () => 120,
    } as cytoscape.LayoutOptions,
    concentric: {
      name: 'concentric',
      animate: true,
      animationDuration: 300,
      fit: true,
      padding: 40,
      minNodeSpacing: 45,
      concentric: (node) => node.degree(false) + (node.data('confirmed') ? 2 : 0),
      levelWidth: () => 2,
    } as cytoscape.LayoutOptions,
    breadthfirst: {
      name: 'breadthfirst',
      animate: true,
      animationDuration: 300,
      fit: true,
      padding: 40,
      directed: true,
      spacingFactor: 1.35,
    } as cytoscape.LayoutOptions,
    grid: {
      name: 'grid',
      animate: true,
      animationDuration: 250,
      fit: true,
      padding: 40,
    },
  };
  cy.layout(optionsMap[mode]).run();
}

function escapeXml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export const CorrelationGraphCanvas = forwardRef<CorrelationGraphHandle, CorrelationGraphCanvasProps>(
  function CorrelationGraphCanvas(
    {
      nodes,
      edges,
      selectedNodeId,
      selectedEdgeId,
      searchQuery,
      onSelectNode,
      onSelectEdge,
      onExpandNode,
    },
    ref
  ) {
    const containerRef = useRef<HTMLDivElement | null>(null);
    const cyRef = useRef<Core | null>(null);
    const [layoutMode, setLayoutMode] = useState<GraphLayoutMode>('cose');

    const nodeLookup = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
    const edgeLookup = useMemo(() => new Map(edges.map((e) => [e.id, e])), [edges]);

    const nodeLookupRef = useRef(nodeLookup);
    const edgeLookupRef = useRef(edgeLookup);
    nodeLookupRef.current = nodeLookup;
    edgeLookupRef.current = edgeLookup;

    const callbacksRef = useRef({ onSelectNode, onSelectEdge, onExpandNode });
    callbacksRef.current = { onSelectNode, onSelectEdge, onExpandNode };

    const capturePngDataUrl = (): string | null => {
      const cy = cyRef.current;
      if (!cy || cy.nodes().length === 0) return null;
      try {
        return cy.png({ output: 'base64uri', full: true, scale: 2, bg: '#060913' });
      } catch {
        return null;
      }
    };

    const downloadPng = () => {
      const dataUrl = capturePngDataUrl();
      if (!dataUrl) return;
      const a = document.createElement('a');
      a.href = dataUrl;
      a.download = `osintx-correlation-graph-${Date.now()}.png`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
    };

    const downloadSvg = () => {
      const cy = cyRef.current;
      if (!cy || cy.nodes().length === 0) return;

      const bb = cy.elements().boundingBox({});
      const pad = 70;
      const minX = bb.x1 - pad;
      const minY = bb.y1 - pad;
      const width = Math.max(600, Math.round(bb.w + pad * 2));
      const height = Math.max(400, Math.round(bb.h + pad * 2));

      const edgeSvgParts: string[] = [];
      cy.edges().forEach((edgeEl) => {
        const srcPos = edgeEl.source().position();
        const tgtPos = edgeEl.target().position();
        const status = edgeEl.data('verificationStatus') as string;
        const label = String(edgeEl.data('displayLabel') || '');
        const stroke =
          status === 'verified' ? '#60A5FA' : status === 'corroborated' ? '#C084FC' : '#F59E0B';
        const dash = status === 'unconfirmed' ? ' stroke-dasharray="6,4"' : '';
        const mx = (srcPos.x + tgtPos.x) / 2;
        const my = (srcPos.y + tgtPos.y) / 2;
        edgeSvgParts.push(
          `<line x1="${srcPos.x.toFixed(1)}" y1="${srcPos.y.toFixed(1)}" x2="${tgtPos.x.toFixed(1)}" y2="${tgtPos.y.toFixed(1)}" stroke="${stroke}" stroke-width="1.8"${dash} opacity="0.85" />`,
          `<text x="${mx.toFixed(1)}" y="${(my - 4).toFixed(1)}" fill="#CBD5E1" font-family="monospace" font-size="9" text-anchor="middle">${escapeXml(label)}</text>`
        );
      });

      const nodeSvgParts: string[] = [];
      cy.nodes().forEach((nodeEl) => {
        const pos = nodeEl.position();
        const type = nodeEl.data('nodeType') as CorrelationNodeType;
        const style = NODE_STYLE_MAP[type] || NODE_STYLE_MAP.infrastructure;
        const shortLabel = String(nodeEl.data('shortLabel') || '');
        const confirmed = Boolean(nodeEl.data('confirmed'));
        const dash = confirmed ? '' : ' stroke-dasharray="4,3"';
        nodeSvgParts.push(
          `<circle cx="${pos.x.toFixed(1)}" cy="${pos.y.toFixed(1)}" r="20" fill="${style.bg}" stroke="${style.color}" stroke-width="2.4"${dash} />`,
          `<text x="${pos.x.toFixed(1)}" y="${(pos.y + 34).toFixed(1)}" fill="#F1F5F9" font-family="sans-serif" font-size="11" font-weight="600" text-anchor="middle">${escapeXml(shortLabel)}</text>`
        );
      });

      const svgContent = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="${minX.toFixed(1)} ${minY.toFixed(1)} ${width} ${height}" width="${width}" height="${height}">
  <rect x="${minX.toFixed(1)}" y="${minY.toFixed(1)}" width="${width}" height="${height}" fill="#060913" />
  <g>${edgeSvgParts.join('\n  ')}</g>
  <g>${nodeSvgParts.join('\n  ')}</g>
</svg>`;

      const blob = new Blob([svgContent], { type: 'image/svg+xml;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `osintx-correlation-graph-${Date.now()}.svg`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    };

    useImperativeHandle(ref, () => ({
      capturePngDataUrl,
      downloadPng,
      downloadSvg,
      fitView: () => {
        cyRef.current?.fit(undefined, 40);
      },
    }));

    // Build Cytoscape instance once on mount
    useEffect(() => {
      if (!containerRef.current) return;

      const cy = cytoscape({
        container: containerRef.current,
        elements: [],
        minZoom: 0.25,
        maxZoom: 3,
        wheelSensitivity: 0.25,
        style: [
          {
            selector: 'node',
            style: {
              'background-color': 'data(bg)',
              'border-color': 'data(color)',
              'border-width': 2.5,
              'border-style': 'data(borderStyle)' as 'solid' | 'dashed',
              shape: 'data(shape)' as 'ellipse',
              width: 44,
              height: 44,
              'background-image': 'data(icon)',
              'background-width': '58%',
              'background-height': '58%',
              label: 'data(shortLabel)',
              color: '#E2E8F0',
              'font-size': 11,
              'font-weight': 600,
              'text-valign': 'bottom',
              'text-margin-y': 6,
              'text-background-color': '#060913',
              'text-background-opacity': 0.85,
              'text-background-padding': '3px',
              'text-background-shape': 'roundrectangle',
              'text-max-width': '135px',
              'text-wrap': 'ellipsis',
            },
          },
          {
            selector: 'edge',
            style: {
              width: 2,
              'line-color': 'data(edgeColor)',
              'target-arrow-color': 'data(edgeColor)',
              'target-arrow-shape': 'triangle',
              'arrow-scale': 0.85,
              'curve-style': 'bezier',
              'line-style': 'data(lineStyle)' as 'solid' | 'dashed',
              label: 'data(displayLabel)',
              'font-size': 9.5,
              color: '#94A3B8',
              'text-rotation': 'autorotate',
              'text-background-color': '#060913',
              'text-background-opacity': 0.9,
              'text-background-padding': '2px',
              opacity: 0.88,
            },
          },
          {
            selector: 'node:selected, node.selected-focus',
            style: {
              'border-width': 4,
              'border-color': '#FFFFFF',
              width: 52,
              height: 52,
              'z-index': 99,
            },
          },
          {
            selector: 'edge:selected, edge.selected-focus',
            style: {
              width: 3.5,
              'line-color': '#FFFFFF',
              'target-arrow-color': '#FFFFFF',
              color: '#F8FAFC',
              opacity: 1,
              'z-index': 99,
            },
          },
          {
            selector: '.search-match',
            style: {
              'border-width': 4,
              'border-color': '#FACC15',
            },
          },
          {
            selector: '.dimmed',
            style: {
              opacity: 0.16,
            },
          },
        ],
      });

      cy.on('tap', 'node', (evt) => {
        const id = evt.target.id();
        const found = nodeLookupRef.current.get(id) || null;
        callbacksRef.current.onSelectEdge(null);
        callbacksRef.current.onSelectNode(found);
      });

      cy.on('dbltap', 'node', (evt) => {
        const id = evt.target.id();
        const found = nodeLookupRef.current.get(id);
        if (found && found.expandable && callbacksRef.current.onExpandNode) {
          callbacksRef.current.onExpandNode(found);
        }
      });

      cy.on('tap', 'edge', (evt) => {
        const id = evt.target.id();
        const found = edgeLookupRef.current.get(id) || null;
        callbacksRef.current.onSelectNode(null);
        callbacksRef.current.onSelectEdge(found);
      });

      cy.on('tap', (evt) => {
        if (evt.target === cy) {
          callbacksRef.current.onSelectNode(null);
          callbacksRef.current.onSelectEdge(null);
        }
      });

      cyRef.current = cy;
      return () => {
        cy.destroy();
        cyRef.current = null;
      };
    }, []);

    // Update elements whenever filtered nodes/edges or layoutMode change
    useEffect(() => {
      const cy = cyRef.current;
      if (!cy) return;

      const elements: ElementDefinition[] = [
        ...nodes.map((n) => {
          const st = NODE_STYLE_MAP[n.type] || NODE_STYLE_MAP.infrastructure;
          const shortLabel = n.label.length > 26 ? `${n.label.slice(0, 24)}...` : n.label;
          return {
            group: 'nodes' as const,
            data: {
              id: n.id,
              nodeType: n.type,
              shortLabel,
              fullLabel: n.label,
              bg: st.bg,
              color: n.riskLevel === 'high' || n.riskLevel === 'critical' ? '#F43F5E' : st.color,
              shape: st.shape,
              borderStyle: n.confirmed ? 'solid' : 'dashed',
              confirmed: n.confirmed,
              icon: makeIconSvgDataUri(n.type, st.color),
            },
          };
        }),
        ...edges.map((e) => {
          const edgeColor =
            e.verificationStatus === 'verified'
              ? '#60A5FA'
              : e.verificationStatus === 'corroborated'
              ? '#C084FC'
              : '#F59E0B';
          return {
            group: 'edges' as const,
            data: {
              id: e.id,
              source: e.source,
              target: e.target,
              verificationStatus: e.verificationStatus,
              edgeColor,
              lineStyle: e.verificationStatus === 'unconfirmed' ? 'dashed' : 'solid',
              displayLabel: `${e.label} (${e.confidenceScore}%)`,
            },
          };
        }),
      ];

      cy.batch(() => {
        cy.elements().remove();
        cy.add(elements);
      });

      if (elements.length > 0) {
        runLayout(cy, layoutMode);
      }
    }, [nodes, edges, layoutMode]);

    // Sync selection highlighting & search dimming
    useEffect(() => {
      const cy = cyRef.current;
      if (!cy) return;

      cy.elements().removeClass('dimmed selected-focus search-match');

      const trimmedSearch = searchQuery.trim().toLowerCase();
      if (trimmedSearch) {
        const matchedNodes = cy.nodes().filter((el) => {
          const lbl = String(el.data('fullLabel') || '').toLowerCase();
          const id = el.id().toLowerCase();
          return lbl.includes(trimmedSearch) || id.includes(trimmedSearch);
        });
        if (matchedNodes.length > 0) {
          matchedNodes.addClass('search-match');
          const hood = matchedNodes.closedNeighborhood();
          cy.elements().not(hood).addClass('dimmed');
          cy.animate({ fit: { eles: hood, padding: 60 }, duration: 250 });
        }
        return;
      }

      if (selectedNodeId) {
        const target = cy.getElementById(selectedNodeId);
        if (target.length > 0) {
          target.addClass('selected-focus');
          const hood = target.closedNeighborhood();
          cy.elements().not(hood).addClass('dimmed');
        }
      } else if (selectedEdgeId) {
        const targetEdge = cy.getElementById(selectedEdgeId);
        if (targetEdge.length > 0) {
          targetEdge.addClass('selected-focus');
          const connected = targetEdge.connectedNodes().union(targetEdge);
          cy.elements().not(connected).addClass('dimmed');
        }
      }
    }, [selectedNodeId, selectedEdgeId, searchQuery]);

    return (
      <div className="flex flex-col bg-[#060913] border border-[#1E2945] rounded-xl overflow-hidden">
        {/* Graph Controls Bar */}
        <div className="px-3.5 py-2.5 bg-[#0A0F1E] border-b border-[#1E2945] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 flex-wrap">
            {(['cose', 'concentric', 'breadthfirst', 'grid'] as GraphLayoutMode[]).map((mode) => (
              <button
                key={mode}
                type="button"
                onClick={() => {
                  setLayoutMode(mode);
                  if (cyRef.current) runLayout(cyRef.current, mode);
                }}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  layoutMode === mode
                    ? 'bg-blue-600/20 text-blue-300 border border-blue-500/40'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {mode === 'cose'
                  ? 'Force'
                  : mode === 'breadthfirst'
                  ? 'Hierarchy'
                  : mode.charAt(0).toUpperCase() + mode.slice(1)}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              title="Zoom In"
              onClick={() => {
                const cy = cyRef.current;
                if (!cy) return;
                cy.zoom({
                  level: cy.zoom() * 1.25,
                  renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
                });
              }}
              className="p-1.5 rounded-md border border-[#1E2945] hover:border-blue-500/50 text-slate-300 hover:text-white transition-colors"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              title="Zoom Out"
              onClick={() => {
                const cy = cyRef.current;
                if (!cy) return;
                cy.zoom({
                  level: cy.zoom() * 0.8,
                  renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 },
                });
              }}
              className="p-1.5 rounded-md border border-[#1E2945] hover:border-blue-500/50 text-slate-300 hover:text-white transition-colors"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              title="Fit Graph to Screen"
              onClick={() => cyRef.current?.fit(undefined, 40)}
              className="p-1.5 rounded-md border border-[#1E2945] hover:border-blue-500/50 text-slate-300 hover:text-white transition-colors"
            >
              <Maximize2 className="w-3.5 h-3.5" />
            </button>
            <span className="h-4 w-px bg-[#1E2945] mx-0.5" aria-hidden="true" />
            <button
              type="button"
              onClick={downloadPng}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md border border-[#1E2945] hover:border-blue-500/50 text-slate-300 hover:text-white transition-colors whitespace-nowrap"
            >
              <FileImage className="w-3.5 h-3.5" />
              PNG
            </button>
            <button
              type="button"
              onClick={downloadSvg}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md border border-[#1E2945] hover:border-blue-500/50 text-slate-300 hover:text-white transition-colors whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              SVG
            </button>
          </div>
        </div>

        {/* Interactive Cytoscape Viewport */}
        <div className="relative h-[540px] w-full">
          <div ref={containerRef} className="w-full h-full" />
          {nodes.length === 0 && (
            <div className="absolute inset-0 flex flex-col items-center justify-center text-center p-6 pointer-events-none">
              <Expand className="w-7 h-7 text-slate-600 mb-2" />
              <div className="text-sm font-medium text-slate-300">No graph nodes match active filters</div>
              <p className="text-xs text-slate-500 mt-1">Adjust entity filters or lower the confidence threshold.</p>
            </div>
          )}
        </div>

        {/* Compact Legend Strip */}
        <div className="px-3.5 py-2 bg-[#0A0F1E] border-t border-[#1E2945] flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-400">
          {Object.entries(NODE_STYLE_MAP).map(([key, cfg]) => (
            <span key={key} className="inline-flex items-center gap-1.5">
              <span
                className="w-2.5 h-2.5 rounded-sm inline-block"
                style={{ backgroundColor: cfg.color }}
                aria-hidden="true"
              />
              <span>{cfg.label}</span>
            </span>
          ))}
          <span className="text-slate-500 ml-auto font-mono">
            Solid = Verified / Corroborated · Dashed = Unconfirmed · Double-click node to expand
          </span>
        </div>
      </div>
    );
  }
);
