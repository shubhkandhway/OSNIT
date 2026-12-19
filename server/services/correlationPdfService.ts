import { jsPDF } from 'jspdf';
import type { CorrelationGraphResult } from '../../src/types/osint.ts';

function ensureSpace(doc: jsPDF, y: number, needed = 22): number {
  if (y + needed > 276) {
    doc.addPage();
    return 20;
  }
  return y;
}

function writeWrapped(
  doc: jsPDF,
  text: string,
  x: number,
  y: number,
  maxWidth: number,
  lineHeight = 4.8
): number {
  const safeText = (text || '').replace(/[^\x20-\x7E\n\r\t]/g, ' ');
  const lines = doc.splitTextToSize(safeText, maxWidth) as string[];
  for (const line of lines) {
    y = ensureSpace(doc, y, lineHeight + 2);
    doc.text(line, x, y);
    y += lineHeight;
  }
  return y;
}

function sectionHeader(doc: jsPDF, title: string, y: number, margin: number): number {
  y = ensureSpace(doc, y, 16);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text(title, margin, y);
  doc.setDrawColor(203, 213, 225);
  doc.line(margin, y + 1.8, margin + 178, y + 1.8);
  return y + 7;
}

export function generateCorrelationPdfBuffer(
  graph: CorrelationGraphResult,
  graphSnapshotDataUrl?: string | null
): Buffer {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const margin = 16;
  const contentWidth = 178;

  // Branded Header Banner
  doc.setFillColor(10, 15, 30);
  doc.rect(0, 0, 210, 34, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text('OSINTX Correlation Intelligence Report', margin, 14);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(148, 163, 184);
  doc.text(
    `Investigation ID: ${graph.id}   |   Entities: ${graph.metrics.totalNodes}   |   Relationships: ${graph.metrics.totalEdges}`,
    margin,
    22
  );
  doc.text(`Generated: ${new Date(graph.updatedAt || graph.createdAt).toUTCString()}`, margin, 27.5);

  let y = 42;

  // Objective & Score Overview Card
  doc.setDrawColor(203, 213, 225);
  doc.setFillColor(248, 250, 252);
  doc.roundedRect(margin, y, contentWidth, 30, 2, 2, 'FD');
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10.5);
  doc.text('Investigation Objective', margin + 4, y + 6.5);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  const objLines = doc.splitTextToSize(
    (graph.objective || 'Multi-target OSINT entity correlation').replace(/[^\x20-\x7E]/g, ' '),
    contentWidth - 8
  ) as string[];
  doc.text(objLines.slice(0, 2), margin + 4, y + 12);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9);
  doc.text(
    `Correlation Confidence: ${graph.metrics.correlationConfidenceScore}% (Verified: ${graph.metrics.verifiedEdges}, Corroborated: ${graph.metrics.corroboratedEdges}, Unconfirmed: ${graph.metrics.unconfirmedEdges})`,
    margin + 4,
    y + 22
  );
  doc.text(
    `Security Risk Posture (Separate from Confidence): ${graph.metrics.networkRiskLevel.toUpperCase()} (${graph.metrics.networkRiskScore}/100)`,
    margin + 4,
    y + 27
  );
  y += 37;

  // 1. Executive Summary
  y = sectionHeader(doc, '1. Executive Summary', y, margin);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(51, 65, 85);
  const execText =
    graph.aiAnalysis.status === 'available' && graph.aiAnalysis.executiveSummary
      ? graph.aiAnalysis.executiveSummary
      : graph.conclusion;
  y = writeWrapped(doc, execText, margin, y, contentWidth);
  y += 4;

  // 2. Graph Snapshot (embedded PNG if supplied) + Entity Summary
  y = sectionHeader(doc, '2. Relationship Network Snapshot & Entities', y, margin);
  if (
    graphSnapshotDataUrl &&
    /^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(graphSnapshotDataUrl)
  ) {
    y = ensureSpace(doc, y, 88);
    try {
      doc.setDrawColor(30, 41, 69);
      doc.rect(margin, y, contentWidth, 82, 'S');
      doc.addImage(graphSnapshotDataUrl, 'PNG', margin + 1, y + 1, contentWidth - 2, 80);
      y += 87;
    } catch {
      doc.setFont('helvetica', 'italic');
      doc.setFontSize(9);
      y = writeWrapped(doc, 'Graph snapshot image could not be embedded; see structured entity list below.', margin, y, contentWidth);
    }
  } else {
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(9);
    doc.setTextColor(100, 116, 139);
    y = writeWrapped(
      doc,
      `Graph topology contains ${graph.nodes.length} entity node(s) and ${graph.edges.length} relationship edge(s).`,
      margin,
      y,
      contentWidth
    );
    y += 2;
  }

  for (const node of graph.nodes.slice(0, 35)) {
    y = ensureSpace(doc, y, 8);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.8);
    doc.setTextColor(30, 41, 59);
    const statusTxt = node.verificationStatus.toUpperCase();
    y = writeWrapped(
      doc,
      `[${node.type.toUpperCase()}] ${node.label} — ${statusTxt} (${node.confidenceScore}% conf) · Sources: ${node.sources.join(', ')}`,
      margin,
      y,
      contentWidth,
      4.2
    );
  }
  y += 4;

  // 3. Evidence-Backed Relationship Analysis
  y = sectionHeader(doc, `3. Relationship Analysis & Evidence (${graph.edges.length})`, y, margin);
  for (const edge of graph.edges.slice(0, 45)) {
    y = ensureSpace(doc, y, 16);
    const srcNode = graph.nodes.find((n) => n.id === edge.source);
    const tgtNode = graph.nodes.find((n) => n.id === edge.target);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9);
    doc.setTextColor(30, 41, 59);
    y = writeWrapped(
      doc,
      `${srcNode?.label || edge.source} --[${edge.label}]--> ${tgtNode?.label || edge.target} (${edge.verificationStatus.toUpperCase()}, ${edge.confidenceScore}% conf)`,
      margin,
      y,
      contentWidth,
      4.4
    );
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.6);
    doc.setTextColor(71, 85, 105);
    y = writeWrapped(
      doc,
      `Evidence: ${edge.evidence} | Source: ${edge.dataSource} | Rationale: ${edge.explanation}`,
      margin + 3,
      y,
      contentWidth - 3,
      4.2
    );
    y += 1.5;
  }
  y += 3;

  // 4. Gemini AI Analysis Findings
  y = sectionHeader(doc, '4. AI-Assisted Intelligence Findings', y, margin);
  if (graph.aiAnalysis.status === 'available') {
    if (graph.aiAnalysis.keyFindings.length > 0) {
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9.5);
      doc.text('Key Findings', margin, y);
      y += 5;
      for (const f of graph.aiAnalysis.keyFindings) {
        y = ensureSpace(doc, y, 12);
        doc.setFont('helvetica', 'bold');
        doc.setFontSize(9);
        doc.setTextColor(30, 41, 59);
        y = writeWrapped(doc, `• ${f.title} (${f.confidence})`, margin, y, contentWidth, 4.4);
        doc.setFont('helvetica', 'normal');
        doc.setFontSize(8.6);
        doc.setTextColor(71, 85, 105);
        y = writeWrapped(
          doc,
          `${f.detail} [Sources: ${f.supportingSources.join(', ') || 'Supplied Evidence'}]`,
          margin + 3,
          y,
          contentWidth - 3,
          4.2
        );
      }
      y += 2;
    }

    if (graph.aiAnalysis.recommendations.length > 0) {
      y = ensureSpace(doc, y, 12);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9.5);
      doc.setTextColor(15, 23, 42);
      doc.text('Analyst Recommendations', margin, y);
      y += 5;
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.8);
      doc.setTextColor(51, 65, 85);
      for (const rec of graph.aiAnalysis.recommendations) {
        y = writeWrapped(doc, `• ${rec}`, margin, y, contentWidth, 4.3);
      }
      y += 3;
    }
  } else {
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(9);
    doc.setTextColor(100, 116, 139);
    y = writeWrapped(
      doc,
      `Gemini AI narrative analysis status: ${graph.aiAnalysis.status.toUpperCase()}. ${graph.aiAnalysis.error || 'Deterministic correlation evidence is reported above.'}`,
      margin,
      y,
      contentWidth
    );
    y += 3;
  }

  // 5. Observed Risk Indicators & Conflicts
  y = sectionHeader(doc, `5. Risk Indicators (${graph.indicators.length}) & Conflicting Evidence (${graph.conflicts.length})`, y, margin);
  if (graph.indicators.length === 0) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(71, 85, 105);
    y = writeWrapped(doc, 'No suspicious security risk indicators were triggered by executed checks.', margin, y, contentWidth);
  } else {
    for (const ind of graph.indicators) {
      y = ensureSpace(doc, y, 12);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9);
      doc.setTextColor(30, 41, 59);
      y = writeWrapped(doc, `[${ind.severity.toUpperCase()}] ${ind.title} (+${ind.scoreImpact} risk pts)`, margin, y, contentWidth, 4.4);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.6);
      doc.setTextColor(71, 85, 105);
      y = writeWrapped(doc, `${ind.evidence} (Source: ${ind.source})`, margin + 3, y, contentWidth - 3, 4.2);
    }
  }
  for (const c of graph.conflicts) {
    y = ensureSpace(doc, y, 10);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.8);
    doc.setTextColor(180, 83, 9);
    y = writeWrapped(doc, `[CONFLICT] ${c.title}: ${c.description}`, margin, y, contentWidth, 4.3);
  }
  y += 3;

  // 6. Source References & Limitations
  y = sectionHeader(doc, `6. Source References (${graph.sources.length}) & Limitations`, y, margin);
  for (const s of graph.sources.slice(0, 30)) {
    y = ensureSpace(doc, y, 8);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.5);
    doc.setTextColor(51, 65, 85);
    y = writeWrapped(doc, `• ${s.name} [${s.status.toUpperCase()}]: ${s.note}`, margin, y, contentWidth, 4.2);
  }
  y += 2;
  for (const lim of graph.limitations) {
    y = ensureSpace(doc, y, 8);
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(8.5);
    doc.setTextColor(100, 116, 139);
    y = writeWrapped(doc, `Limitation: ${lim}`, margin, y, contentWidth, 4.2);
  }
  y += 3;

  // 7. Conclusion & Disclaimer
  y = sectionHeader(doc, '7. Conclusion', y, margin);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.2);
  doc.setTextColor(30, 41, 59);
  y = writeWrapped(doc, graph.conclusion, margin, y, contentWidth, 4.6);
  y += 4;
  doc.setDrawColor(226, 232, 240);
  doc.line(margin, y, margin + contentWidth, y);
  y += 4;
  doc.setFont('helvetica', 'italic');
  doc.setFontSize(8.2);
  doc.setTextColor(100, 116, 139);
  writeWrapped(doc, graph.disclaimer, margin, y, contentWidth, 4);

  return Buffer.from(doc.output('arraybuffer'));
}
