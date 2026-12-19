import { jsPDF } from 'jspdf';
import type {
  EntityResolutionCandidate,
  EvidenceItem,
  InvestigationResult,
  InvestigationTimelineEvent,
  QualityAssessment,
} from '../../src/types/osint.ts';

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
  lineHeight = 4.6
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

export interface CasePdfInput {
  caseId: string;
  caseTitle: string;
  objective: string;
  status: string;
  priority: string;
  executiveSummary: string;
  investigations: InvestigationResult[];
  evidence: EvidenceItem[];
  resolutions: EntityResolutionCandidate[];
  timeline: InvestigationTimelineEvent[];
  quality: QualityAssessment;
  graphSnapshotDataUrl?: string | null;
}

export function generateCasePdfBuffer(input: CasePdfInput): Buffer {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const margin = 16;
  const contentWidth = 178;

  // Branded Header Banner
  doc.setFillColor(10, 15, 30);
  doc.rect(0, 0, 210, 36, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text('OSINTX Case Intelligence Dossier', margin, 14);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(148, 163, 184);
  doc.text(
    `Case ID: ${input.caseId}   |   Status: ${input.status.toUpperCase()}   |   Priority: ${input.priority.toUpperCase()}`,
    margin,
    22
  );
  doc.text(`Generated (UTC): ${new Date().toUTCString()}`, margin, 28);

  let y = 44;

  // Case Title & Objective Card
  doc.setDrawColor(203, 213, 225);
  doc.setFillColor(248, 250, 252);
  doc.roundedRect(margin, y, contentWidth, 30, 2, 2, 'FD');
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text((input.caseTitle || 'Investigation Case').slice(0, 85), margin + 4, y + 7);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.2);
  const objLines = doc.splitTextToSize(
    `Objective & Scope: ${(input.objective || 'Multi-source public OSINT investigation').replace(/[^\x20-\x7E]/g, ' ')}`,
    contentWidth - 8
  ) as string[];
  doc.text(objLines.slice(0, 2), margin + 4, y + 13.5);

  const avgRisk =
    input.investigations.length > 0
      ? Math.round(input.investigations.reduce((s, i) => s + i.riskScore, 0) / input.investigations.length)
      : 0;
  const avgConf =
    input.investigations.length > 0
      ? Math.round(input.investigations.reduce((s, i) => s + i.confidenceScore, 0) / input.investigations.length)
      : 0;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.8);
  doc.text(
    `Targets: ${input.investigations.length}   |   Verified Evidence: ${
      input.evidence.filter((e) => e.verificationStatus !== 'rejected_false_positive').length
    }   |   Mean Confidence: ${avgConf}%   |   Mean Risk Score: ${avgRisk}/100   |   Data Quality: ${input.quality.overallHealthScore}%`,
    margin + 4,
    y + 26
  );
  y += 37;

  // 1. Executive Summary
  y = sectionHeader(doc, '1. Executive Summary', y, margin);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.4);
  doc.setTextColor(51, 65, 85);
  y = writeWrapped(
    doc,
    input.executiveSummary ||
      `Consolidated dossier covering ${input.investigations.length} investigation target(s) and ${input.evidence.length} structured evidence observation(s).`,
    margin,
    y,
    contentWidth
  );
  y += 4;

  // 2. Collected Targets & Indicators
  y = sectionHeader(doc, `2. Collected Targets & Observed Indicators (${input.investigations.length})`, y, margin);
  for (const inv of input.investigations.slice(0, 25)) {
    y = ensureSpace(doc, y, 12);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9);
    doc.setTextColor(30, 41, 59);
    y = writeWrapped(
      doc,
      `[${inv.targetType.toUpperCase()}] ${inv.normalizedTarget} — Risk: ${inv.riskLevel.toUpperCase()} (${inv.riskScore}/100) | Confidence: ${inv.confidenceScore}% | Mode: ${inv.dataMode.toUpperCase()}`,
      margin,
      y,
      contentWidth,
      4.4
    );
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.6);
    doc.setTextColor(71, 85, 105);
    y = writeWrapped(doc, inv.summary, margin + 3, y, contentWidth - 3, 4.2);
    y += 1.5;
  }
  y += 3;

  // 3. Optional Correlation Graph Snapshot
  if (
    input.graphSnapshotDataUrl &&
    /^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(input.graphSnapshotDataUrl)
  ) {
    y = sectionHeader(doc, '3. Relationship Network Graph Snapshot', y, margin);
    y = ensureSpace(doc, y, 86);
    try {
      doc.setDrawColor(30, 41, 69);
      doc.rect(margin, y, contentWidth, 80, 'S');
      doc.addImage(input.graphSnapshotDataUrl, 'PNG', margin + 1, y + 1, contentWidth - 2, 78);
      y += 85;
    } catch {
      y = writeWrapped(doc, 'Graph PNG image unavailable for embedding.', margin, y, contentWidth);
    }
  }

  // 4. Evidence Reference Table (excluding rejected false positives)
  const activeEvidence = input.evidence.filter((e) => e.verificationStatus !== 'rejected_false_positive');
  y = sectionHeader(doc, `4. Evidence References & Hashes (${activeEvidence.length})`, y, margin);
  for (const ev of activeEvidence.slice(0, 45)) {
    y = ensureSpace(doc, y, 11);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.5);
    doc.setTextColor(30, 41, 59);
    y = writeWrapped(
      doc,
      `${ev.id} [${ev.verificationStatus.toUpperCase()} · ${ev.confidenceScore}%] ${ev.indicator} — ${ev.source}`,
      margin,
      y,
      contentWidth,
      4.1
    );
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.2);
    doc.setTextColor(71, 85, 105);
    y = writeWrapped(
      doc,
      `${ev.summary} (SHA-256: ${ev.contentHash.slice(0, 16)}...)`,
      margin + 3,
      y,
      contentWidth - 3,
      4.0
    );
  }
  y += 3;

  // 5. Entity Resolution Assessment
  if (input.resolutions.length > 0) {
    y = sectionHeader(doc, `5. Entity Resolution Assessment (${input.resolutions.length})`, y, margin);
    for (const resItem of input.resolutions.slice(0, 25)) {
      y = ensureSpace(doc, y, 12);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(8.8);
      doc.setTextColor(30, 41, 59);
      y = writeWrapped(
        doc,
        `${resItem.leftEntityLabel} <-> ${resItem.rightEntityLabel} [${resItem.status.toUpperCase()} · ${resItem.confidenceScore}%]`,
        margin,
        y,
        contentWidth,
        4.3
      );
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.4);
      doc.setTextColor(71, 85, 105);
      y = writeWrapped(
        doc,
        `${resItem.supportingEvidenceSummary}${
          resItem.conflictingSignals.length > 0 ? ` Caveat: ${resItem.conflictingSignals[0]}` : ''
        }`,
        margin + 3,
        y,
        contentWidth - 3,
        4.1
      );
    }
    y += 3;
  }

  // 6. Chronological Timeline
  if (input.timeline.length > 0) {
    y = sectionHeader(doc, `6. Investigation Timeline (${input.timeline.length})`, y, margin);
    for (const evt of input.timeline.slice(0, 30)) {
      y = ensureSpace(doc, y, 8);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.4);
      doc.setTextColor(51, 65, 85);
      y = writeWrapped(
        doc,
        `[${evt.timestamp.slice(0, 19).replace('T', ' ')}] (${evt.eventKind.toUpperCase()}) ${evt.title} — ${evt.source}`,
        margin,
        y,
        contentWidth,
        4.1
      );
    }
    y += 3;
  }

  // 7. Data Quality Limitations & Disclaimer
  y = sectionHeader(doc, '7. Limitations, Data Quality & Responsible-Use Notice', y, margin);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(71, 85, 105);
  y = writeWrapped(
    doc,
    `Data Quality Health Score: ${input.quality.overallHealthScore}% (Duplicates: ${input.quality.duplicateCount}, Conflicts: ${input.quality.conflictCount}, Stale: ${input.quality.staleCount}, Unavailable Sources: ${input.quality.missingSourceCount}).`,
    margin,
    y,
    contentWidth
  );
  for (const w of input.quality.warnings.slice(0, 10)) {
    y = ensureSpace(doc, y, 7);
    y = writeWrapped(doc, `• [${w.severity.toUpperCase()}] ${w.title}: ${w.description}`, margin, y, contentWidth, 4.1);
  }
  y += 4;
  doc.setDrawColor(226, 232, 240);
  doc.line(margin, y, margin + contentWidth, y);
  y += 4;
  doc.setFont('helvetica', 'italic');
  doc.setFontSize(8.2);
  doc.setTextColor(100, 116, 139);
  writeWrapped(
    doc,
    'OSINTX collects exclusively publicly accessible metadata and permitted public APIs. Relationship confidence never equals malicious intent, and shared usernames do not establish confirmed single-actor identity.',
    margin,
    y,
    contentWidth,
    4.0
  );

  return Buffer.from(doc.output('arraybuffer'));
}
