import { jsPDF } from 'jspdf';
import type { InvestigationNoteRecord, InvestigationResult, SavedInvestigationRecord } from '../types/osint';

function ensureSpace(doc: jsPDF, y: number, needed = 24): number {
  if (y + needed > 276) {
    doc.addPage();
    return 20;
  }
  return y;
}

function writeWrapped(doc: jsPDF, text: string, x: number, y: number, maxWidth: number, lineHeight = 5): number {
  const lines = doc.splitTextToSize(text, maxWidth) as string[];
  for (const line of lines) {
    y = ensureSpace(doc, y, lineHeight + 2);
    doc.text(line, x, y);
    y += lineHeight;
  }
  return y;
}

export function exportInvestigationPdf(
  investigation: InvestigationResult | SavedInvestigationRecord,
  notes: InvestigationNoteRecord[] = []
): void {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const margin = 16;
  const contentWidth = 178;

  const isLiveShape = 'module' in investigation;
  const normalizedTarget = isLiveShape
    ? investigation.normalizedTarget
    : investigation.details.normalizedTarget || investigation.target;
  const executedAt = isLiveShape ? investigation.executedAt : investigation.createdAt;
  const indicators = isLiveShape ? investigation.indicators : investigation.details.indicators || [];
  const sources = isLiveShape ? investigation.sources : investigation.details.sources || [];
  const timeline = isLiveShape ? investigation.timeline : investigation.details.timeline || [];
  const disclaimer = isLiveShape ? investigation.disclaimer : investigation.details.disclaimer;

  // Header bar
  doc.setFillColor(10, 15, 30);
  doc.rect(0, 0, 210, 32, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.text('OSINTX Intelligence Report', margin, 14);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(148, 163, 184);
  doc.text(`Report ID: ${investigation.id}   |   Module: ${investigation.targetType.toUpperCase()}   |   Data Mode: ${investigation.dataMode.toUpperCase()}`, margin, 22);
  doc.text(`Generated: ${new Date(executedAt).toUTCString()}`, margin, 27);

  let y = 42;

  // Target Overview Box
  doc.setDrawColor(203, 213, 225);
  doc.setFillColor(248, 250, 252);
  doc.roundedRect(margin, y, contentWidth, 24, 2, 2, 'FD');

  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text(`Target: ${normalizedTarget}`, margin + 4, y + 8);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.text(
    `Risk Assessment: ${investigation.riskLevel.toUpperCase()} (${investigation.riskScore}/100)     |     Source Confidence: ${investigation.confidenceScore}%`,
    margin + 4,
    y + 15
  );
  doc.text(`Submitted Input: ${investigation.target}`, margin + 4, y + 20.5);
  y += 32;

  // Executive Summary
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text('1. Intelligence Summary', margin, y);
  y += 6;
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(51, 65, 85);
  y = writeWrapped(doc, investigation.summary, margin, y, contentWidth, 5.2);
  y += 5;

  // Indicators
  y = ensureSpace(doc, y, 20);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text(`2. Observed Indicators (${indicators.length})`, margin, y);
  y += 6;

  if (indicators.length === 0) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(10);
    doc.setTextColor(71, 85, 105);
    y = writeWrapped(doc, 'No suspicious indicators were triggered by the executed public checks.', margin, y, contentWidth);
    y += 4;
  } else {
    for (const ind of indicators) {
      y = ensureSpace(doc, y, 18);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10);
      doc.setTextColor(30, 41, 59);
      y = writeWrapped(doc, `[${ind.severity.toUpperCase()}] ${ind.title} (+${ind.scoreImpact} pts)`, margin, y, contentWidth);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(9.2);
      doc.setTextColor(71, 85, 105);
      y = writeWrapped(doc, `${ind.description} Evidence: ${ind.evidence} (Source: ${ind.source})`, margin + 3, y, contentWidth - 3, 4.6);
      y += 2;
    }
  }
  y += 4;

  // Source Attribution
  y = ensureSpace(doc, y, 20);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text(`3. Data Sources & Availability (${sources.length})`, margin, y);
  y += 6;

  for (const src of sources) {
    y = ensureSpace(doc, y, 12);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.5);
    doc.setTextColor(30, 41, 59);
    const latencyText = typeof src.latencyMs === 'number' ? ` · ${src.latencyMs}ms` : '';
    doc.text(`${src.name} — ${src.status.toUpperCase()}${latencyText}`, margin, y);
    y += 4.5;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(71, 85, 105);
    y = writeWrapped(doc, src.note, margin + 3, y, contentWidth - 3, 4.4);
    y += 1.5;
  }
  y += 4;

  // Collection Timeline
  if (timeline.length > 0) {
    y = ensureSpace(doc, y, 18);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.setTextColor(15, 23, 42);
    doc.text('4. Execution Timeline', margin, y);
    y += 6;

    for (const item of timeline) {
      y = ensureSpace(doc, y, 10);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(9);
      doc.setTextColor(51, 65, 85);
      y = writeWrapped(doc, `• [${item.status.toUpperCase()}] ${item.step}: ${item.detail}`, margin, y, contentWidth, 4.5);
    }
    y += 4;
  }

  // Analyst Notes if attached
  if (notes.length > 0) {
    y = ensureSpace(doc, y, 18);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.setTextColor(15, 23, 42);
    doc.text(`5. Analyst Case Notes (${notes.length})`, margin, y);
    y += 6;
    for (const note of notes) {
      y = ensureSpace(doc, y, 12);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9);
      doc.setTextColor(30, 41, 59);
      doc.text(`[${note.classification.toUpperCase()}] ${new Date(note.createdAt).toISOString()}`, margin, y);
      y += 4.5;
      doc.setFont('helvetica', 'normal');
      doc.setTextColor(51, 65, 85);
      y = writeWrapped(doc, note.content, margin + 3, y, contentWidth - 3, 4.5);
      y += 2;
    }
  }

  // Disclaimer Footer
  y = ensureSpace(doc, y, 22);
  doc.setDrawColor(226, 232, 240);
  doc.line(margin, y, margin + contentWidth, y);
  y += 5;
  doc.setFont('helvetica', 'italic');
  doc.setFontSize(8.5);
  doc.setTextColor(100, 116, 139);
  writeWrapped(doc, disclaimer, margin, y, contentWidth, 4.2);

  const safeFileTarget = normalizedTarget.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 40);
  doc.save(`osintx-${investigation.targetType}-${safeFileTarget}.pdf`);
}
