import type { CorrelationGraphResult } from '../types/osint';
import { fetchCorrelationPdfBlob } from './osintApi';

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function csvCell(val: unknown): string {
  const raw = val === null || val === undefined ? '' : String(val);
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function downloadCorrelationJson(graph: CorrelationGraphResult): void {
  const safeId = graph.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64);
  const blob = new Blob([JSON.stringify(graph, null, 2)], { type: 'application/json' });
  triggerDownload(blob, `osintx-correlation-${safeId}.json`);
}

export function downloadCorrelationCsv(graph: CorrelationGraphResult): void {
  const safeId = graph.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64);
  const lines: string[] = [];

  lines.push(
    [
      'record_kind',
      'id',
      'type_or_relationship',
      'label_or_source',
      'target_node',
      'verification_status',
      'confidence_score',
      'risk_level',
      'sources_or_datasource',
      'evidence_or_notes',
    ].join(',')
  );

  for (const n of graph.nodes) {
    lines.push(
      [
        csvCell('NODE'),
        csvCell(n.id),
        csvCell(n.type),
        csvCell(n.label),
        csvCell(n.normalizedValue),
        csvCell(n.verificationStatus),
        csvCell(n.confidenceScore),
        csvCell(n.riskLevel),
        csvCell(n.sources.join('; ')),
        csvCell(n.attributes.map((a) => `${a.key}=${a.value}`).join(' | ')),
      ].join(',')
    );
  }

  for (const e of graph.edges) {
    lines.push(
      [
        csvCell('EDGE'),
        csvCell(e.id),
        csvCell(e.relationshipType),
        csvCell(e.source),
        csvCell(e.target),
        csvCell(e.verificationStatus),
        csvCell(e.confidenceScore),
        csvCell(e.confidenceLevel),
        csvCell(e.dataSource),
        csvCell(`${e.evidence} — ${e.explanation}`),
      ].join(',')
    );
  }

  const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' });
  triggerDownload(blob, `osintx-correlation-${safeId}.csv`);
}

export async function downloadCorrelationPdf(
  graph: CorrelationGraphResult,
  graphSnapshotDataUrl?: string | null
): Promise<void> {
  const safeId = graph.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64);
  const blob = await fetchCorrelationPdfBlob(graph, graphSnapshotDataUrl);
  triggerDownload(blob, `osintx-correlation-${safeId}.pdf`);
}
