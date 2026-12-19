import {
  collection,
  deleteDoc,
  doc,
  getDocs,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  where,
} from 'firebase/firestore';
import type { User } from 'firebase/auth';
import type { CorrelationGraphResult, SavedCorrelationRecord } from '../types/osint';
import { db, handleFirestoreError, OperationType } from './firebase';

function sanitizeId(raw: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  return cleaned || `corr_${Date.now()}`;
}

function stripUndefinedDeep<T>(value: T): T {
  if (value === null || value === undefined) {
    return null as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => stripUndefinedDeep(item)) as T;
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v !== undefined) {
        out[k] = stripUndefinedDeep(v);
      }
    }
    return out as T;
  }
  return value;
}

function formatTimestamp(val: unknown): string {
  if (val instanceof Timestamp) return val.toDate().toISOString();
  if (typeof val === 'string') return val;
  return new Date().toISOString();
}

export async function saveCorrelationToFirestore(
  user: User,
  graph: CorrelationGraphResult
): Promise<SavedCorrelationRecord> {
  const uid = sanitizeId(user.uid);
  const corrId = sanitizeId(graph.id);
  const path = `correlations/${corrId}`;

  const seedTargets = graph.seeds
    .slice(0, 15)
    .map((s) => `${s.targetType}:${s.target}`.slice(0, 256));

  const execSummary = (
    graph.aiAnalysis.status === 'available' && graph.aiAnalysis.executiveSummary
      ? graph.aiAnalysis.executiveSummary
      : graph.conclusion
  ).slice(0, 4000);

  const details = {
    seeds: stripUndefinedDeep(graph.seeds.slice(0, 15)),
    nodes: stripUndefinedDeep(graph.nodes.slice(0, 150)),
    edges: stripUndefinedDeep(graph.edges.slice(0, 250)),
    indicators: stripUndefinedDeep(graph.indicators.slice(0, 40)),
    sources: stripUndefinedDeep(graph.sources.slice(0, 40)),
    conflicts: stripUndefinedDeep(graph.conflicts.slice(0, 25)),
    missingInformation: graph.missingInformation.slice(0, 40).map((m) => m.slice(0, 300)),
    limitations: graph.limitations.slice(0, 10).map((l) => l.slice(0, 400)),
    metrics: stripUndefinedDeep(graph.metrics),
    conclusion: graph.conclusion.slice(0, 2000),
    aiAnalysis: stripUndefinedDeep(graph.aiAnalysis),
    disclaimer: graph.disclaimer.slice(0, 1000),
  };

  const payload = {
    id: corrId,
    ownerId: uid,
    objective: (graph.objective || 'OSINT Correlation Workspace').slice(0, 400),
    seedTargets,
    totalNodes: Math.max(0, Math.min(500, Math.round(graph.metrics.totalNodes))),
    totalEdges: Math.max(0, Math.min(1000, Math.round(graph.metrics.totalEdges))),
    correlationConfidenceScore: Math.max(
      0,
      Math.min(100, Math.round(graph.metrics.correlationConfidenceScore))
    ),
    networkRiskScore: Math.max(0, Math.min(100, Math.round(graph.metrics.networkRiskScore))),
    networkRiskLevel: graph.metrics.networkRiskLevel,
    executiveSummary: execSummary,
    details,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'correlations', corrId), payload);
    return {
      ...payload,
      createdAt: graph.createdAt,
      updatedAt: graph.updatedAt,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function listUserCorrelations(uid: string): Promise<SavedCorrelationRecord[]> {
  const cleanUid = sanitizeId(uid);
  const path = 'correlations';
  try {
    const q = query(
      collection(db, path),
      where('ownerId', '==', cleanUid),
      orderBy('createdAt', 'desc'),
      limit(30)
    );
    const snap = await getDocs(q);
    return snap.docs.map((docSnap) => {
      const data = docSnap.data();
      return {
        id: String(data.id || docSnap.id),
        ownerId: String(data.ownerId || cleanUid),
        objective: String(data.objective || ''),
        seedTargets: Array.isArray(data.seedTargets) ? data.seedTargets : [],
        totalNodes: Number(data.totalNodes || 0),
        totalEdges: Number(data.totalEdges || 0),
        correlationConfidenceScore: Number(data.correlationConfidenceScore || 0),
        networkRiskScore: Number(data.networkRiskScore || 0),
        networkRiskLevel: data.networkRiskLevel,
        executiveSummary: String(data.executiveSummary || ''),
        details: data.details as SavedCorrelationRecord['details'],
        createdAt: formatTimestamp(data.createdAt),
        updatedAt: formatTimestamp(data.updatedAt),
      };
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (message.includes('requires an index')) {
      try {
        const fallbackQ = query(collection(db, path), where('ownerId', '==', cleanUid), limit(30));
        const snap = await getDocs(fallbackQ);
        return snap.docs
          .map((docSnap) => {
            const data = docSnap.data();
            return {
              id: String(data.id || docSnap.id),
              ownerId: String(data.ownerId || cleanUid),
              objective: String(data.objective || ''),
              seedTargets: Array.isArray(data.seedTargets) ? data.seedTargets : [],
              totalNodes: Number(data.totalNodes || 0),
              totalEdges: Number(data.totalEdges || 0),
              correlationConfidenceScore: Number(data.correlationConfidenceScore || 0),
              networkRiskScore: Number(data.networkRiskScore || 0),
              networkRiskLevel: data.networkRiskLevel,
              executiveSummary: String(data.executiveSummary || ''),
              details: data.details as SavedCorrelationRecord['details'],
              createdAt: formatTimestamp(data.createdAt),
              updatedAt: formatTimestamp(data.updatedAt),
            };
          })
          .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
      } catch (fallbackError) {
        handleFirestoreError(fallbackError, OperationType.LIST, path);
      }
    }
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function deleteCorrelationRecord(correlationId: string): Promise<void> {
  const corrId = sanitizeId(correlationId);
  const path = `correlations/${corrId}`;
  try {
    await deleteDoc(doc(db, 'correlations', corrId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}
