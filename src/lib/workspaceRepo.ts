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
  updateDoc,
  where,
} from 'firebase/firestore';
import type { User } from 'firebase/auth';
import type {
  AnalystSettings,
  CaseAuditEntry,
  CaseStatus,
  EntityResolutionStatus,
  EvidenceVerificationStatus,
  HistoricalDiffItem,
  InvestigationCaseRecord,
  MonitoringAlert,
  MonitoringWatch,
  TargetType,
} from '../types/osint';
import { db, handleFirestoreError, OperationType } from './firebase';

function sanitizeId(raw: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  return cleaned || `id_${Date.now()}`;
}

function formatTimestamp(val: unknown): string {
  if (val instanceof Timestamp) {
    return val.toDate().toISOString();
  }
  if (typeof val === 'string') return val;
  return new Date().toISOString();
}

export interface EvidenceDecisionRecord {
  id: string;
  ownerId: string;
  evidenceId: string;
  verificationStatus: EvidenceVerificationStatus;
  analystNote: string;
  updatedAt: string;
}

export interface ResolutionDecisionRecord {
  id: string;
  ownerId: string;
  candidateId: string;
  status: EntityResolutionStatus;
  analystNote: string;
  updatedAt: string;
}

// ============================================================================
// Unified Investigation Cases & Append-Only Audit Trail
// ============================================================================

export async function listUserCases(uid: string): Promise<InvestigationCaseRecord[]> {
  const cleanUid = sanitizeId(uid);
  const path = 'cases';
  try {
    const q = query(
      collection(db, path),
      where('ownerId', '==', cleanUid),
      orderBy('updatedAt', 'desc'),
      limit(50)
    );
    const snap = await getDocs(q);
    return snap.docs.map((d) => mapCaseDoc(d.id, d.data(), cleanUid));
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (message.includes('requires an index')) {
      try {
        const fallbackQ = query(collection(db, path), where('ownerId', '==', cleanUid), limit(50));
        const snap = await getDocs(fallbackQ);
        return snap.docs
          .map((d) => mapCaseDoc(d.id, d.data(), cleanUid))
          .sort((a, b) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime());
      } catch (fallbackErr) {
        handleFirestoreError(fallbackErr, OperationType.LIST, path);
      }
    }
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

function mapCaseDoc(docId: string, data: Record<string, unknown>, fallbackUid: string): InvestigationCaseRecord {
  return {
    id: String(data.id || docId),
    ownerId: String(data.ownerId || fallbackUid),
    title: String(data.title || 'Untitled Case'),
    objective: String(data.objective || ''),
    status: (data.status as CaseStatus) || 'open',
    priority: (data.priority as InvestigationCaseRecord['priority']) || 'medium',
    tags: Array.isArray(data.tags) ? data.tags.map(String) : [],
    targetSummaries: Array.isArray(data.targetSummaries) ? data.targetSummaries.map(String) : [],
    investigationIds: Array.isArray(data.investigationIds) ? data.investigationIds.map(String) : [],
    correlationIds: Array.isArray(data.correlationIds) ? data.correlationIds.map(String) : [],
    evidenceCount: Number(data.evidenceCount || 0),
    riskScore: Number(data.riskScore || 0),
    confidenceScore: Number(data.confidenceScore || 0),
    createdAt: formatTimestamp(data.createdAt),
    updatedAt: formatTimestamp(data.updatedAt),
  };
}

export async function createCaseRecord(
  user: User,
  input: {
    title: string;
    objective: string;
    priority: InvestigationCaseRecord['priority'];
    tags: string[];
    targetSummaries: string[];
    investigationIds: string[];
    correlationIds: string[];
    evidenceCount: number;
    riskScore: number;
    confidenceScore: number;
  }
): Promise<InvestigationCaseRecord> {
  const uid = sanitizeId(user.uid);
  const caseId = sanitizeId(`case_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`);
  const path = `cases/${caseId}`;

  const payload = {
    id: caseId,
    ownerId: uid,
    title: (input.title.trim() || 'OSINTX Investigation Case').slice(0, 200),
    objective: (input.objective.trim() || 'Correlated public OSINT case inquiry').slice(0, 1000),
    status: 'open' as CaseStatus,
    priority: input.priority,
    tags: input.tags.map((t) => t.trim().slice(0, 48)).filter(Boolean).slice(0, 15),
    targetSummaries: input.targetSummaries.map((t) => t.slice(0, 200)).slice(0, 30),
    investigationIds: input.investigationIds.map(sanitizeId).slice(0, 30),
    correlationIds: input.correlationIds.map(sanitizeId).slice(0, 15),
    evidenceCount: Math.max(0, Math.min(2000, Math.round(input.evidenceCount))),
    riskScore: Math.max(0, Math.min(100, Math.round(input.riskScore))),
    confidenceScore: Math.max(0, Math.min(100, Math.round(input.confidenceScore))),
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'cases', caseId), payload);
    await appendCaseAuditLog(
      user,
      caseId,
      'CASE_CREATED',
      `Created case "${payload.title}" with ${payload.targetSummaries.length} target(s).`
    ).catch(() => {});
    const nowIso = new Date().toISOString();
    return {
      ...payload,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function updateCaseRecord(
  user: User,
  caseId: string,
  updates: Partial<{
    title: string;
    objective: string;
    status: CaseStatus;
    priority: InvestigationCaseRecord['priority'];
    tags: string[];
    targetSummaries: string[];
    investigationIds: string[];
    correlationIds: string[];
    evidenceCount: number;
    riskScore: number;
    confidenceScore: number;
  }>,
  auditDetail?: string
): Promise<void> {
  const cId = sanitizeId(caseId);
  const path = `cases/${cId}`;
  const cleanUpdates: Record<string, unknown> = {
    updatedAt: serverTimestamp(),
  };
  if (updates.title !== undefined) cleanUpdates.title = updates.title.trim().slice(0, 200) || 'Untitled Case';
  if (updates.objective !== undefined) cleanUpdates.objective = updates.objective.trim().slice(0, 1000) || 'OSINT inquiry';
  if (updates.status !== undefined) cleanUpdates.status = updates.status;
  if (updates.priority !== undefined) cleanUpdates.priority = updates.priority;
  if (updates.tags !== undefined) {
    cleanUpdates.tags = updates.tags.map((t) => t.trim().slice(0, 48)).filter(Boolean).slice(0, 15);
  }
  if (updates.targetSummaries !== undefined) {
    cleanUpdates.targetSummaries = updates.targetSummaries.map((t) => t.slice(0, 200)).slice(0, 30);
  }
  if (updates.investigationIds !== undefined) {
    cleanUpdates.investigationIds = updates.investigationIds.map(sanitizeId).slice(0, 30);
  }
  if (updates.correlationIds !== undefined) {
    cleanUpdates.correlationIds = updates.correlationIds.map(sanitizeId).slice(0, 15);
  }
  if (updates.evidenceCount !== undefined) {
    cleanUpdates.evidenceCount = Math.max(0, Math.min(2000, Math.round(updates.evidenceCount)));
  }
  if (updates.riskScore !== undefined) {
    cleanUpdates.riskScore = Math.max(0, Math.min(100, Math.round(updates.riskScore)));
  }
  if (updates.confidenceScore !== undefined) {
    cleanUpdates.confidenceScore = Math.max(0, Math.min(100, Math.round(updates.confidenceScore)));
  }

  try {
    await updateDoc(doc(db, 'cases', cId), cleanUpdates);
    if (auditDetail) {
      await appendCaseAuditLog(user, cId, 'CASE_UPDATED', auditDetail).catch(() => {});
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteCaseRecord(caseId: string): Promise<void> {
  const cId = sanitizeId(caseId);
  const path = `cases/${cId}`;
  try {
    await deleteDoc(doc(db, 'cases', cId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function appendCaseAuditLog(
  user: User,
  caseId: string,
  action: string,
  detail: string
): Promise<CaseAuditEntry> {
  const uid = sanitizeId(user.uid);
  const cId = sanitizeId(caseId);
  const logId = sanitizeId(`audit_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`);
  const path = `cases/${cId}/audit/${logId}`;
  const actorEmail = (user.email || user.uid || 'analyst').slice(0, 254);

  const payload = {
    id: logId,
    caseId: cId,
    ownerId: uid,
    action: action.slice(0, 80),
    detail: detail.slice(0, 1000),
    actorEmail,
    createdAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'cases', cId, 'audit', logId), payload);
    return {
      ...payload,
      createdAt: new Date().toISOString(),
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function listCaseAuditLogs(uid: string, caseId: string): Promise<CaseAuditEntry[]> {
  const cleanUid = sanitizeId(uid);
  const cId = sanitizeId(caseId);
  const path = `cases/${cId}/audit`;
  try {
    const q = query(collection(db, 'cases', cId, 'audit'), where('ownerId', '==', cleanUid), limit(50));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        return {
          id: String(data.id || d.id),
          caseId: String(data.caseId || cId),
          ownerId: String(data.ownerId || cleanUid),
          action: String(data.action || ''),
          detail: String(data.detail || ''),
          actorEmail: String(data.actorEmail || ''),
          createdAt: formatTimestamp(data.createdAt),
        } as CaseAuditEntry;
      })
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

// ============================================================================
// Evidence & Entity Resolution Analyst Decisions
// ============================================================================

export async function listEvidenceDecisions(uid: string): Promise<EvidenceDecisionRecord[]> {
  const cleanUid = sanitizeId(uid);
  const path = 'evidenceDecisions';
  try {
    const q = query(collection(db, path), where('ownerId', '==', cleanUid), limit(250));
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        id: String(data.id || d.id),
        ownerId: String(data.ownerId || cleanUid),
        evidenceId: String(data.evidenceId || ''),
        verificationStatus: (data.verificationStatus as EvidenceVerificationStatus) || 'unverified',
        analystNote: String(data.analystNote || ''),
        updatedAt: formatTimestamp(data.updatedAt),
      };
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function saveEvidenceDecision(
  user: User,
  evidenceId: string,
  verificationStatus: EvidenceVerificationStatus,
  analystNote: string
): Promise<EvidenceDecisionRecord> {
  const uid = sanitizeId(user.uid);
  const decisionId = sanitizeId(`${uid}_${evidenceId}`);
  const path = `evidenceDecisions/${decisionId}`;
  const payload = {
    id: decisionId,
    ownerId: uid,
    evidenceId: evidenceId.slice(0, 128),
    verificationStatus,
    analystNote: analystNote.trim().slice(0, 1000),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'evidenceDecisions', decisionId), payload);
    return {
      ...payload,
      updatedAt: new Date().toISOString(),
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function listResolutionDecisions(uid: string): Promise<ResolutionDecisionRecord[]> {
  const cleanUid = sanitizeId(uid);
  const path = 'resolutionDecisions';
  try {
    const q = query(collection(db, path), where('ownerId', '==', cleanUid), limit(200));
    const snap = await getDocs(q);
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        id: String(data.id || d.id),
        ownerId: String(data.ownerId || cleanUid),
        candidateId: String(data.candidateId || ''),
        status: (data.status as EntityResolutionStatus) || 'possible',
        analystNote: String(data.analystNote || ''),
        updatedAt: formatTimestamp(data.updatedAt),
      };
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function saveResolutionDecision(
  user: User,
  candidateId: string,
  status: EntityResolutionStatus,
  analystNote: string
): Promise<ResolutionDecisionRecord> {
  const uid = sanitizeId(user.uid);
  const decisionId = sanitizeId(`${uid}_${candidateId}`);
  const path = `resolutionDecisions/${decisionId}`;
  const payload = {
    id: decisionId,
    ownerId: uid,
    candidateId: candidateId.slice(0, 128),
    status,
    analystNote: analystNote.trim().slice(0, 1000),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'resolutionDecisions', decisionId), payload);
    return {
      ...payload,
      updatedAt: new Date().toISOString(),
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

// ============================================================================
// Continuous Monitoring Watches & Diff Alerts
// ============================================================================

export async function listMonitorWatches(uid: string): Promise<MonitoringWatch[]> {
  const cleanUid = sanitizeId(uid);
  const path = 'monitors';
  try {
    const q = query(collection(db, path), where('ownerId', '==', cleanUid), limit(50));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        return {
          id: String(data.id || d.id),
          ownerId: String(data.ownerId || cleanUid),
          caseId: data.caseId ? String(data.caseId) : null,
          target: String(data.target || ''),
          targetType: (data.targetType as TargetType) || 'domain',
          intervalMinutes: Number(data.intervalMinutes || 60),
          status: data.status === 'paused' ? 'paused' : 'active',
          lastCheckedAt: data.lastCheckedAt ? String(data.lastCheckedAt) : null,
          lastContentHash: data.lastContentHash ? String(data.lastContentHash) : null,
          lastSummary: data.lastSummary ? String(data.lastSummary) : null,
          lastSnapshotJson: data.lastSnapshotJson ? String(data.lastSnapshotJson) : null,
          createdAt: formatTimestamp(data.createdAt),
          updatedAt: formatTimestamp(data.updatedAt),
        } as MonitoringWatch;
      })
      .sort((a, b) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime());
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function createMonitorWatch(
  user: User,
  input: {
    target: string;
    targetType: TargetType;
    intervalMinutes: number;
    caseId?: string | null;
  }
): Promise<MonitoringWatch> {
  const uid = sanitizeId(user.uid);
  const watchId = sanitizeId(`mon_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`);
  const path = `monitors/${watchId}`;
  const clampedInterval = Math.max(5, Math.min(10080, Math.round(input.intervalMinutes)));

  const payload = {
    id: watchId,
    ownerId: uid,
    caseId: input.caseId ? sanitizeId(input.caseId) : null,
    target: input.target.trim().slice(0, 512),
    targetType: input.targetType,
    intervalMinutes: clampedInterval,
    status: 'active' as const,
    lastCheckedAt: null,
    lastContentHash: null,
    lastSummary: null,
    lastSnapshotJson: null,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'monitors', watchId), payload);
    const nowIso = new Date().toISOString();
    return {
      ...payload,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function updateMonitorWatch(
  watchId: string,
  updates: Partial<{
    caseId: string | null;
    intervalMinutes: number;
    status: 'active' | 'paused';
    lastCheckedAt: string | null;
    lastContentHash: string | null;
    lastSummary: string | null;
    lastSnapshotJson: string | null;
  }>
): Promise<void> {
  const wId = sanitizeId(watchId);
  const path = `monitors/${wId}`;
  const cleanUpdates: Record<string, unknown> = {
    updatedAt: serverTimestamp(),
  };
  if (updates.caseId !== undefined) cleanUpdates.caseId = updates.caseId ? sanitizeId(updates.caseId) : null;
  if (updates.intervalMinutes !== undefined) {
    cleanUpdates.intervalMinutes = Math.max(5, Math.min(10080, Math.round(updates.intervalMinutes)));
  }
  if (updates.status !== undefined) cleanUpdates.status = updates.status;
  if (updates.lastCheckedAt !== undefined) {
    cleanUpdates.lastCheckedAt = updates.lastCheckedAt ? updates.lastCheckedAt.slice(0, 64) : null;
  }
  if (updates.lastContentHash !== undefined) {
    cleanUpdates.lastContentHash = updates.lastContentHash ? updates.lastContentHash.slice(0, 128) : null;
  }
  if (updates.lastSummary !== undefined) {
    cleanUpdates.lastSummary = updates.lastSummary ? updates.lastSummary.slice(0, 1000) : null;
  }
  if (updates.lastSnapshotJson !== undefined) {
    cleanUpdates.lastSnapshotJson = updates.lastSnapshotJson ? updates.lastSnapshotJson.slice(0, 16000) : null;
  }

  try {
    await updateDoc(doc(db, 'monitors', wId), cleanUpdates);
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteMonitorWatch(watchId: string): Promise<void> {
  const wId = sanitizeId(watchId);
  const path = `monitors/${wId}`;
  try {
    await deleteDoc(doc(db, 'monitors', wId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function listWatchAlerts(uid: string, watchId: string): Promise<MonitoringAlert[]> {
  const cleanUid = sanitizeId(uid);
  const wId = sanitizeId(watchId);
  const path = `monitors/${wId}/alerts`;
  try {
    const q = query(collection(db, 'monitors', wId, 'alerts'), where('ownerId', '==', cleanUid), limit(30));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        return {
          id: String(data.id || d.id),
          watchId: String(data.watchId || wId),
          ownerId: String(data.ownerId || cleanUid),
          target: String(data.target || ''),
          targetType: (data.targetType as TargetType) || 'domain',
          severity: (data.severity as MonitoringAlert['severity']) || 'info',
          title: String(data.title || ''),
          diffSummary: String(data.diffSummary || ''),
          previousHash: data.previousHash ? String(data.previousHash) : null,
          currentHash: String(data.currentHash || ''),
          changes: Array.isArray(data.changes) ? (data.changes as HistoricalDiffItem[]) : [],
          acknowledged: Boolean(data.acknowledged),
          detectedAt: formatTimestamp(data.detectedAt),
        };
      })
      .sort((a, b) => new Date(b.detectedAt).getTime() - new Date(a.detectedAt).getTime());
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function createMonitorAlert(
  user: User,
  watchId: string,
  input: {
    target: string;
    targetType: TargetType;
    severity: MonitoringAlert['severity'];
    title: string;
    diffSummary: string;
    previousHash: string | null;
    currentHash: string;
    changes: HistoricalDiffItem[];
  }
): Promise<MonitoringAlert> {
  const uid = sanitizeId(user.uid);
  const wId = sanitizeId(watchId);
  const alertId = sanitizeId(`alert_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`);
  const path = `monitors/${wId}/alerts/${alertId}`;

  const payload = {
    id: alertId,
    watchId: wId,
    ownerId: uid,
    target: input.target.slice(0, 512),
    targetType: input.targetType,
    severity: input.severity,
    title: input.title.slice(0, 200),
    diffSummary: input.diffSummary.slice(0, 1000),
    previousHash: input.previousHash ? input.previousHash.slice(0, 128) : null,
    currentHash: input.currentHash.slice(0, 128),
    changes: input.changes.slice(0, 30),
    acknowledged: false,
    detectedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'monitors', wId, 'alerts', alertId), payload);
    return {
      ...payload,
      detectedAt: new Date().toISOString(),
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function acknowledgeMonitorAlert(watchId: string, alertId: string): Promise<void> {
  const wId = sanitizeId(watchId);
  const aId = sanitizeId(alertId);
  const path = `monitors/${wId}/alerts/${aId}`;
  try {
    await updateDoc(doc(db, 'monitors', wId, 'alerts', aId), {
      acknowledged: true,
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

// ============================================================================
// Local Analyst Preferences (UI only — no sensitive secrets)
// ============================================================================

const SETTINGS_STORAGE_KEY = 'osintx_analyst_settings_v1';

export const DEFAULT_ANALYST_SETTINGS: AnalystSettings = {
  defaultUsernameScope: 'standard',
  defaultMonitorIntervalMinutes: 60,
  retentionDays: 90,
  strictEvidenceConfirmation: true,
};

export function loadAnalystSettings(): AnalystSettings {
  try {
    const raw = window.localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (!raw) return DEFAULT_ANALYST_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<AnalystSettings>;
    return {
      defaultUsernameScope: parsed.defaultUsernameScope === 'expanded' ? 'expanded' : 'standard',
      defaultMonitorIntervalMinutes:
        typeof parsed.defaultMonitorIntervalMinutes === 'number' && parsed.defaultMonitorIntervalMinutes >= 5
          ? Math.min(10080, parsed.defaultMonitorIntervalMinutes)
          : 60,
      retentionDays:
        typeof parsed.retentionDays === 'number' && parsed.retentionDays >= 7
          ? Math.min(365, parsed.retentionDays)
          : 90,
      strictEvidenceConfirmation:
        typeof parsed.strictEvidenceConfirmation === 'boolean' ? parsed.strictEvidenceConfirmation : true,
    };
  } catch {
    return DEFAULT_ANALYST_SETTINGS;
  }
}

export function saveAnalystSettings(settings: AnalystSettings): void {
  try {
    window.localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings));
  } catch {
    // ignore storage quota errors
  }
}
