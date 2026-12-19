import {
  collection,
  deleteDoc,
  doc,
  getDoc,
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
  InvestigationNoteRecord,
  InvestigationResult,
  RiskLevel,
  SavedInvestigationRecord,
} from '../types/osint';
import { db, handleFirestoreError, OperationType } from './firebase';

function sanitizeId(raw: string): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  return cleaned || `id_${Date.now()}`;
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
  if (val instanceof Timestamp) {
    return val.toDate().toISOString();
  }
  if (typeof val === 'string') return val;
  return new Date().toISOString();
}

export async function ensureUserProfile(user: User): Promise<void> {
  if (!user.uid || !user.email) return;
  const uid = sanitizeId(user.uid);
  const userRef = doc(db, 'users', uid);
  const path = `users/${uid}`;

  try {
    const existingSnap = await getDoc(userRef);
    const displayName = (user.displayName || user.email.split('@')[0] || 'OSINTX Analyst').slice(0, 120);
    const email = user.email.slice(0, 254);

    if (!existingSnap.exists()) {
      await setDoc(userRef, {
        uid,
        email,
        displayName,
        role: 'analyst',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      const existingData = existingSnap.data();
      if (existingData.displayName !== displayName || existingData.email !== email) {
        await updateDoc(userRef, {
          displayName,
          email,
          updatedAt: serverTimestamp(),
        });
      }
    }
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function saveInvestigationToFirestore(
  user: User,
  result: InvestigationResult
): Promise<SavedInvestigationRecord> {
  const uid = sanitizeId(user.uid);
  const invId = sanitizeId(result.id);
  const path = `investigations/${invId}`;

  const indicatorLabels = result.indicators
    .slice(0, 25)
    .map((ind) => `${ind.severity.toUpperCase()}: ${ind.title}`.slice(0, 240));

  const sourceNames = result.sources
    .filter((s) => s.status !== 'skipped')
    .slice(0, 15)
    .map((s) => s.name.slice(0, 100));

  const sanitizedModuleData = stripUndefinedDeep(
    result.module.data as unknown as Record<string, unknown>
  );

  const details = {
    normalizedTarget: result.normalizedTarget.slice(0, 512),
    moduleData: sanitizedModuleData,
    indicators: stripUndefinedDeep(result.indicators.slice(0, 25)),
    sources: stripUndefinedDeep(result.sources.slice(0, 15)),
    timeline: stripUndefinedDeep(result.timeline.slice(0, 20)),
    disclaimer: result.disclaimer.slice(0, 1000),
  };

  const payload = {
    id: invId,
    ownerId: uid,
    target: result.target.slice(0, 512),
    targetType: result.targetType,
    dataMode: result.dataMode,
    riskLevel: result.riskLevel,
    riskScore: Math.max(0, Math.min(100, Math.round(result.riskScore))),
    confidenceScore: Math.max(0, Math.min(100, Math.round(result.confidenceScore))),
    summary: result.summary.slice(0, 4000),
    indicatorLabels,
    sourceNames,
    details,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'investigations', invId), payload);
    return {
      ...payload,
      createdAt: result.executedAt,
      updatedAt: result.executedAt,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function listUserInvestigations(uid: string): Promise<SavedInvestigationRecord[]> {
  const cleanUid = sanitizeId(uid);
  const path = 'investigations';
  try {
    const q = query(
      collection(db, path),
      where('ownerId', '==', cleanUid),
      orderBy('createdAt', 'desc'),
      limit(50)
    );
    const snap = await getDocs(q);
    return snap.docs.map((docSnap) => {
      const data = docSnap.data();
      return {
        id: String(data.id || docSnap.id),
        ownerId: String(data.ownerId || cleanUid),
        target: String(data.target || ''),
        targetType: data.targetType,
        dataMode: data.dataMode,
        riskLevel: data.riskLevel,
        riskScore: Number(data.riskScore || 0),
        confidenceScore: Number(data.confidenceScore || 0),
        summary: String(data.summary || ''),
        indicatorLabels: Array.isArray(data.indicatorLabels) ? data.indicatorLabels : [],
        sourceNames: Array.isArray(data.sourceNames) ? data.sourceNames : [],
        details: (data.details || { normalizedTarget: String(data.target || ''), disclaimer: '' }) as SavedInvestigationRecord['details'],
        createdAt: formatTimestamp(data.createdAt),
        updatedAt: formatTimestamp(data.updatedAt),
      };
    });
  } catch (error) {
    // Fallback without orderBy if composite index is still warming up
    const message = error instanceof Error ? error.message : String(error);
    if (message.includes('requires an index')) {
      try {
        const fallbackQ = query(
          collection(db, path),
          where('ownerId', '==', cleanUid),
          limit(50)
        );
        const snap = await getDocs(fallbackQ);
        return snap.docs
          .map((docSnap) => {
            const data = docSnap.data();
            return {
              id: String(data.id || docSnap.id),
              ownerId: String(data.ownerId || cleanUid),
              target: String(data.target || ''),
              targetType: data.targetType,
              dataMode: data.dataMode,
              riskLevel: data.riskLevel,
              riskScore: Number(data.riskScore || 0),
              confidenceScore: Number(data.confidenceScore || 0),
              summary: String(data.summary || ''),
              indicatorLabels: Array.isArray(data.indicatorLabels) ? data.indicatorLabels : [],
              sourceNames: Array.isArray(data.sourceNames) ? data.sourceNames : [],
              details: (data.details || { normalizedTarget: String(data.target || ''), disclaimer: '' }) as SavedInvestigationRecord['details'],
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

export async function updateInvestigationAssessment(
  investigationId: string,
  updates: { summary: string; riskLevel: RiskLevel; riskScore: number }
): Promise<void> {
  const invId = sanitizeId(investigationId);
  const path = `investigations/${invId}`;
  try {
    await updateDoc(doc(db, 'investigations', invId), {
      summary: updates.summary.slice(0, 4000),
      riskLevel: updates.riskLevel,
      riskScore: Math.max(0, Math.min(100, Math.round(updates.riskScore))),
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function deleteInvestigationRecord(investigationId: string): Promise<void> {
  const invId = sanitizeId(investigationId);
  const path = `investigations/${invId}`;
  try {
    await deleteDoc(doc(db, 'investigations', invId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function listInvestigationNotes(
  uid: string,
  investigationId: string
): Promise<InvestigationNoteRecord[]> {
  const cleanUid = sanitizeId(uid);
  const invId = sanitizeId(investigationId);
  const path = `investigations/${invId}/notes`;
  try {
    const q = query(
      collection(db, 'investigations', invId, 'notes'),
      where('ownerId', '==', cleanUid),
      limit(50)
    );
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        return {
          id: String(data.id || d.id),
          investigationId: String(data.investigationId || invId),
          ownerId: String(data.ownerId || cleanUid),
          content: String(data.content || ''),
          classification: data.classification || 'observation',
          createdAt: formatTimestamp(data.createdAt),
          updatedAt: formatTimestamp(data.updatedAt),
        } as InvestigationNoteRecord;
      })
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function addInvestigationNote(
  uid: string,
  investigationId: string,
  content: string,
  classification: InvestigationNoteRecord['classification']
): Promise<InvestigationNoteRecord> {
  const cleanUid = sanitizeId(uid);
  const invId = sanitizeId(investigationId);
  const noteId = sanitizeId(`note_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`);
  const path = `investigations/${invId}/notes/${noteId}`;

  const payload = {
    id: noteId,
    investigationId: invId,
    ownerId: cleanUid,
    content: content.trim().slice(0, 2000),
    classification,
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, 'investigations', invId, 'notes', noteId), payload);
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

export async function deleteInvestigationNote(investigationId: string, noteId: string): Promise<void> {
  const invId = sanitizeId(investigationId);
  const nId = sanitizeId(noteId);
  const path = `investigations/${invId}/notes/${nId}`;
  try {
    await deleteDoc(doc(db, 'investigations', invId, 'notes', nId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}
