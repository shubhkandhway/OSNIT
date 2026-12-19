import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeDomain } from './server/services/domainService.ts';
import {
  buildCorrelationGraphFromInvestigations,
  getStoredCorrelation,
  runModuleForSeed,
  saveStoredCorrelation,
} from './server/services/correlationEngine.ts';
import { generateCorrelationPdfBuffer } from './server/services/correlationPdfService.ts';
import { generateCasePdfBuffer } from './server/services/casePdfService.ts';
import { analyzeEmail } from './server/services/emailService.ts';
import { buildEntityResolutionCandidates } from './server/services/entityResolutionService.ts';
import { buildEvidenceBundle } from './server/services/evidenceService.ts';
import { analyzeCorrelationWithGemini, askAiAssistant } from './server/services/geminiAnalysisService.ts';
import {
  geocodeAddressQuery,
  reverseGeocodeCoordinates,
} from './server/services/googleMapsService.ts';
import { lookupHistoricalIntelligence } from './server/services/historicalService.ts';
import { correlateInvestigation } from './server/services/intelligenceEngine.ts';
import { analyzeIp } from './server/services/ipService.ts';
import { runMonitoringCheck } from './server/services/monitoringService.ts';
import { assessIntelligenceQuality } from './server/services/qualityEngine.ts';
import { getSampleInvestigation } from './server/services/sampleService.ts';
import { getSourceRegistrySnapshot } from './server/services/sourceRegistry.ts';
import { analyzeUrl } from './server/services/urlService.ts';
import { analyzeUsername } from './server/services/usernameService.ts';
import { requireFirebaseAuth, type AuthenticatedRequest } from './server/utils/authMiddleware.ts';
import {
  DomainSchema,
  EmailSchema,
  IpSchema,
  UrlSchema,
  UsernameSchema,
} from './server/utils/validation.ts';
import { z } from 'zod';
import type {
  CorrelationGraphResult,
  InvestigationResult,
  TargetType,
  UsernameSearchScope,
} from './src/types/osint.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;

app.set('trust proxy', true);
const smallJsonParser = express.json({ limit: '64kb' });
const largeJsonParser = express.json({ limit: '4mb' });
app.use((req, res, next) =>
  req.path.startsWith('/api/correlation') ||
  req.path.startsWith('/api/workspace') ||
  req.path.startsWith('/api/ai') ||
  req.path.startsWith('/api/cases')
    ? largeJsonParser(req, res, next)
    : smallJsonParser(req, res, next)
);

// Security response headers
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Simple sliding-window rate limiter for investigation endpoints (40 req / min per IP)
const rateBuckets = new Map<string, number[]>();
function rateLimit(req: express.Request, res: express.Response, next: express.NextFunction) {
  const clientIp = req.ip || 'unknown';
  const now = Date.now();
  const windowMs = 60_000;
  const maxRequests = 40;
  const timestamps = (rateBuckets.get(clientIp) || []).filter((t) => now - t < windowMs);
  if (timestamps.length >= maxRequests) {
    res.status(429).json({
      error: 'Rate limit exceeded. Please wait before running additional live OSINT lookups.',
    });
    return;
  }
  timestamps.push(now);
  rateBuckets.set(clientIp, timestamps);
  next();
}

app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'OSINTX Investigation Engine',
    timestamp: new Date().toISOString(),
  });
});

app.get('/api/capabilities', (_req, res) => {
  res.json({
    modules: {
      domain: { dns: true, rdap: true, ssl: true, virusTotal: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()) },
      ip: {
        geolocation: true,
        rdap: true,
        reverseDns: true,
        abuseIpDb: Boolean(process.env.ABUSEIPDB_API_KEY?.trim()),
      },
      url: {
        lexical: true,
        httpHeaders: true,
        urlhaus: true,
        virusTotal: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
      },
      email: {
        syntax: true,
        disposableCheck: true,
        mailPosture: true,
        gravatar: true,
      },
      username: {
        engines: ['Maigret', 'Sherlock', 'Official Platform APIs'],
        scopes: ['standard', 'expanded'],
        platforms: [
          'GitHub',
          'Instagram',
          'X',
          'YouTube',
          'TikTok',
          'Pinterest',
          'Telegram',
          'Reddit',
          'Facebook',
          'GitLab',
          'Codeberg',
          'Hacker News',
          'DEV Community',
          'Keybase',
          'npm Registry',
          'PyPI',
        ],
      },
      correlation: {
        graphEngine: true,
        geminiAi: Boolean(
          process.env.GEMINI_API_KEY?.trim() && process.env.GEMINI_API_KEY.trim() !== 'MY_GEMINI_API_KEY'
        ),
        pdfExport: true,
      },
      geo: {
        googleMapsClientConfigured: Boolean(process.env.VITE_GOOGLE_MAPS_API_KEY?.trim()),
        googleGeocodingConfigured: Boolean(process.env.GOOGLE_MAPS_API_KEY?.trim()),
      },
    },
  });
});

app.post('/api/investigate/domain', rateLimit, async (req, res) => {
  const parsed = DomainSchema.safeParse(req.body?.target);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid domain input.' });
    return;
  }
  try {
    const domain = parsed.data;
    const { data, sources, timeline } = await analyzeDomain(domain);
    const result = await correlateInvestigation({
      target: String(req.body.target).trim(),
      normalizedTarget: domain,
      targetType: 'domain',
      module: { type: 'domain', data },
      sources,
      timeline,
    });
    res.json(result);
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to execute domain investigation.',
    });
  }
});

app.post('/api/investigate/ip', rateLimit, async (req, res) => {
  const parsed = IpSchema.safeParse(req.body?.target);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid IP address input.' });
    return;
  }
  try {
    const ip = parsed.data;
    const { data, sources, timeline } = await analyzeIp(ip);
    const result = await correlateInvestigation({
      target: String(req.body.target).trim(),
      normalizedTarget: ip,
      targetType: 'ip',
      module: { type: 'ip', data },
      sources,
      timeline,
    });
    res.json(result);
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to execute IP investigation.',
    });
  }
});

app.post('/api/investigate/url', rateLimit, async (req, res) => {
  const parsed = UrlSchema.safeParse(req.body?.target);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid URL input.' });
    return;
  }
  try {
    const url = parsed.data;
    const { data, sources, timeline } = await analyzeUrl(url);
    const result = await correlateInvestigation({
      target: String(req.body.target).trim(),
      normalizedTarget: url,
      targetType: 'url',
      module: { type: 'url', data },
      sources,
      timeline,
    });
    res.json(result);
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to execute URL investigation.',
    });
  }
});

app.post('/api/investigate/email', rateLimit, async (req, res) => {
  const parsed = EmailSchema.safeParse(req.body?.target);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid email input.' });
    return;
  }
  try {
    const email = parsed.data;
    const { data, sources, timeline } = await analyzeEmail(email);
    const result = await correlateInvestigation({
      target: String(req.body.target).trim(),
      normalizedTarget: email,
      targetType: 'email',
      module: { type: 'email', data },
      sources,
      timeline,
    });
    res.json(result);
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to execute email investigation.',
    });
  }
});

app.post('/api/investigate/username', rateLimit, async (req, res) => {
  const parsed = UsernameSchema.safeParse(req.body?.target);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid username input.' });
    return;
  }

  const scope: UsernameSearchScope = req.body?.scope === 'expanded' ? 'expanded' : 'standard';
  const refresh = req.body?.refresh === true;
  const abortController = new AbortController();
  res.on('close', () => {
    if (!res.writableEnded) {
      abortController.abort();
    }
  });

  try {
    const username = parsed.data;
    const { data, sources, timeline } = await analyzeUsername(username, undefined, {
      scope,
      refresh,
      signal: abortController.signal,
    });
    const result = await correlateInvestigation({
      target: String(req.body.target).trim(),
      normalizedTarget: username,
      targetType: 'username',
      module: { type: 'username', data },
      sources,
      timeline,
    });
    if (!res.writableEnded) {
      res.json(result);
    }
  } catch (err) {
    if (!res.writableEnded) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to execute username investigation.',
      });
    }
  }
});

app.get('/api/investigate/username/stream', rateLimit, async (req, res) => {
  const rawTarget = typeof req.query.target === 'string' ? req.query.target : '';
  const parsed = UsernameSchema.safeParse(rawTarget);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid username input.' });
    return;
  }

  const scope: UsernameSearchScope = req.query.scope === 'expanded' ? 'expanded' : 'standard';
  const refresh = req.query.refresh === 'true';

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();

  let closed = false;
  const abortController = new AbortController();
  res.on('close', () => {
    closed = true;
    if (!res.writableEnded) {
      abortController.abort();
    }
  });

  const sendEvent = (eventName: string, payload: unknown) => {
    if (closed) return;
    res.write(`event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`);
  };

  try {
    const username = parsed.data;
    const { data, sources, timeline } = await analyzeUsername(
      username,
      (evt) => {
        sendEvent('progress', evt);
      },
      {
        scope,
        refresh,
        signal: abortController.signal,
      }
    );
    const result = await correlateInvestigation({
      target: rawTarget.trim(),
      normalizedTarget: username,
      targetType: 'username',
      module: { type: 'username', data },
      sources,
      timeline,
    });
    sendEvent('complete', result);
  } catch (err) {
    sendEvent('error', {
      error: err instanceof Error ? err.message : 'Failed to execute streaming username investigation.',
    });
  } finally {
    if (!closed) {
      res.end();
    }
  }
});

app.get('/api/investigate/sample/:type', (req, res) => {
  const validTypes: TargetType[] = ['domain', 'ip', 'url', 'email', 'username'];
  const requestedType = req.params.type as TargetType;
  if (!validTypes.includes(requestedType)) {
    res.status(400).json({ error: 'Invalid sample type.' });
    return;
  }
  res.json(getSampleInvestigation(requestedType));
});

const CorrelationSeedSchema = z.object({
  target: z.string().trim().min(1).max(512),
  targetType: z.enum(['domain', 'ip', 'url', 'email', 'username']),
});

const CorrelationAnalyzeBodySchema = z.object({
  objective: z.string().trim().max(400).optional(),
  seeds: z.array(CorrelationSeedSchema).max(8).default([]),
  existingInvestigations: z.array(z.unknown()).max(15).optional(),
  runAi: z.boolean().optional().default(true),
});

function validateSeedTarget(targetType: TargetType, rawTarget: string): string {
  if (targetType === 'domain') return DomainSchema.parse(rawTarget);
  if (targetType === 'ip') return IpSchema.parse(rawTarget);
  if (targetType === 'url') return UrlSchema.parse(rawTarget);
  if (targetType === 'email') return EmailSchema.parse(rawTarget);
  return UsernameSchema.parse(rawTarget.replace(/^@+/, ''));
}

function isValidInvestigationObject(obj: unknown): obj is InvestigationResult {
  if (!obj || typeof obj !== 'object') return false;
  const o = obj as Record<string, unknown>;
  return (
    typeof o.id === 'string' &&
    typeof o.target === 'string' &&
    typeof o.normalizedTarget === 'string' &&
    typeof o.targetType === 'string' &&
    typeof o.module === 'object' &&
    o.module !== null &&
    Array.isArray(o.indicators) &&
    Array.isArray(o.sources)
  );
}

app.post('/api/correlation/analyze', rateLimit, async (req, res) => {
  const parsed = CorrelationAnalyzeBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid correlation request payload.' });
    return;
  }

  const { objective, seeds, existingInvestigations = [], runAi } = parsed.data;
  const validExisting = existingInvestigations.filter(isValidInvestigationObject);

  if (seeds.length === 0 && validExisting.length === 0) {
    res.status(400).json({ error: 'Provide at least one OSINT target or existing investigation to correlate.' });
    return;
  }

  try {
    // Deduplicate and validate seeds before executing live modules
    const dedupSeedMap = new Map<string, { target: string; targetType: TargetType }>();
    for (const s of seeds) {
      const normalized = validateSeedTarget(s.targetType, s.target);
      const key = `${s.targetType}:${normalized.toLowerCase()}`;
      if (!dedupSeedMap.has(key)) {
        dedupSeedMap.set(key, { target: normalized, targetType: s.targetType });
      }
    }

    const existingKeys = new Set(
      validExisting.map((inv) => `${inv.targetType}:${inv.normalizedTarget.toLowerCase()}`)
    );

    const seedsToRun = [...dedupSeedMap.values()].filter(
      (s) => !existingKeys.has(`${s.targetType}:${s.target.toLowerCase()}`)
    );

    const settled = await Promise.allSettled(seedsToRun.map((s) => runModuleForSeed(s)));
    const freshInvestigations: InvestigationResult[] = [];
    const failedSeeds: string[] = [];

    settled.forEach((outcome, idx) => {
      if (outcome.status === 'fulfilled') {
        freshInvestigations.push(outcome.value);
      } else {
        const s = seedsToRun[idx];
        failedSeeds.push(`${s.targetType}:${s.target} (${outcome.reason instanceof Error ? outcome.reason.message : 'failed'})`);
      }
    });

    const combinedInvestigations = [...validExisting, ...freshInvestigations];
    if (combinedInvestigations.length === 0) {
      res.status(422).json({
        error: `All target lookups failed: ${failedSeeds.join('; ')}`,
      });
      return;
    }

    const allSeeds = [
      ...dedupSeedMap.values(),
      ...validExisting.map((inv) => ({ target: inv.normalizedTarget, targetType: inv.targetType })),
    ];
    const uniqueSeeds = [...new Map(allSeeds.map((s) => [`${s.targetType}:${s.target.toLowerCase()}`, s])).values()];

    let graph = buildCorrelationGraphFromInvestigations({
      objective:
        objective ||
        `Multi-target OSINT correlation across ${uniqueSeeds.map((s) => s.target).slice(0, 4).join(', ')}`,
      seeds: uniqueSeeds,
      investigations: combinedInvestigations,
    });

    if (failedSeeds.length > 0) {
      graph.missingInformation = [
        ...graph.missingInformation,
        ...failedSeeds.map((f) => `Seed investigation failure: ${f}`),
      ];
    }

    if (runAi) {
      graph = {
        ...graph,
        aiAnalysis: await analyzeCorrelationWithGemini(graph),
      };
      saveStoredCorrelation(graph);
    }

    res.json(graph);
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Failed to execute correlation analysis.',
    });
  }
});

const CorrelationExpandBodySchema = z.object({
  correlationId: z.string().trim().min(1).max(128).optional(),
  graph: z.unknown().optional(),
  target: z.string().trim().min(1).max(512),
  targetType: z.enum(['domain', 'ip', 'url', 'email', 'username']),
  runAi: z.boolean().optional().default(false),
});

app.post('/api/correlation/expand', rateLimit, async (req, res) => {
  const parsed = CorrelationExpandBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid expansion request.' });
    return;
  }

  const { correlationId, graph: suppliedGraph, target, targetType, runAi } = parsed.data;
  const baseGraph =
    (correlationId ? getStoredCorrelation(correlationId) : undefined) ||
    (suppliedGraph && typeof suppliedGraph === 'object' && Array.isArray((suppliedGraph as CorrelationGraphResult).investigations)
      ? (suppliedGraph as CorrelationGraphResult)
      : undefined);

  if (!baseGraph) {
    res.status(404).json({ error: 'Correlation workspace not found. Run or re-submit the correlation graph first.' });
    return;
  }

  try {
    const normalized = validateSeedTarget(targetType, target);
    const freshInv = await runModuleForSeed({ targetType, target: normalized });
    const nextInvestigations = [...baseGraph.investigations, freshInv];
    const nextSeeds = [...baseGraph.seeds, { target: normalized, targetType }];
    const uniqueSeeds = [...new Map(nextSeeds.map((s) => [`${s.targetType}:${s.target.toLowerCase()}`, s])).values()];

    let updated = buildCorrelationGraphFromInvestigations({
      id: baseGraph.id,
      objective: baseGraph.objective,
      seeds: uniqueSeeds,
      investigations: nextInvestigations,
      createdAt: baseGraph.createdAt,
      previousGraph: baseGraph,
    });

    if (runAi) {
      updated = {
        ...updated,
        aiAnalysis: await analyzeCorrelationWithGemini(updated),
      };
      saveStoredCorrelation(updated);
    }

    res.json(updated);
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Node expansion failed.',
    });
  }
});

app.post('/api/correlation/ai-analyze', rateLimit, async (req, res) => {
  const correlationId = typeof req.body?.correlationId === 'string' ? req.body.correlationId.trim() : '';
  const suppliedGraph = req.body?.graph as CorrelationGraphResult | undefined;
  const targetGraph =
    (correlationId ? getStoredCorrelation(correlationId) : undefined) ||
    (suppliedGraph && Array.isArray(suppliedGraph.nodes) && Array.isArray(suppliedGraph.edges)
      ? suppliedGraph
      : undefined);

  if (!targetGraph) {
    res.status(404).json({ error: 'Correlation graph payload not found.' });
    return;
  }

  const aiAnalysis = await analyzeCorrelationWithGemini(targetGraph);
  const updated: CorrelationGraphResult = {
    ...targetGraph,
    updatedAt: new Date().toISOString(),
    aiAnalysis,
  };
  saveStoredCorrelation(updated);
  res.json(updated);
});

app.get('/api/correlation/:id', (req, res) => {
  const id = req.params.id?.trim();
  const stored = id ? getStoredCorrelation(id) : undefined;
  if (!stored) {
    res.status(404).json({ error: 'Correlation investigation not found in active server cache.' });
    return;
  }
  res.json(stored);
});

app.post('/api/correlation/export/pdf', (req, res) => {
  const correlationId = typeof req.body?.correlationId === 'string' ? req.body.correlationId.trim() : '';
  const suppliedGraph = req.body?.graph as CorrelationGraphResult | undefined;
  const graphSnapshotDataUrl =
    typeof req.body?.graphSnapshotDataUrl === 'string' ? req.body.graphSnapshotDataUrl : null;

  const targetGraph =
    (correlationId ? getStoredCorrelation(correlationId) : undefined) ||
    (suppliedGraph && Array.isArray(suppliedGraph.nodes) && Array.isArray(suppliedGraph.edges)
      ? suppliedGraph
      : undefined);

  if (!targetGraph) {
    res.status(404).json({ error: 'Correlation data not provided or not found.' });
    return;
  }

  if (
    graphSnapshotDataUrl &&
    !/^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(graphSnapshotDataUrl)
  ) {
    res.status(400).json({ error: 'Invalid graph snapshot image format.' });
    return;
  }

  const pdfBuffer = generateCorrelationPdfBuffer(targetGraph, graphSnapshotDataUrl);
  const safeId = targetGraph.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64);
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="osintx-correlation-${safeId}.pdf"`);
  res.send(pdfBuffer);
});

app.get('/api/sources', (_req, res) => {
  res.json({
    generatedAt: new Date().toISOString(),
    adapters: getSourceRegistrySnapshot(),
  });
});

app.post('/api/workspace/synthesize', (req, res) => {
  const rawInvestigations = Array.isArray(req.body?.investigations) ? req.body.investigations : [];
  const rawGraphs = Array.isArray(req.body?.graphs) ? req.body.graphs : [];

  const validInvestigations = rawInvestigations.filter(isValidInvestigationObject).slice(0, 40);
  const validGraphs = rawGraphs.filter(
    (g: unknown): g is CorrelationGraphResult =>
      Boolean(g && typeof g === 'object' && Array.isArray((g as CorrelationGraphResult).nodes))
  ).slice(0, 10);

  const bundle = buildEvidenceBundle({
    investigations: validInvestigations,
    graphs: validGraphs,
  });

  const resolutionCandidates = buildEntityResolutionCandidates({
    investigations: validInvestigations,
    graphs: validGraphs,
    evidence: bundle.evidence,
  });

  const qualityAssessment = assessIntelligenceQuality({
    investigations: validInvestigations,
    graphs: validGraphs,
    resolutionCandidates,
  });

  res.json({
    ...bundle,
    resolutionCandidates,
    qualityAssessment,
  });
});

app.post('/api/historical', rateLimit, async (req, res) => {
  const targetType = req.body?.targetType === 'url' ? 'url' : 'domain';
  const rawTarget = typeof req.body?.target === 'string' ? req.body.target : '';

  const parsed =
    targetType === 'url' ? UrlSchema.safeParse(rawTarget) : DomainSchema.safeParse(rawTarget);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid domain or URL for historical lookup.' });
    return;
  }

  try {
    const result = await lookupHistoricalIntelligence(parsed.data, targetType);
    res.json(result);
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Historical archive lookup failed.',
    });
  }
});

const GeocodeQuerySchema = z.object({
  query: z.string().trim().min(2).max(240),
});

const ReverseGeocodeSchema = z.object({
  latitude: z.number().min(-90).max(90),
  longitude: z.number().min(-180).max(180),
});

app.post('/api/geo/geocode', rateLimit, async (req, res) => {
  const parsed = GeocodeQuerySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Provide a valid location or address query.' });
    return;
  }
  try {
    const result = await geocodeAddressQuery(parsed.data.query);
    res.json(result);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Failed to geocode location.';
    const status = msg.includes('not configured')
      ? 503
      : /quota|rate limit/i.test(msg)
        ? 429
        : msg.includes('No geographic location')
          ? 404
          : 502;
    res.status(status).json({ error: msg });
  }
});

app.post('/api/geo/reverse', rateLimit, async (req, res) => {
  const parsed = ReverseGeocodeSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Provide valid latitude and longitude coordinates.' });
    return;
  }
  try {
    const result = await reverseGeocodeCoordinates(parsed.data.latitude, parsed.data.longitude);
    res.json(result);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Failed to reverse geocode coordinates.';
    const status = msg.includes('not configured')
      ? 503
      : /quota|rate limit/i.test(msg)
        ? 429
        : msg.includes('No geographic location')
          ? 404
          : 502;
    res.status(status).json({ error: msg });
  }
});

app.post('/api/ai/chat', rateLimit, async (req, res) => {
  const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
  if (!question || question.length > 1000) {
    res.status(400).json({ error: 'Provide an analyst question between 1 and 1000 characters.' });
    return;
  }

  const rawInvestigations = Array.isArray(req.body?.investigations) ? req.body.investigations : [];
  const rawGraphs = Array.isArray(req.body?.graphs) ? req.body.graphs : [];
  const history = Array.isArray(req.body?.history)
    ? req.body.history
        .filter((h: unknown) => Boolean(h && typeof h === 'object' && typeof (h as { content?: string }).content === 'string'))
        .slice(-8)
        .map((h: { role?: string; content: string }) => ({
          role: h.role === 'assistant' ? ('assistant' as const) : ('user' as const),
          content: h.content,
        }))
    : [];

  const validInvestigations = rawInvestigations.filter(isValidInvestigationObject).slice(0, 30);
  const validGraphs = rawGraphs
    .filter((g: unknown): g is CorrelationGraphResult =>
      Boolean(g && typeof g === 'object' && Array.isArray((g as CorrelationGraphResult).nodes))
    )
    .slice(0, 6);

  const bundle = buildEvidenceBundle({
    investigations: validInvestigations,
    graphs: validGraphs,
  });
  const resolutionCandidates = buildEntityResolutionCandidates({
    investigations: validInvestigations,
    graphs: validGraphs,
    evidence: bundle.evidence,
  });
  const qualityAssessment = assessIntelligenceQuality({
    investigations: validInvestigations,
    graphs: validGraphs,
    resolutionCandidates,
  });

  const answer = await askAiAssistant({
    question,
    history,
    caseContext: {
      caseTitle: typeof req.body?.caseTitle === 'string' ? req.body.caseTitle.slice(0, 160) : undefined,
      investigations: validInvestigations,
      evidence: bundle.evidence,
      resolutionCandidates,
      qualityAssessment,
      graphs: validGraphs,
    },
  });

  res.json(answer);
});

const MonitorCheckBodySchema = z.object({
  target: z.string().trim().min(1).max(512),
  targetType: z.enum(['domain', 'ip', 'url', 'email', 'username']),
  previousSnapshotJson: z.string().max(16_000).nullable().optional(),
  previousHash: z.string().max(128).nullable().optional(),
});

app.post('/api/monitors/check', requireFirebaseAuth, rateLimit, async (req: AuthenticatedRequest, res) => {
  const parsed = MonitorCheckBodySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid monitor check payload.' });
    return;
  }
  try {
    const normalizedTarget = validateSeedTarget(parsed.data.targetType, parsed.data.target);
    const outcome = await runMonitoringCheck({
      target: normalizedTarget,
      targetType: parsed.data.targetType,
      previousSnapshotJson: parsed.data.previousSnapshotJson,
      previousHash: parsed.data.previousHash,
    });
    res.json({
      ...outcome,
      checkedByUid: req.firebaseUser?.uid || null,
    });
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Monitoring diff check failed.',
    });
  }
});

app.post('/api/cases/export/pdf', (req, res) => {
  const caseId = typeof req.body?.caseId === 'string' ? req.body.caseId.trim() : `case_${Date.now()}`;
  const caseTitle = typeof req.body?.caseTitle === 'string' ? req.body.caseTitle.trim() : 'OSINTX Case Investigation';
  const objective = typeof req.body?.objective === 'string' ? req.body.objective.trim() : 'Multi-source public intelligence investigation';
  const status = typeof req.body?.status === 'string' ? req.body.status.trim() : 'open';
  const priority = typeof req.body?.priority === 'string' ? req.body.priority.trim() : 'medium';
  const executiveSummary = typeof req.body?.executiveSummary === 'string' ? req.body.executiveSummary.trim() : '';
  const graphSnapshotDataUrl =
    typeof req.body?.graphSnapshotDataUrl === 'string' ? req.body.graphSnapshotDataUrl : null;

  if (graphSnapshotDataUrl && !/^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(graphSnapshotDataUrl)) {
    res.status(400).json({ error: 'Invalid graph snapshot image format.' });
    return;
  }

  const rawInvestigations = Array.isArray(req.body?.investigations) ? req.body.investigations : [];
  const rawGraphs = Array.isArray(req.body?.graphs) ? req.body.graphs : [];
  const validInvestigations = rawInvestigations.filter(isValidInvestigationObject).slice(0, 40);
  const validGraphs = rawGraphs
    .filter((g: unknown): g is CorrelationGraphResult =>
      Boolean(g && typeof g === 'object' && Array.isArray((g as CorrelationGraphResult).nodes))
    )
    .slice(0, 8);

  const bundle = buildEvidenceBundle({
    investigations: validInvestigations,
    graphs: validGraphs,
  });
  const resolutions = buildEntityResolutionCandidates({
    investigations: validInvestigations,
    graphs: validGraphs,
    evidence: bundle.evidence,
  });
  const quality = assessIntelligenceQuality({
    investigations: validInvestigations,
    graphs: validGraphs,
    resolutionCandidates: resolutions,
  });

  const pdfBuffer = generateCasePdfBuffer({
    caseId,
    caseTitle,
    objective,
    status,
    priority,
    executiveSummary,
    investigations: validInvestigations,
    evidence: bundle.evidence,
    resolutions,
    timeline: bundle.timeline,
    quality,
    graphSnapshotDataUrl,
  });

  const safeId = caseId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 64);
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="osintx-case-${safeId}.pdf"`);
  res.send(pdfBuffer);
});

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(path.join(__dirname, 'dist', 'index.html'));

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(__dirname, 'dist');
    const distIndexPath = path.join(distDir, 'index.html');
    const serverIndexHtml = fs
      .readFileSync(distIndexPath, 'utf8')
      .replace(/(src|href)="\.\/assets\//g, '$1="/assets/');

    app.use('/api', (_req, res) => {
      res.status(404).json({ error: 'API endpoint not found.' });
    });
    app.use(express.static(distDir, { index: false }));
    app.get('*', (req, res) => {
      if (/\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|json)$/i.test(req.path)) {
        res.status(404).end();
        return;
      }
      res.type('html').send(serverIndexHtml);
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`OSINTX server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
