import 'dotenv/config';
import express from 'express';
import type { Request, Response } from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { Readable } from 'stream';
import type { ReadableStream as WebReadableStream } from 'stream/web';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = 3000;

app.use(express.json({ limit: '2mb' }));

app.use((req, res, next) => {
  const origin = String(req.headers.origin || '').trim();
  if (origin && isSameOriginRequest(req)) {
    res.header('Access-Control-Allow-Origin', origin);
    res.header('Access-Control-Allow-Credentials', 'true');
    res.header('Vary', 'Origin');
  }
  res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Range, X-Session-Id, Authorization');
  res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }
  next();
});

const SESSION_COOKIE_NAME = 'l2r_remember_token';
const DEVICE_COOKIE_NAME = 'l2r_device_id';
const REMEMBER_ME_MAX_AGE_SECS = 30 * 24 * 60 * 60; // 30 days
const SHORT_SESSION_MAX_AGE_SECS = 24 * 60 * 60; // 24 hours when Remember Me is off
const DEVICE_COOKIE_MAX_AGE_SECS = 365 * 24 * 60 * 60; // 1 year device identifier
const SESSION_TOKEN_SECRET = String(process.env.SESSION_TOKEN_SECRET || '').trim() || crypto.randomBytes(32).toString('hex');

const VIDYAGRAM_SITE_URL = String(process.env.VIDYAGRAM_SITE_URL || 'https://www.vidyagram.online')
  .trim()
  .replace(/\/+$/, '');
const VIDYAGRAM_API_BASE = String(process.env.VIDYAGRAM_API_BASE || 'https://backend.vidyagramar.com/api')
  .trim()
  .replace(/\/+$/, '');
const VIDYAGRAM_CUSTOMER_ID = Number(process.env.VIDYAGRAM_CUSTOMER_ID || 781);

const UPSTREAM_HEADERS = {
  'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
  Origin: VIDYAGRAM_SITE_URL,
  Referer: `${VIDYAGRAM_SITE_URL}/`,
  Accept: 'application/json, text/plain, */*'
};

const DATA_DIR = path.join(__dirname, '.data');
const USER_STORE_FILE = path.join(DATA_DIR, 'user_store.json');

interface SessionRecord {
  sessionId: string;
  deviceId: string;
  userId: string;
  loginId: string;
  firstName: string;
  token: string;
  enrolledIds: string[];
  rememberMe: boolean;
  createdAt: string;
  expiresAt: string;
  lastActiveAt?: string;
}

interface SessionJwtPayload {
  sub: string;
  sid: string;
  did: string;
  rm: boolean;
  iat: number;
  exp: number;
}

interface BatchVideoRecord {
  id: string;
  batchId: string;
  sourceCourseId: string;
  parentId: string;
  title: string;
  materialType: 'VIDEO' | 'AUDIO';
  thumbnail: string;
  durationSecs: string;
  eventDate: string;
  teacherName: string;
  ytUrl: string;
  directUrl: string;
  pdfUrl: string;
  classPdfs: Array<{ id: string; title: string; pdf_link: string; sizeBytes: number }>;
  liveStatus: number;
  updatedAt: string;
}

interface StoredBatchRecord extends NormalizedBatch {
  addedAt: string;
  updatedAt: string;
}

interface PersistedUserStore {
  sessions: Record<string, SessionRecord>;
  enrolledByUser: Record<string, string[]>;
  batchCatalog: Record<string, StoredBatchRecord>;
  batchUsers: Record<string, string[]>;
  userBatches: Record<string, string[]>;
  batchVideos: Record<string, Record<string, BatchVideoRecord>>;
}

function getRequestHost(req: Request): string {
  const fwd = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim();
  return (fwd || String(req.headers.host || '')).toLowerCase();
}

function isSameOriginRequest(req: Request): boolean {
  const origin = String(req.headers.origin || '').trim();
  if (!origin) return true;
  try {
    const parsed = new URL(origin);
    const reqHost = getRequestHost(req);
    return Boolean(reqHost) && parsed.host.toLowerCase() === reqHost;
  } catch {
    return false;
  }
}

function isCsrfSafeMutation(req: Request): boolean {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return true;
  const origin = String(req.headers.origin || '').trim();
  if (origin) return isSameOriginRequest(req);
  return Boolean(req.headers['x-requested-with'] || req.headers['x-session-id'] || req.headers.authorization);
}

function parseCookies(req: Request): Record<string, string> {
  const raw = String(req.headers.cookie || '');
  const out: Record<string, string> = {};
  if (!raw) return out;
  for (const part of raw.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (!key) continue;
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function base64UrlDecode(input: string): string {
  const b64 = input.replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  return Buffer.from(b64 + pad, 'base64').toString('utf8');
}

function signSessionJwt(payload: SessionJwtPayload): string {
  const headerB64 = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadB64 = base64UrlEncode(JSON.stringify(payload));
  const unsigned = `${headerB64}.${payloadB64}`;
  const sig = crypto
    .createHmac('sha256', SESSION_TOKEN_SECRET)
    .update(unsigned)
    .digest();
  return `${unsigned}.${base64UrlEncode(sig)}`;
}

function verifySessionJwt(token: string): SessionJwtPayload | null {
  const parts = String(token || '').trim().split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  if (!headerB64 || !payloadB64 || !sigB64) return null;

  try {
    const header = JSON.parse(base64UrlDecode(headerB64)) as { alg?: string; typ?: string };
    if (header.alg !== 'HS256') return null;

    const unsigned = `${headerB64}.${payloadB64}`;
    const expectedSig = base64UrlEncode(
      crypto.createHmac('sha256', SESSION_TOKEN_SECRET).update(unsigned).digest()
    );
    const sigBuf = Buffer.from(sigB64, 'utf8');
    const expBuf = Buffer.from(expectedSig, 'utf8');
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }

    const payload = JSON.parse(base64UrlDecode(payloadB64)) as Partial<SessionJwtPayload>;
    if (!payload.sub || !payload.sid || !payload.did || typeof payload.exp !== 'number') {
      return null;
    }
    if (payload.exp <= Math.floor(Date.now() / 1000)) {
      return null;
    }
    return {
      sub: String(payload.sub),
      sid: String(payload.sid),
      did: String(payload.did),
      rm: Boolean(payload.rm),
      iat: Number(payload.iat || 0),
      exp: payload.exp
    };
  } catch {
    return null;
  }
}

function appendHttpOnlyCookie(res: Response, name: string, value: string, maxAgeSecs?: number) {
  const attrs = [
    `${name}=${encodeURIComponent(value)}`,
    'Path=/',
    'HttpOnly',
    'Secure',
    'SameSite=None',
    'Partitioned'
  ];
  if (typeof maxAgeSecs === 'number') {
    attrs.push(`Max-Age=${Math.max(0, Math.floor(maxAgeSecs))}`);
    attrs.push(`Expires=${new Date(Date.now() + maxAgeSecs * 1000).toUTCString()}`);
  }
  res.append('Set-Cookie', attrs.join('; '));
}

function clearSessionCookie(res: Response) {
  appendHttpOnlyCookie(res, SESSION_COOKIE_NAME, '', 0);
}

function getOrCreateDeviceId(req: Request): string {
  const cookies = parseCookies(req);
  const existing = String(cookies[DEVICE_COOKIE_NAME] || '').trim();
  if (/^[a-zA-Z0-9_-]{16,100}$/.test(existing)) {
    return existing;
  }
  return crypto.randomUUID();
}

function setSessionCookies(res: Response, session: SessionRecord) {
  const nowSec = Math.floor(Date.now() / 1000);
  const expMs = Date.parse(session.expiresAt);
  const expSec = Number.isNaN(expMs)
    ? nowSec + (session.rememberMe ? REMEMBER_ME_MAX_AGE_SECS : SHORT_SESSION_MAX_AGE_SECS)
    : Math.floor(expMs / 1000);

  const jwt = signSessionJwt({
    sub: session.userId,
    sid: session.sessionId,
    did: session.deviceId,
    rm: session.rememberMe,
    iat: nowSec,
    exp: expSec
  });

  // 30-day persistent cookie when Remember Me is enabled; browser session cookie otherwise
  appendHttpOnlyCookie(
    res,
    SESSION_COOKIE_NAME,
    jwt,
    session.rememberMe ? Math.max(0, expSec - nowSec) : undefined
  );
  // Independent persistent device ID so re-login on the same device replaces only its own session
  appendHttpOnlyCookie(res, DEVICE_COOKIE_NAME, session.deviceId, DEVICE_COOKIE_MAX_AGE_SECS);
}

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function loadUserStore(): PersistedUserStore {
  try {
    if (fs.existsSync(USER_STORE_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(USER_STORE_FILE, 'utf8')) as Partial<PersistedUserStore>;
      return {
        sessions: parsed.sessions && typeof parsed.sessions === 'object' ? parsed.sessions : {},
        enrolledByUser: parsed.enrolledByUser && typeof parsed.enrolledByUser === 'object' ? parsed.enrolledByUser : {},
        batchCatalog: parsed.batchCatalog && typeof parsed.batchCatalog === 'object' ? parsed.batchCatalog : {},
        batchUsers: parsed.batchUsers && typeof parsed.batchUsers === 'object' ? parsed.batchUsers : {},
        userBatches: parsed.userBatches && typeof parsed.userBatches === 'object' ? parsed.userBatches : {},
        batchVideos: parsed.batchVideos && typeof parsed.batchVideos === 'object' ? parsed.batchVideos : {}
      };
    }
  } catch (err) {
    console.warn('Could not load session store:', (err as Error).message);
  }
  return { sessions: {}, enrolledByUser: {}, batchCatalog: {}, batchUsers: {}, userBatches: {}, batchVideos: {} };
}

const userStore: PersistedUserStore = loadUserStore();

function saveUserStore() {
  try {
    ensureDataDir();
    fs.writeFileSync(USER_STORE_FILE, JSON.stringify(userStore, null, 2), 'utf8');
  } catch (err) {
    console.warn('Could not persist session store:', (err as Error).message);
  }
}

function isSessionExpired(session: SessionRecord): boolean {
  if (!session.expiresAt) return false;
  const expMs = Date.parse(session.expiresAt);
  return !Number.isNaN(expMs) && expMs <= Date.now();
}

function pruneExpiredSessions() {
  let changed = false;
  for (const [sid, sess] of Object.entries(userStore.sessions)) {
    if (!sess || isSessionExpired(sess)) {
      delete userStore.sessions[sid];
      clearSessionCaches(sid);
      changed = true;
    }
  }
  if (changed) saveUserStore();
}

function resolveSessionDetailsFromReq(req: Request): {
  session: SessionRecord | null;
  reason: 'ok' | 'missing' | 'expired' | 'invalid';
} {
  const cookies = parseCookies(req);
  const cookieToken = String(cookies[SESSION_COOKIE_NAME] || '').trim();

  if (cookieToken) {
    const payload = verifySessionJwt(cookieToken);
    if (!payload) {
      return { session: null, reason: 'expired' };
    }
    const stored = userStore.sessions[payload.sid];
    if (!stored) {
      return { session: null, reason: 'invalid' };
    }
    if (isSessionExpired(stored)) {
      invalidateSession(stored);
      return { session: null, reason: 'expired' };
    }
    if (stored.userId !== payload.sub || (stored.deviceId && stored.deviceId !== payload.did)) {
      return { session: null, reason: 'invalid' };
    }
    return { session: stored, reason: 'ok' };
  }

  // Fallback to explicit Authorization Bearer / X-Session-Id / session_id (still device-scoped & expiry-checked)
  const authHeader = String(req.headers.authorization || '').trim();
  const bearerToken = /^Bearer\s+/i.test(authHeader) ? authHeader.replace(/^Bearer\s+/i, '').trim() : '';
  if (bearerToken) {
    const payload = verifySessionJwt(bearerToken);
    if (!payload) return { session: null, reason: 'expired' };
    const stored = userStore.sessions[payload.sid];
    if (!stored || isSessionExpired(stored) || stored.userId !== payload.sub) {
      return { session: null, reason: 'expired' };
    }
    return { session: stored, reason: 'ok' };
  }

  const sessionId = String(
    req.headers['x-session-id'] ||
      req.query.session_id ||
      (req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>).sessionId : '') ||
      ''
  ).trim();
  if (!sessionId) return { session: null, reason: 'missing' };

  const stored = userStore.sessions[sessionId];
  if (!stored) return { session: null, reason: 'invalid' };
  if (isSessionExpired(stored)) {
    invalidateSession(stored);
    return { session: null, reason: 'expired' };
  }
  return { session: stored, reason: 'ok' };
}

function resolveSessionFromReq(req: Request): SessionRecord | null {
  return resolveSessionDetailsFromReq(req).session;
}

function serializePublicSession(session: SessionRecord) {
  return {
    sessionId: session.sessionId,
    deviceId: session.deviceId,
    userId: session.userId,
    loginId: session.loginId,
    firstName: session.firstName,
    syncedAt: session.createdAt,
    expiresAt: session.expiresAt,
    rememberMe: Boolean(session.rememberMe)
  };
}

function buildAuthHeaders(session: SessionRecord): Record<string, string> {
  const headers: Record<string, string> = { ...UPSTREAM_HEADERS };
  if (session.token) {
    headers.Authorization = `Bearer ${session.token}`;
  }
  return headers;
}

function decodeJwtPayload(token: string): Record<string, unknown> | null {
  try {
    const parts = token.split('.');
    if (parts.length < 2) return null;
    const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const json = Buffer.from(b64, 'base64').toString('utf8');
    return JSON.parse(json) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function isTokenNearExpiry(token: string): boolean {
  const payload = decodeJwtPayload(token);
  const exp = Number(payload?.exp || 0);
  if (!exp) return false;
  return exp * 1000 <= Date.now() + 1000 * 60 * 60 * 3; // within 3 hours of expiry (matches vidyagram.online)
}

const myCoursesCache = new Map<string, { batches: NormalizedBatch[]; fetchedAt: number }>();
// Playback cache is keyed by `${batchId}_${videoId}` (shared across verified enrolled members of the same batch)
const playbackCache = new Map<
  string,
  { streamUrl: string; streamType: 'hls' | 'mp4'; title: string; batchId: string; videoId: string; expiresAtMs: number }
>();

function clearSessionCaches(sessionId: string) {
  if (!sessionId) return;
  myCoursesCache.delete(sessionId);
}

function invalidateSession(session: SessionRecord) {
  delete userStore.sessions[session.sessionId];
  clearSessionCaches(session.sessionId);
  saveUserStore();
}

function upsertBatchCatalog(batches: NormalizedBatch[]): boolean {
  if (!Array.isArray(batches) || batches.length === 0) return false;
  let changed = false;
  const nowIso = new Date().toISOString();
  for (const batch of batches) {
    const id = String(batch.id || '').trim();
    if (!id) continue;
    const prev = userStore.batchCatalog[id];
    const nextTitle = String(batch.title || prev?.title || `Batch ${id}`).trim();
    const nextThumb = String(batch.thumbnail || prev?.thumbnail || '').trim();
    const nextCategory = batch.category || prev?.category;
    const nextTag = batch.tag || prev?.tag;
    if (
      !prev ||
      prev.title !== nextTitle ||
      prev.thumbnail !== nextThumb ||
      prev.category !== nextCategory ||
      prev.tag !== nextTag
    ) {
      userStore.batchCatalog[id] = {
        id,
        title: nextTitle,
        thumbnail: nextThumb,
        ...(nextCategory ? { category: nextCategory } : {}),
        ...(nextTag ? { tag: nextTag } : {}),
        addedAt: prev?.addedAt || nowIso,
        updatedAt: nowIso
      };
      changed = true;
    }
  }
  return changed;
}

function getGlobalCatalogIds(): string[] {
  const ids = new Set<string>();
  for (const id of Object.keys(userStore.batchCatalog)) {
    const clean = String(id || '').trim();
    if (clean) ids.add(clean);
  }
  for (const id of Object.keys(userStore.batchVideos)) {
    const clean = String(id || '').trim();
    if (clean) ids.add(clean);
  }
  return Array.from(ids);
}

// Automatically enroll an authenticated user into all batches in the global catalog
// (and optionally an additional batch ID they just opened).
function enrollUserInGlobalCatalog(userId: string, extraBatchId?: string): string[] {
  const cleanUserId = String(userId || '').trim();
  const catalogIds = getGlobalCatalogIds();
  if (extraBatchId) {
    const cleanExtra = String(extraBatchId || '').trim();
    if (cleanExtra && !catalogIds.includes(cleanExtra)) {
      catalogIds.push(cleanExtra);
    }
  }
  if (!cleanUserId || catalogIds.length === 0) return catalogIds;

  let changed = false;
  const prevBatchIds = Array.isArray(userStore.userBatches[cleanUserId]) ? userStore.userBatches[cleanUserId] : [];
  const mergedSet = new Set<string>(prevBatchIds);
  for (const bId of catalogIds) {
    if (!mergedSet.has(bId)) {
      mergedSet.add(bId);
      changed = true;
    }
    const members = Array.isArray(userStore.batchUsers[bId]) ? userStore.batchUsers[bId] : [];
    if (!members.includes(cleanUserId)) {
      userStore.batchUsers[bId] = [...members, cleanUserId];
      changed = true;
    }
  }
  if (changed) {
    userStore.userBatches[cleanUserId] = Array.from(mergedSet);
    scheduleUserStoreSave();
  }
  return Array.from(mergedSet);
}

// Permanent & additive Batch <-> User sync:
// Every batch imported by any user is stored in the shared global catalog and
// automatically available to all authenticated users.
function syncUserBatchEnrollments(userId: string, batches: NormalizedBatch[] | string[]) {
  const cleanUserId = String(userId || '').trim();
  if (!cleanUserId) return;

  const isObjList = Array.isArray(batches) && batches.length > 0 && typeof batches[0] === 'object';
  let changed = isObjList ? upsertBatchCatalog(batches as NormalizedBatch[]) : false;

  const incomingIds = (isObjList
    ? (batches as NormalizedBatch[]).map((b) => String(b.id || '').trim())
    : (batches as string[]).map((id) => String(id || '').trim())
  ).filter(Boolean);

  const allIds = Array.from(new Set([...incomingIds, ...getGlobalCatalogIds()]));
  if (allIds.length === 0) {
    if (changed) saveUserStore();
    return;
  }

  const prevBatchIds = Array.isArray(userStore.userBatches[cleanUserId]) ? userStore.userBatches[cleanUserId] : [];
  const mergedSet = new Set<string>(prevBatchIds);
  for (const bId of allIds) {
    if (!mergedSet.has(bId)) {
      mergedSet.add(bId);
      changed = true;
    }
    const members = Array.isArray(userStore.batchUsers[bId]) ? userStore.batchUsers[bId] : [];
    if (!members.includes(cleanUserId)) {
      userStore.batchUsers[bId] = [...members, cleanUserId];
      changed = true;
    }
  }

  const mergedList = Array.from(mergedSet);
  if (mergedList.length !== prevBatchIds.length || changed) {
    userStore.userBatches[cleanUserId] = mergedList;
    saveUserStore();
  }
}

// Build the shared global batch catalog visible to ALL authenticated users:
// live upstream batches for the active session merged with every batch permanently stored in batchCatalog.
function getGlobalBatches(liveBatches: NormalizedBatch[] = []): NormalizedBatch[] {
  const seen = new Set<string>();
  const out: NormalizedBatch[] = [];

  for (const b of liveBatches) {
    const id = String(b?.id || '').trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    out.push(b);
  }

  for (const saved of Object.values(userStore.batchCatalog)) {
    const id = String(saved?.id || '').trim();
    if (!id || seen.has(id)) continue;
    seen.add(id);
    out.push({
      id: saved.id,
      title: saved.title,
      thumbnail: saved.thumbnail,
      ...(saved.category ? { category: saved.category } : {}),
      ...(saved.tag ? { tag: saved.tag } : {})
    });
  }

  return out;
}

function getPermanentBatchesForUser(_userId: string, liveBatches: NormalizedBatch[] = []): NormalizedBatch[] {
  return getGlobalBatches(liveBatches);
}

function isBatchInGlobalCatalog(batchId: string): boolean {
  const b = String(batchId || '').trim();
  if (!b) return false;
  return Boolean(userStore.batchCatalog[b] || userStore.batchVideos[b]);
}

function isUserEnrolledInBatchLocal(userId: string, batchId: string): boolean {
  const u = String(userId || '').trim();
  const b = String(batchId || '').trim();
  if (!u || !b) return false;
  if (isBatchInGlobalCatalog(b)) return true;
  const fromUser = userStore.userBatches[u];
  if (Array.isArray(fromUser) && fromUser.includes(b)) return true;
  const fromBatch = userStore.batchUsers[b];
  if (Array.isArray(fromBatch) && fromBatch.includes(u)) return true;
  return false;
}

let batchVideosSaveTimer: ReturnType<typeof setTimeout> | null = null;
function scheduleUserStoreSave() {
  if (batchVideosSaveTimer) return;
  batchVideosSaveTimer = setTimeout(() => {
    batchVideosSaveTimer = null;
    saveUserStore();
  }, 500);
}

function upsertBatchVideo(batchId: string, record: BatchVideoRecord) {
  const b = String(batchId || '').trim();
  const v = String(record.id || '').trim();
  if (!b || !v) return;
  if (!userStore.batchVideos[b] || typeof userStore.batchVideos[b] !== 'object') {
    userStore.batchVideos[b] = {};
  }
  const existing = userStore.batchVideos[b][v];
  userStore.batchVideos[b][v] = {
    ...record,
    batchId: b,
    ytUrl: record.ytUrl || existing?.ytUrl || '',
    directUrl: record.directUrl || existing?.directUrl || '',
    pdfUrl: record.pdfUrl || existing?.pdfUrl || '',
    classPdfs: record.classPdfs.length > 0 ? record.classPdfs : (existing?.classPdfs || [])
  };
  scheduleUserStoreSave();
}

function getBatchVideoRecord(batchId: string, videoId: string): BatchVideoRecord | null {
  const b = String(batchId || '').trim();
  const v = String(videoId || '').trim();
  if (!b || !v) return null;
  return userStore.batchVideos[b]?.[v] || null;
}

function findEnrolledBatchVideoRecord(_userId: string, videoId: string): BatchVideoRecord | null {
  for (const map of Object.values(userStore.batchVideos)) {
    if (!map) continue;
    const rec = map[videoId];
    if (rec) return rec;
  }
  return null;
}

function listBatchMediaItems(batchId: string) {
  const map = userStore.batchVideos[String(batchId || '').trim()];
  if (!map) return [];
  return Object.values(map).map((rec) => ({
    id: rec.id,
    course_id: rec.batchId,
    parent_id: rec.parentId || '-1',
    Title: rec.title,
    title: rec.title,
    material_type: rec.materialType || 'VIDEO',
    type: rec.materialType || 'VIDEO',
    thumbnail: rec.thumbnail || '',
    duration: '',
    duration_in_secs: rec.durationSecs || '0',
    event_date: rec.eventDate || '',
    teacherName: rec.teacherName || '',
    pdf_link: rec.pdfUrl || '',
    class_pdfs: rec.classPdfs || [],
    live_status: rec.liveStatus ?? 0
  }));
}

function findBatchIdForPdf(rawUrl: string, _userId: string): string {
  const courseMatch = rawUrl.match(/\/courses\/([^/]+)\/pdfs\//i);
  if (courseMatch?.[1]) {
    try {
      return decodeURIComponent(courseMatch[1]);
    } catch {
      return courseMatch[1];
    }
  }
  for (const [bId, map] of Object.entries(userStore.batchVideos)) {
    if (!map) continue;
    for (const rec of Object.values(map)) {
      if (rec.pdfUrl === rawUrl || rec.classPdfs.some((p) => p.pdf_link === rawUrl)) {
        return bId;
      }
    }
  }
  return '';
}

// Return active server-side sessions to resolve upstream global catalog content when a user's own
// upstream token lacks access. Prioritizes users known to own the batch, then any other active session.
// Upstream tokens are NEVER exposed to clients.
function findActiveBatchMemberSessions(batchId: string, excludeSessionId: string): SessionRecord[] {
  const memberIds = new Set(userStore.batchUsers[String(batchId || '').trim()] || []);
  const primary: SessionRecord[] = [];
  const fallback: SessionRecord[] = [];
  for (const sess of Object.values(userStore.sessions)) {
    if (!sess || sess.sessionId === excludeSessionId || isSessionExpired(sess) || !sess.token) continue;
    if (memberIds.has(sess.userId)) {
      primary.push(sess);
    } else {
      fallback.push(sess);
    }
  }
  return [...primary, ...fallback];
}

// Global access check for authenticated users:
// Every authenticated user is automatically enrolled in the global catalog and can access any batch
// without per-user 403 ownership blocks. (401 auth checks are still strictly enforced on every route.)
async function verifyBatchAccess(
  session: SessionRecord,
  batchId: string
): Promise<{ allowed: true } | { allowed: false; status: number; sessionExpired?: boolean; error: string }> {
  const cleanBatchId = String(batchId || '').trim();
  if (!cleanBatchId) {
    return { allowed: false, status: 400, error: 'batch_id (course_id) is required.' };
  }

  enrollUserInGlobalCatalog(session.userId, cleanBatchId);
  return { allowed: true };
}

pruneExpiredSessions();

function isUpstreamUnauthorized(
  status: number,
  json?: { state?: unknown; msg?: string; message?: string; error?: string } | null
): boolean {
  if (status === 401 || Number(json?.state) === 401) return true;
  const text = String(json?.msg || json?.message || json?.error || '');
  return /session has been terminated|session expired|invalid token|unauthorized/i.test(text);
}

async function tryRefreshSessionToken(session: SessionRecord, force = false): Promise<boolean> {
  if (!session.token) return false;
  if (!force && !isTokenNearExpiry(session.token)) return true;

  try {
    const res = await fetchWithTimeout(
      `${VIDYAGRAM_API_BASE}/users/refresh-token`,
      {
        method: 'POST',
        headers: buildAuthHeaders(session)
      },
      8000
    );
    const parsed = (await res.json().catch(() => null)) as {
      state?: number;
      msg?: string;
      data?: { token?: string };
    } | null;
    if (isUpstreamUnauthorized(res.status, parsed)) {
      invalidateSession(session);
      return false;
    }
    if (!res.ok) return !force;
    const newToken = String(parsed?.data?.token || '').trim();
    if (newToken) {
      session.token = newToken;
      saveUserStore();
      return true;
    }
    return !force;
  } catch {
    return !force;
  }
}

async function refreshSessionTokenIfNeeded(session: SessionRecord): Promise<boolean> {
  return tryRefreshSessionToken(session, false);
}

async function fetchVidyagramWith401Retry(
  session: SessionRecord,
  url: string,
  buildInit: (headers: Record<string, string>) => RequestInit,
  options: {
    timeoutMs?: number;
    maxRetries?: number;
    label?: string;
    logTextBody?: boolean;
  } = {}
): Promise<globalThis.Response> {
  let res = await fetchWith503Retry(url, buildInit(buildAuthHeaders(session)), options);
  if (res.status === 401) {
    try {
      await res.body?.cancel();
    } catch {}
    const refreshed = await tryRefreshSessionToken(session, true);
    if (refreshed) {
      res = await fetchWith503Retry(url, buildInit(buildAuthHeaders(session)), options);
    }
  }
  return res;
}

const SENSITIVE_PARAM_RE = /^(token|token_path|key|api_key|apikey|auth|authorization|secret|sig|signature|hdnts|policy|key-pair-id|expires|password|otp)$/i;
const SENSITIVE_HEADER_RE = /^(authorization|x-auth-token|cookie|set-cookie|x-api-key|proxy-authorization)$/i;

function sanitizeUrlForLog(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    for (const [k, v] of Array.from(u.searchParams.entries())) {
      if (SENSITIVE_PARAM_RE.test(k)) {
        u.searchParams.set(k, '[REDACTED]');
      } else if (k.toLowerCase() === 'url' && /^https?:\/\//i.test(v)) {
        u.searchParams.set(k, sanitizeUrlForLog(v));
      }
    }
    return u.toString();
  } catch {
    return rawUrl.replace(/([?&](?:token|key|api_key|auth|secret|sig|signature|hdnts|policy|expires|password)=)[^&\s]+/gi, '$1[REDACTED]');
  }
}

function sanitizeHeadersForLog(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((val, key) => {
    out[key] = SENSITIVE_HEADER_RE.test(key) ? '[REDACTED]' : val;
  });
  return out;
}

function sanitizeBodyForLog(text: string, maxLen = 500): string {
  if (!text) return '';
  const redacted = text
    .replace(/("(?:token|access_token|refresh_token|api_key|apikey|secret|password|auth|preAuthToken)"\s*:\s*")[^"]*(")/gi, '$1[REDACTED]$2')
    .replace(/((?:token|key|api_key|auth|secret|sig|signature|hdnts|policy|password)=)[^&\s"']+/gi, '$1[REDACTED]')
    .replace(/(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, '$1[REDACTED]');
  return redacted.length > maxLen ? `${redacted.slice(0, maxLen)}...[truncated]` : redacted;
}

function parseRetryAfterMs(headerVal: string | null): number | null {
  if (!headerVal) return null;
  const trimmed = headerVal.trim();
  if (!trimmed) return null;
  if (/^\d+$/.test(trimmed)) {
    const secs = parseInt(trimmed, 10);
    return secs > 0 ? Math.min(secs * 1000, 15000) : null;
  }
  const dateMs = Date.parse(trimmed);
  if (!Number.isNaN(dateMs)) {
    const diff = dateMs - Date.now();
    return diff > 0 ? Math.min(diff, 15000) : null;
  }
  return null;
}

function waitAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new Error('Aborted'));
    const timer = setTimeout(() => {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error('Aborted'));
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
  });
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit = {},
  timeoutMs = 12000,
  externalSignal?: AbortSignal
): Promise<globalThis.Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) controller.abort();
    else externalSignal.addEventListener('abort', onExternalAbort, { once: true });
  }
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
    if (externalSignal) externalSignal.removeEventListener('abort', onExternalAbort);
  }
}

async function fetchWith503Retry(
  url: string,
  init: RequestInit = {},
  options: {
    timeoutMs?: number;
    maxRetries?: number;
    label?: string;
    logTextBody?: boolean;
    signal?: AbortSignal;
  } = {}
): Promise<globalThis.Response> {
  const {
    timeoutMs = 12000,
    maxRetries = 3,
    label = 'vidyagram',
    logTextBody = false,
    signal
  } = options;
  const safeUrl = sanitizeUrlForLog(url);

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const res = await fetchWithTimeout(url, init, timeoutMs, signal);
    const ct = res.headers.get('content-type') || '';
    const isTextLike = /^(text\/|application\/(json|javascript|xml|vnd\.apple\.mpegurl|x-mpegurl))/i.test(ct) || ct === '';

    if (!res.ok || logTextBody) {
      let bodyLog = '';
      if (isTextLike) {
        try {
          bodyLog = sanitizeBodyForLog(await res.clone().text());
        } catch {
          bodyLog = '[unreadable body]';
        }
      } else {
        bodyLog = `[binary body: ${ct || 'unknown'}]`;
      }
      console.log(`[${label}] attempt=${attempt + 1}/${maxRetries + 1} url=${safeUrl} status=${res.status}`, {
        headers: sanitizeHeadersForLog(res.headers),
        ...(bodyLog ? { body: bodyLog } : {})
      });
    }

    if (res.status !== 503 || attempt >= maxRetries) {
      return res;
    }

    try {
      await res.body?.cancel();
    } catch {}

    const retryAfterHeader = res.headers.get('retry-after');
    const retryAfterMs = parseRetryAfterMs(retryAfterHeader);
    const delayMs = retryAfterMs ?? Math.min(1000 * Math.pow(2, attempt), 8000);
    console.warn(`[${label}] Upstream returned 503 (Retry-After: ${retryAfterHeader || 'none'}). Retrying in ${delayMs}ms...`);
    await waitAbortable(delayMs, signal);
  }

  throw new Error('Exhausted 503 retries');
}

function wrapImgProxy(url?: string): string {
  const u = String(url || '').trim();
  if (!u || !/^https?:\/\//i.test(u)) return '';
  return `/api/img_proxy?url=${encodeURIComponent(u)}`;
}

function extractYoutubeId(raw?: string): string {
  const u = String(raw || '').trim();
  if (!u) return '';
  if (/^[a-zA-Z0-9_-]{11}$/.test(u)) return u;
  const shortMatch = u.match(/youtu\.be\/([a-zA-Z0-9_-]{11})/);
  if (shortMatch) return shortMatch[1];
  const vMatch = u.match(/[?&]v=([a-zA-Z0-9_-]{11})/);
  if (vMatch) return vMatch[1];
  const pathMatch = u.match(/\/(?:embed|live|shorts)\/([a-zA-Z0-9_-]{11})/);
  if (pathMatch) return pathMatch[1];
  return '';
}

interface NormalizedBatch {
  id: string;
  title: string;
  thumbnail: string;
  category?: string;
  tag?: string;
}

function normalizeCourseObject(rawItem: Record<string, unknown>, defaultTag?: string): NormalizedBatch | null {
  const item =
    rawItem.course && typeof rawItem.course === 'object'
      ? (rawItem.course as Record<string, unknown>)
      : rawItem;
  const id = String(item.id || item._id || item.courseId || item.course_id || '').trim();
  if (!id) return null;
  const title = String(item.title || item.name || item.courseName || item.course_name || `Batch ${id}`).trim();
  const rawThumb = String(item.bannerWebsite || item.banner || item.thumbnail || item.image || '').trim();
  const tag = item.isLive ? 'Live' : item.isRecorded ? 'Recorded' : item.isFree ? 'Free' : defaultTag;
  return {
    id,
    title,
    thumbnail: wrapImgProxy(rawThumb),
    ...(tag ? { tag } : {})
  };
}

function extractMyCourses(raw: unknown): NormalizedBatch[] {
  const seen = new Set<string>();
  const out: NormalizedBatch[] = [];

  const pushList = (arr: unknown, defaultTag?: string) => {
    if (!Array.isArray(arr)) return;
    for (const rawItem of arr) {
      if (!rawItem || typeof rawItem !== 'object') continue;
      const norm = normalizeCourseObject(rawItem as Record<string, unknown>, defaultTag);
      if (!norm || seen.has(norm.id)) continue;
      seen.add(norm.id);
      out.push(norm);
    }
  };

  const inspectContainer = (obj: Record<string, unknown>) => {
    pushList(obj.liveCourses, 'Live');
    pushList(obj.recordedCourses, 'Recorded');
    pushList(obj.freeCourses, 'Free');
    pushList(obj.comboCourses, 'Combo');
    pushList(obj.folderCourses, 'Course');
    pushList(obj.activeCourses);
    pushList(obj.upcomingCourses, 'Upcoming');
    pushList(obj.expiredCourses);
    pushList(obj.courses);
    pushList(obj.batches);
    pushList(obj.my_courses);
  };

  if (Array.isArray(raw)) {
    for (const el of raw) {
      if (!el || typeof el !== 'object') continue;
      const obj = el as Record<string, unknown>;
      if (
        obj.liveCourses ||
        obj.recordedCourses ||
        obj.freeCourses ||
        obj.comboCourses ||
        obj.folderCourses ||
        obj.activeCourses ||
        obj.courses ||
        obj.batches ||
        obj.my_courses
      ) {
        inspectContainer(obj);
      } else {
        const norm = normalizeCourseObject(obj);
        if (norm && !seen.has(norm.id)) {
          seen.add(norm.id);
          out.push(norm);
        }
      }
    }
    return out;
  }

  if (raw && typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    if (Array.isArray(obj.data)) {
      return extractMyCourses(obj.data);
    }
    const container = (obj.data && typeof obj.data === 'object' ? obj.data : obj) as Record<string, unknown>;
    inspectContainer(container);
  }

  return out;
}

function createUserSession(params: {
  userData: Record<string, unknown>;
  loginId: string;
  deviceId: string;
  rememberMe: boolean;
}): SessionRecord | null {
  const { userData, loginId, deviceId, rememberMe } = params;
  const token = String(
    userData.token || userData.accessToken || userData.access_token || ''
  ).trim();
  if (!token) return null;

  const jwtPayload = decodeJwtPayload(token);
  const userId = String(
    userData.user_id ||
      userData.userId ||
      userData._id ||
      userData.id ||
      jwtPayload?.user_id ||
      jwtPayload?.userId ||
      jwtPayload?._id ||
      jwtPayload?.id ||
      jwtPayload?.sub ||
      loginId
  ).trim();

  const firstName = String(
    userData.first_name ||
      userData.firstName ||
      userData.name ||
      userData.fullName ||
      loginId
  ).trim();

  pruneExpiredSessions();

  // Only replace an older session belonging to THIS exact device — other devices stay independent
  for (const [oldSid, oldSess] of Object.entries(userStore.sessions)) {
    if (oldSess.deviceId === deviceId) {
      delete userStore.sessions[oldSid];
      clearSessionCaches(oldSid);
    }
  }

  const sessionId = crypto.randomUUID();
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const ttlMs = (rememberMe ? REMEMBER_ME_MAX_AGE_SECS : SHORT_SESSION_MAX_AGE_SECS) * 1000;
  const expiresAt = new Date(nowMs + ttlMs).toISOString();
  const enrolledIds = userStore.enrolledByUser[userId] || [];

  const session: SessionRecord = {
    sessionId,
    deviceId,
    userId,
    loginId,
    firstName,
    token,
    enrolledIds,
    rememberMe,
    createdAt: nowIso,
    expiresAt,
    lastActiveAt: nowIso
  };
  userStore.sessions[sessionId] = session;
  saveUserStore();
  return session;
}

const classMetaCache = new Map<string, { title: string; ytUrl: string; directUrl: string; pdfUrl: string }>();

// API: Connection status
app.get('/api/auth/status', (_req: Request, res: Response) => {
  return res.json({ connectedTo: VIDYAGRAM_SITE_URL });
});

// API: Vidyagram ID & Password login via https://backend.vidyagramar.com/api/users/login
// Password is NEVER stored or logged.
app.post('/api/auth/login', async (req: Request, res: Response) => {
  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
  const rawLoginId = String(body.loginId || body.email || body.mobile || body.userId || '').trim();
  const password = String(body.password || '');
  const rememberMe = body.rememberMe !== false;

  if (!rawLoginId || !password) {
    return res.status(400).json({ success: false, msg: 'Vidyagram ID and password are required.' });
  }

  // Normalize 10-digit Indian phone numbers cleanly (matching vidyagram.online client)
  const digitsOnly = rawLoginId.replace(/\D+/g, '');
  const normalizedId = !rawLoginId.includes('@') && digitsOnly.length === 10
    ? digitsOnly
    : rawLoginId.includes('@')
    ? rawLoginId.toLowerCase()
    : rawLoginId;

  try {
    const upstream = await fetchWith503Retry(
      `${VIDYAGRAM_API_BASE}/users/login`,
      {
        method: 'POST',
        headers: {
          ...UPSTREAM_HEADERS,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          email: normalizedId,
          password,
          logged_in_via: 'web',
          customer_id: VIDYAGRAM_CUSTOMER_ID
        })
      },
      { timeoutMs: 12000, maxRetries: 3, label: 'vidyagram/login', logTextBody: false }
    );

    if (upstream.status === 503) {
      const retryAfter = upstream.headers.get('retry-after');
      if (retryAfter) res.setHeader('Retry-After', retryAfter);
      return res.status(503).json({
        success: false,
        msg: 'Vidyagram server returned 503 (Service Temporarily Unavailable). Please wait a moment and try again.'
      });
    }

    const json = (await upstream.json().catch(() => null)) as {
      state?: number;
      msg?: string;
      message?: string;
      error?: string;
      data?: Record<string, unknown> | null;
    } | null;

    if (!json) {
      return res.status(502).json({
        success: false,
        msg: `Vidyagram returned an unexpected response (${upstream.status}).`
      });
    }

    const innerData = (json.data && typeof json.data === 'object' ? json.data : null) as Record<string, unknown> | null;

    // Handle 2FA OTP challenge if account requires OTP after password
    if (innerData?.requiresOtp && innerData?.preAuthToken) {
      return res.status(200).json({
        success: false,
        requiresOtp: true,
        preAuthToken: String(innerData.preAuthToken),
        msg: json.msg || 'Enter the 4-digit OTP sent to your registered mobile.'
      });
    }

    const stateNum = Number(json.state ?? upstream.status);
    if (!upstream.ok || stateNum !== 200 || !innerData) {
      return res.status(upstream.status === 401 || stateNum === 401 ? 401 : 400).json({
        success: false,
        msg: json.msg || json.message || json.error || 'Invalid Vidyagram ID or password.'
      });
    }

    const deviceId = getOrCreateDeviceId(req);
    const session = createUserSession({ userData: innerData, loginId: normalizedId, deviceId, rememberMe });
    if (!session) {
      return res.status(502).json({
        success: false,
        msg: 'Vidyagram login succeeded but no auth token was returned.'
      });
    }

    enrollUserInGlobalCatalog(session.userId);
    const globalBatches = getGlobalBatches();

    setSessionCookies(res, session);

    return res.json({
      success: true,
      session: serializePublicSession(session),
      enrolledIds: session.enrolledIds,
      batches: globalBatches
    });
  } catch (err: unknown) {
    const error = err as Error;
    return res.status(502).json({
      success: false,
      msg: error.message || 'Could not reach Vidyagram login server.'
    });
  }
});

// API: Complete 2FA OTP if Vidyagram requested it after password login
app.post('/api/auth/verify_otp', async (req: Request, res: Response) => {
  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>;
  const otp = String(body.otp || '').trim();
  const preAuthToken = String(body.preAuthToken || '').trim();
  const loginId = String(body.loginId || '').trim();
  const rememberMe = body.rememberMe !== false;

  if (!otp || !preAuthToken) {
    return res.status(400).json({ success: false, msg: 'OTP and pre-auth token are required.' });
  }

  try {
    const upstream = await fetchWith503Retry(
      `${VIDYAGRAM_API_BASE}/users/verify-login-otp`,
      {
        method: 'POST',
        headers: {
          ...UPSTREAM_HEADERS,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ otp, preAuthToken })
      },
      { timeoutMs: 12000, maxRetries: 3, label: 'vidyagram/verify_otp', logTextBody: false }
    );

    if (upstream.status === 503) {
      return res.status(503).json({
        success: false,
        msg: 'Vidyagram server returned 503 (Service Temporarily Unavailable). Please try again in a moment.'
      });
    }

    const json = (await upstream.json().catch(() => null)) as {
      state?: number;
      msg?: string;
      data?: Record<string, unknown> | null;
    } | null;

    if (!upstream.ok || !json?.data) {
      return res.status(401).json({
        success: false,
        msg: json?.msg || 'Wrong OTP. Please try again.'
      });
    }

    const deviceId = getOrCreateDeviceId(req);
    const session = createUserSession({
      userData: json.data,
      loginId: loginId || 'Vidyagram User',
      deviceId,
      rememberMe
    });
    if (!session) {
      return res.status(502).json({ success: false, msg: 'OTP verified but no auth token was returned.' });
    }

    enrollUserInGlobalCatalog(session.userId);
    const globalBatches = getGlobalBatches();

    setSessionCookies(res, session);

    return res.json({
      success: true,
      session: serializePublicSession(session),
      enrolledIds: session.enrolledIds,
      batches: globalBatches
    });
  } catch (err: unknown) {
    const error = err as Error;
    return res.status(502).json({ success: false, msg: error.message || 'Failed to verify OTP.' });
  }
});

// API: Auto-login check for the current device using its 30-day HttpOnly token
app.get('/api/auth/session', async (req: Request, res: Response) => {
  const { session, reason } = resolveSessionDetailsFromReq(req);
  if (!session) {
    if (reason === 'expired' || reason === 'invalid') {
      clearSessionCookie(res);
    }
    return res.status(401).json({
      success: false,
      authenticated: false,
      sessionExpired: reason === 'expired' || reason === 'invalid',
      reason,
      ...(reason === 'expired'
        ? { msg: 'Your saved login session has expired. Please sign in again.' }
        : reason === 'invalid'
        ? { msg: 'Your saved login session is no longer valid. Please sign in again.' }
        : {})
    });
  }

  const valid = await refreshSessionTokenIfNeeded(session);
  if (!valid) {
    clearSessionCookie(res);
    return res.status(401).json({
      success: false,
      authenticated: false,
      sessionExpired: true,
      reason: 'expired',
      msg: 'Your Vidyagram session has expired or been terminated. Please sign in again.'
    });
  }

  // Verify live session validity against Vidyagram and prime myCoursesCache
  try {
    const checkRes = await fetchVidyagramWith401Retry(
      session,
      `${VIDYAGRAM_API_BASE}/courses/my-courses`,
      (headers) => ({
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId: session.userId })
      }),
      { timeoutMs: 10000, maxRetries: 1, label: 'vidyagram/session_check', logTextBody: false }
    );
    const checkJson = await checkRes.json().catch(() => null);
    if (isUpstreamUnauthorized(checkRes.status, checkJson as { state?: unknown; msg?: string; message?: string } | null)) {
      invalidateSession(session);
      clearSessionCookie(res);
      const msg =
        (checkJson as { msg?: string; message?: string } | null)?.msg ||
        (checkJson as { msg?: string; message?: string } | null)?.message ||
        'Session has been terminated. Please login again.';
      return res.status(401).json({
        success: false,
        authenticated: false,
        sessionExpired: true,
        reason: 'expired',
        msg
      });
    }
    if (checkRes.ok && checkJson) {
      const batches = extractMyCourses(checkJson);
      syncUserBatchEnrollments(session.userId, batches);
      const mergedBatches = getPermanentBatchesForUser(session.userId, batches);
      myCoursesCache.set(session.sessionId, { batches: mergedBatches, fetchedAt: Date.now() });
    }
  } catch {
    // Transient network error — keep this device's persistent session alive
  }

  enrollUserInGlobalCatalog(session.userId);
  session.lastActiveAt = new Date().toISOString();
  saveUserStore();

  const cachedGlobal = myCoursesCache.get(session.sessionId)?.batches || [];
  const globalBatches = getGlobalBatches(cachedGlobal);

  return res.json({
    success: true,
    authenticated: true,
    session: serializePublicSession(session),
    enrolledIds: userStore.enrolledByUser[session.userId] || session.enrolledIds || [],
    batches: globalBatches
  });
});

// API: Logout (signs out ONLY this device; other devices remain unaffected)
app.post('/api/auth/logout', async (req: Request, res: Response) => {
  if (!isCsrfSafeMutation(req)) {
    return res.status(403).json({ success: false, msg: 'Cross-origin request blocked.' });
  }
  const session = resolveSessionFromReq(req);
  if (session) {
    if (session.token) {
      fetchWithTimeout(
        `${VIDYAGRAM_API_BASE}/users/logout`,
        { method: 'POST', headers: buildAuthHeaders(session) },
        5000
      ).catch(() => {});
    }
    invalidateSession(session);
  }
  clearSessionCookie(res);
  return res.json({ success: true });
});

// API: Save user's own bookmarked batch IDs (any batch in the shared global catalog or user's enrolled list)
app.all('/api/user/sync', (req: Request, res: Response) => {
  if (!isCsrfSafeMutation(req)) {
    return res.status(403).json({ success: false, msg: 'Cross-origin request blocked.' });
  }
  const session = resolveSessionFromReq(req);
  if (!session) {
    return res.status(401).json({ success: false, msg: 'Login required.' });
  }

  const isAllowedBookmark = (id: string) =>
    isBatchInGlobalCatalog(id) || isUserEnrolledInBatchLocal(session.userId, id);

  if (req.method === 'POST') {
    const incoming = Array.isArray(req.body?.enrolledIds)
      ? (req.body.enrolledIds as Array<string | number>).map((x) => String(x).trim()).filter(Boolean)
      : [];
    const next = Array.from(new Set(incoming)).filter(isAllowedBookmark);
    session.enrolledIds = next;
    userStore.enrolledByUser[session.userId] = next;
    saveUserStore();
  }

  const savedIds = (userStore.enrolledByUser[session.userId] || session.enrolledIds || []).filter(isAllowedBookmark);
  return res.json({
    success: true,
    enrolledIds: savedIds
  });
});

// API: Shared global batch catalog available to all logged-in users
app.get('/api/batches', async (req: Request, res: Response) => {
  const session = resolveSessionFromReq(req);
  if (!session) {
    clearSessionCookie(res);
    return res.status(401).json({ sessionExpired: true, error: 'Please sign in with your Vidyagram ID and password first.' });
  }

  const valid = await refreshSessionTokenIfNeeded(session);
  if (!valid) {
    clearSessionCookie(res);
    return res.status(401).json({ sessionExpired: true, error: 'Your Vidyagram session expired. Please sign in again.' });
  }

  const forceRefresh = req.query.force === '1';
  const cached = myCoursesCache.get(session.sessionId);
  if (!forceRefresh && cached && Date.now() - cached.fetchedAt < 15_000) {
    const mergedCached = getPermanentBatchesForUser(session.userId, cached.batches);
    return res.json({ new: mergedCached, total: mergedCached.length });
  }

  const permanentFallback = getPermanentBatchesForUser(session.userId);

  try {
    const upstream = await fetchVidyagramWith401Retry(
      session,
      `${VIDYAGRAM_API_BASE}/courses/my-courses`,
      (headers) => ({
        method: 'POST',
        headers: {
          ...headers,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ userId: session.userId })
      }),
      { timeoutMs: 12000, maxRetries: 3, label: 'vidyagram/my-courses', logTextBody: false }
    );

    if (upstream.status === 503) {
      if (permanentFallback.length > 0) {
        return res.json({ new: permanentFallback, total: permanentFallback.length, stale: true });
      }
      const retryAfter = upstream.headers.get('retry-after');
      if (retryAfter) res.setHeader('Retry-After', retryAfter);
      return res.status(503).json({
        error: 'Vidyagram server returned 503 (Service Temporarily Unavailable). Please wait a moment and try again.'
      });
    }

    const json = await upstream.json().catch(() => null);
    if (isUpstreamUnauthorized(upstream.status, json as { state?: unknown; msg?: string; message?: string } | null)) {
      invalidateSession(session);
      clearSessionCookie(res);
      const errMsg =
        (json as { msg?: string; message?: string } | null)?.msg ||
        (json as { msg?: string; message?: string } | null)?.message ||
        'Session has been terminated. Please login again.';
      return res.status(401).json({ sessionExpired: true, error: errMsg });
    }

    if (!upstream.ok || !json) {
      if (permanentFallback.length > 0) {
        return res.json({ new: permanentFallback, total: permanentFallback.length, stale: true });
      }
      const errMsg =
        (json as { msg?: string; message?: string; error?: string } | null)?.msg ||
        (json as { msg?: string; message?: string; error?: string } | null)?.message ||
        `Vidyagram returned status ${upstream.status}`;
      return res.status(502).json({ error: errMsg });
    }

    const liveBatches = extractMyCourses(json);
    syncUserBatchEnrollments(session.userId, liveBatches);
    const mergedBatches = getPermanentBatchesForUser(session.userId, liveBatches);
    myCoursesCache.set(session.sessionId, { batches: mergedBatches, fetchedAt: Date.now() });
    return res.json({ new: mergedBatches, total: mergedBatches.length });
  } catch (err: unknown) {
    if (permanentFallback.length > 0) {
      return res.json({ new: permanentFallback, total: permanentFallback.length, stale: true });
    }
    const error = err as Error;
    return res.status(502).json({ error: error.message || 'Failed to load your Vidyagram batches.' });
  }
});

interface VidyagramClassObj {
  _id?: string;
  id?: string;
  classId?: string;
  courseClassId?: string;
  course?: string;
  courseId?: string;
  title?: string;
  className?: string;
  teacherName?: string;
  facultyName?: string;
  duration?: number;
  image?: string;
  thumbnail?: string;
  class_link?: string;
  link?: string;
  videoUrl?: string;
  streamUrl?: string;
  isYoutubeRedirect?: boolean;
  is_aws_video?: boolean;
  streamStatus?: string;
  hasPlayback?: boolean;
  startDate?: string;
  addedAt?: string;
  classCreatedAt?: string;
  classPdf?: Array<{ id?: string; _id?: string; pdfId?: string; title?: string; fileName?: string; name?: string; asset?: { sizeBytes?: number } }>;
}

function normalizeVidyagramClass(cls: VidyagramClassObj, fallbackCourseId: string, parentId: string) {
  const videoId = String(cls.classId || cls._id || cls.id || cls.courseClassId || '').trim();
  if (!videoId) return null;

  const activeBatchId = String(fallbackCourseId || cls.course || cls.courseId || '').trim();
  const clsCourseId = String(cls.course || cls.courseId || fallbackCourseId).trim();
  const rawLink = String(cls.class_link || cls.link || cls.videoUrl || cls.streamUrl || '').trim();
  const isBareYtId = /^[a-zA-Z0-9_-]{11}$/.test(rawLink) && !cls.hasPlayback && !cls.is_aws_video;
  const isYt = Boolean(cls.isYoutubeRedirect) || /youtube\.com|youtu\.be/i.test(rawLink) || isBareYtId;
  const isDirectHttp = /^https?:\/\//i.test(rawLink) && !isYt;
  const clsTitle = String(cls.title || cls.className || 'Untitled Lecture').trim();
  const rawType = String((cls as unknown as Record<string, unknown>).material_type || (cls as unknown as Record<string, unknown>).type || '').toUpperCase();
  const isAudio = rawType === 'AUDIO' || /\.(mp3|m4a|aac|ogg|wav|opus|flac)(\?|#|$)/i.test(rawLink);
  const mediaType: 'VIDEO' | 'AUDIO' = isAudio ? 'AUDIO' : 'VIDEO';

  const attachedPdfs = (Array.isArray(cls.classPdf) ? cls.classPdf : [])
    .map((p) => {
      const pdfId = String(p.id || p.pdfId || p._id || '').trim();
      if (!pdfId) return null;
      const pdfTitle = String(p.title || p.fileName || p.name || 'Class Notes').trim();
      const pdfLink = `${VIDYAGRAM_API_BASE}/classes/${encodeURIComponent(videoId)}/pdfs/${encodeURIComponent(pdfId)}/access`;
      return { id: pdfId, title: pdfTitle, pdf_link: pdfLink, sizeBytes: p.asset?.sizeBytes || 0 };
    })
    .filter((x): x is NonNullable<typeof x> => x !== null);

  const firstPdfUrl = attachedPdfs[0]?.pdf_link || '';
  const thumb = wrapImgProxy(cls.image || cls.thumbnail);
  const streamStatus = String(cls.streamStatus || '').toLowerCase();
  const isUpcoming = streamStatus === 'upcoming' || (cls.hasPlayback === false && !isYt && !isDirectHttp && !rawLink);
  const isLiveNow = !isUpcoming && streamStatus === 'live';
  const liveStatus = isLiveNow ? 1 : isUpcoming ? 2 : 0;

  const baseRecord: BatchVideoRecord = {
    id: videoId,
    batchId: activeBatchId,
    sourceCourseId: clsCourseId,
    parentId,
    title: clsTitle,
    materialType: mediaType,
    thumbnail: thumb,
    durationSecs: String(cls.duration || 0),
    eventDate: cls.startDate || cls.addedAt || cls.classCreatedAt || '',
    teacherName: cls.teacherName || cls.facultyName || '',
    ytUrl: isYt ? rawLink : '',
    directUrl: isDirectHttp ? rawLink : '',
    pdfUrl: firstPdfUrl,
    classPdfs: attachedPdfs,
    liveStatus,
    updatedAt: new Date().toISOString()
  };

  // Map video/audio to BOTH the opened Batch ID and the upstream course ID (supports combo/shared batches)
  if (activeBatchId) {
    classMetaCache.set(`${activeBatchId}_${videoId}`, {
      title: clsTitle,
      ytUrl: isYt ? rawLink : '',
      directUrl: isDirectHttp ? rawLink : '',
      pdfUrl: firstPdfUrl
    });
    upsertBatchVideo(activeBatchId, baseRecord);
  }
  if (clsCourseId && clsCourseId !== activeBatchId) {
    classMetaCache.set(`${clsCourseId}_${videoId}`, {
      title: clsTitle,
      ytUrl: isYt ? rawLink : '',
      directUrl: isDirectHttp ? rawLink : '',
      pdfUrl: firstPdfUrl
    });
    upsertBatchVideo(clsCourseId, { ...baseRecord, batchId: clsCourseId });
  }

  return {
    id: videoId,
    course_id: activeBatchId || clsCourseId,
    source_course_id: clsCourseId,
    parent_id: parentId,
    Title: clsTitle,
    title: clsTitle,
    material_type: mediaType,
    type: mediaType,
    thumbnail: thumb,
    duration: '',
    duration_in_secs: String(cls.duration || 0),
    event_date: cls.startDate || cls.addedAt || cls.classCreatedAt || '',
    teacherName: cls.teacherName || cls.facultyName || '',
    pdf_link: firstPdfUrl,
    class_pdfs: attachedPdfs,
    live_status: liveStatus
  };
}

interface VidyagramTopicObj {
  topicId?: string;
  _id?: string;
  id?: string;
  topicName?: string;
  title?: string;
  totalClasses?: number;
  pdfCount?: number;
  topicImage?: string;
  image?: string;
  sections?: Array<{
    _id?: string;
    id?: string;
    sectionName?: string;
    sectionImage?: string;
    image?: string;
    classCount?: number;
  }>;
}

async function fetchTopicAndSectionContents(
  courseId: string,
  parentId: string,
  session: SessionRecord
): Promise<{ items: unknown[]; errorStatus?: number; errorMsg?: string }> {
  const items: unknown[] = [];

  if (parentId.startsWith('topic:')) {
    const topicId = parentId.slice('topic:'.length).trim();
    const [classesRes, pdfsRes] = await Promise.all([
      fetchVidyagramWith401Retry(
        session,
        `${VIDYAGRAM_API_BASE}/topics/${encodeURIComponent(topicId)}/classes?courseId=${encodeURIComponent(courseId)}&userId=${encodeURIComponent(session.userId)}`,
        (headers) => ({ headers }),
        { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/topic_classes', logTextBody: false }
      ),
      fetchWithTimeout(
        `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/pdfs?groupBy=topic`,
        { headers: buildAuthHeaders(session) },
        10000
      ).catch(() => null)
    ]);

    if (classesRes.status === 503) {
      return {
        items: [],
        errorStatus: 503,
        errorMsg: 'Vidyagram server returned 503 (Service Temporarily Unavailable). Please try again in a moment.'
      };
    }

    const classesJson = (await classesRes.json().catch(() => null)) as {
      state?: number;
      msg?: string;
      message?: string;
      data?: VidyagramClassObj[] | { classes?: VidyagramClassObj[]; pdfs?: Array<Record<string, unknown>> };
      classes?: VidyagramClassObj[];
    } | null;

    if (isUpstreamUnauthorized(classesRes.status, classesJson)) {
      invalidateSession(session);
      return {
        items: [],
        errorStatus: 401,
        errorMsg: classesJson?.msg || classesJson?.message || 'Session has been terminated. Please login again.'
      };
    }

    const rawClasses: VidyagramClassObj[] = Array.isArray(classesJson?.data)
      ? classesJson.data
      : Array.isArray((classesJson?.data as { classes?: VidyagramClassObj[] } | undefined)?.classes)
      ? ((classesJson?.data as { classes?: VidyagramClassObj[] }).classes || [])
      : Array.isArray(classesJson?.classes)
      ? classesJson.classes
      : [];

    for (const cls of rawClasses) {
      const normalized = normalizeVidyagramClass(cls, courseId, parentId);
      if (normalized) items.push(normalized);
    }

    if (pdfsRes && pdfsRes.ok) {
      const pdfsJson = (await pdfsRes.json().catch(() => null)) as {
        data?: { topics?: Array<{ topicId?: string; _id?: string; pdfs?: Array<Record<string, unknown>> }> };
      } | null;
      const topics = pdfsJson?.data?.topics || [];
      const matchedTopic = topics.find((t) => String(t.topicId || t._id || '') === topicId);
      for (const pdf of matchedTopic?.pdfs || []) {
        const pdfId = String(pdf.id || pdf.pdfId || pdf._id || '').trim();
        if (!pdfId) continue;
        const pdfTitle = String(pdf.title || pdf.fileName || pdf.name || 'PDF Document').trim();
        items.push({
          id: pdfId,
          course_id: String(pdf.course || courseId),
          parent_id: parentId,
          Title: pdfTitle,
          title: pdfTitle,
          material_type: 'PDF',
          type: 'PDF',
          pdf_link: `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/pdfs/${encodeURIComponent(pdfId)}/access`,
          event_date: String(pdf.createdAt || pdf.updatedAt || ''),
          teacherName: String(pdf.teacherName || '')
        });
      }
    }

    return { items };
  }

  // Root or section:<sectionId> -> load topic-and-section
  const [tsRes, pdfsRes] = await Promise.all([
    fetchVidyagramWith401Retry(
      session,
      `${VIDYAGRAM_API_BASE}/topic-and-section?courseId=${encodeURIComponent(courseId)}&userId=${encodeURIComponent(session.userId)}`,
      (headers) => ({ headers }),
      { timeoutMs: 12000, maxRetries: 2, label: 'vidyagram/topic_section', logTextBody: false }
    ),
    parentId === '-1'
      ? fetchWithTimeout(
          `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/pdfs?groupBy=topic`,
          { headers: buildAuthHeaders(session) },
          10000
        ).catch(() => null)
      : Promise.resolve(null)
  ]);

  if (tsRes.status === 503) {
    return {
      items: [],
      errorStatus: 503,
      errorMsg: 'Vidyagram server returned 503 (Service Temporarily Unavailable). Please try again in a moment.'
    };
  }

  const tsJson = (await tsRes.json().catch(() => null)) as {
    state?: number;
    msg?: string;
    message?: string;
    data?: { topics?: VidyagramTopicObj[] };
    topics?: VidyagramTopicObj[];
  } | null;

  if (isUpstreamUnauthorized(tsRes.status, tsJson)) {
    invalidateSession(session);
    return {
      items: [],
      errorStatus: 401,
      errorMsg: tsJson?.msg || tsJson?.message || 'Session has been terminated. Please login again.'
    };
  }

  const topics: VidyagramTopicObj[] = tsJson?.data?.topics || tsJson?.topics || [];

  if (parentId.startsWith('section:')) {
    const targetSecId = parentId.slice('section:'.length).trim();
    for (const topic of topics) {
      const hasSection = (topic.sections || []).some((s) => String(s._id || s.id || '') === targetSecId);
      if (!hasSection) continue;
      const tId = String(topic.topicId || topic._id || topic.id || '').trim();
      if (!tId) continue;
      items.push({
        id: `topic:${tId}`,
        course_id: courseId,
        parent_id: parentId,
        Title: String(topic.topicName || topic.title || 'Subject'),
        title: String(topic.topicName || topic.title || 'Subject'),
        material_type: 'FOLDER',
        type: 'FOLDER',
        thumbnail: wrapImgProxy(topic.topicImage || topic.image),
        videos_count: topic.totalClasses ?? 0,
        files_count: topic.pdfCount ?? 0
      });
    }
    return { items };
  }

  // Root (-1): group by sections if present, plus direct topics
  const sectionMap = new Map<string, { id: string; name: string; image: string; videos: number; pdfs: number }>();
  const directTopics: VidyagramTopicObj[] = [];

  for (const topic of topics) {
    const secs = Array.isArray(topic.sections) ? topic.sections.filter((s) => s && (s._id || s.id) && s.sectionName) : [];
    if (secs.length > 0) {
      for (const sec of secs) {
        const sId = String(sec._id || sec.id || '').trim();
        if (!sId) continue;
        const existing = sectionMap.get(sId);
        if (!existing) {
          sectionMap.set(sId, {
            id: sId,
            name: String(sec.sectionName || 'Section'),
            image: String(sec.sectionImage || sec.image || ''),
            videos: Number(sec.classCount ?? topic.totalClasses ?? 0),
            pdfs: Number(topic.pdfCount ?? 0)
          });
        } else {
          existing.videos += Number(topic.totalClasses ?? 0);
          existing.pdfs += Number(topic.pdfCount ?? 0);
        }
      }
    } else {
      directTopics.push(topic);
    }
  }

  for (const sec of sectionMap.values()) {
    items.push({
      id: `section:${sec.id}`,
      course_id: courseId,
      parent_id: parentId,
      Title: sec.name,
      title: sec.name,
      material_type: 'FOLDER',
      type: 'FOLDER',
      thumbnail: wrapImgProxy(sec.image),
      videos_count: sec.videos,
      files_count: sec.pdfs
    });
  }

  for (const topic of directTopics) {
    const tId = String(topic.topicId || topic._id || topic.id || '').trim();
    if (!tId) continue;
    items.push({
      id: `topic:${tId}`,
      course_id: courseId,
      parent_id: parentId,
      Title: String(topic.topicName || topic.title || 'Subject'),
      title: String(topic.topicName || topic.title || 'Subject'),
      material_type: 'FOLDER',
      type: 'FOLDER',
      thumbnail: wrapImgProxy(topic.topicImage || topic.image),
      videos_count: topic.totalClasses ?? 0,
      files_count: topic.pdfCount ?? 0
    });
  }

  if (pdfsRes && pdfsRes.ok) {
    const pdfsJson = (await pdfsRes.json().catch(() => null)) as {
      data?: { topics?: Array<{ topicName?: string; pdfs?: Array<Record<string, unknown>> }> };
    } | null;
    if (items.length === 0) {
      for (const topicGrp of pdfsJson?.data?.topics || []) {
        for (const pdf of topicGrp.pdfs || []) {
          const pdfId = String(pdf.id || pdf.pdfId || pdf._id || '').trim();
          if (!pdfId) continue;
          const pdfTitle = String(pdf.title || pdf.fileName || pdf.name || 'PDF Document').trim();
          items.push({
            id: pdfId,
            course_id: String(pdf.course || courseId),
            parent_id: parentId,
            Title: pdfTitle,
            title: pdfTitle,
            material_type: 'PDF',
            type: 'PDF',
            pdf_link: `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/pdfs/${encodeURIComponent(pdfId)}/access`,
            event_date: String(pdf.createdAt || pdf.updatedAt || ''),
            teacherName: String(pdf.teacherName || '')
          });
        }
      }
    }
  }

  return { items };
}

// API: List all videos/audio mapped to a Batch ID (requires verified enrollment in that batch)
app.get('/api/batch/:batchId/videos', async (req: Request, res: Response) => {
  const session = resolveSessionFromReq(req);
  if (!session) {
    clearSessionCookie(res);
    return res.status(401).json({ sessionExpired: true, error: 'Please sign in first.' });
  }
  const batchId = String(req.params.batchId || '').trim();
  const access = await verifyBatchAccess(session, batchId);
  if (!access.allowed) {
    if (access.sessionExpired) clearSessionCookie(res);
    return res.status(access.status).json({
      ...(access.sessionExpired ? { sessionExpired: true } : {}),
      error: access.error
    });
  }
  const videos = listBatchMediaItems(batchId);
  return res.json({ batchId, enrolled: true, total: videos.length, videos });
});

// API: Folder / Subjects / Lectures inside a batch (supports both folder-view and topic-and-section courses)
app.get(['/api/folder_contents', '/get/folder_contentsv3'], async (req: Request, res: Response) => {
  const session = resolveSessionFromReq(req);
  if (!session) {
    clearSessionCookie(res);
    return res.status(401).json({ status: 401, sessionExpired: true, error: 'Please sign in with your Vidyagram ID and password first.' });
  }

  const valid = await refreshSessionTokenIfNeeded(session);
  if (!valid) {
    clearSessionCookie(res);
    return res.status(401).json({ status: 401, sessionExpired: true, error: 'Session expired. Please sign in again.' });
  }

  const courseId = String(req.query.course_id || req.query.batch_id || req.query.id || '').trim();
  const parentId = String(req.query.parent_id || '-1').trim();
  const rawPathParam = req.query.path ? String(req.query.path) : '';

  if (!courseId) {
    return res.status(400).json({ status: 400, error: 'course_id is required' });
  }

  const access = await verifyBatchAccess(session, courseId);
  if (!access.allowed) {
    if (access.sessionExpired) clearSessionCookie(res);
    return res.status(access.status).json({
      status: access.status,
      ...(access.sessionExpired ? { sessionExpired: true } : {}),
      error: access.error
    });
  }

  try {
    // Handle topic-and-section navigation directly
    if (parentId.startsWith('section:') || parentId.startsWith('topic:')) {
      const topicResult = await fetchTopicAndSectionContents(courseId, parentId, session);
      if (topicResult.errorStatus) {
        return res.status(topicResult.errorStatus).json({
          status: topicResult.errorStatus,
          ...(topicResult.errorStatus === 401 ? { sessionExpired: true } : {}),
          error: topicResult.errorMsg
        });
      }
      return res.json({ status: 200, message: 'Success', data: topicResult.items, path: [] });
    }

    let pathArray: string[] = [];
    if (rawPathParam) {
      try {
        const p = JSON.parse(rawPathParam);
        if (Array.isArray(p)) pathArray = p.map(String);
      } catch {
        pathArray = [rawPathParam];
      }
    } else if (parentId && parentId !== '-1') {
      if (parentId.startsWith('[')) {
        try {
          const p = JSON.parse(parentId);
          if (Array.isArray(p)) pathArray = p.map(String);
        } catch {
          pathArray = [parentId];
        }
      } else {
        pathArray = [parentId];
      }
    }

    const query = new URLSearchParams({ userId: session.userId });
    if (pathArray.length > 0) {
      query.set('path', JSON.stringify(pathArray));
    }

    let upstream = await fetchVidyagramWith401Retry(
      session,
      `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/folder?${query.toString()}`,
      (headers) => ({ headers }),
      { timeoutMs: 12000, maxRetries: 3, label: 'vidyagram/folder', logTextBody: false }
    );

    // If this authenticated user's upstream token cannot read a shared catalog batch folder directly,
    // try another active member session registered for this batch server-side (never exposing their token).
    if (upstream.status === 403 || upstream.status === 404) {
      const peerSessions = findActiveBatchMemberSessions(courseId, session.sessionId);
      for (const peerSession of peerSessions) {
        try {
          const peerRes = await fetchVidyagramWith401Retry(
            peerSession,
            `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/folder?${query.toString()}`,
            (headers) => ({ headers }),
            { timeoutMs: 10000, maxRetries: 1, label: 'vidyagram/folder_catalog_peer', logTextBody: false }
          );
          if (peerRes.ok) {
            upstream = peerRes;
            break;
          }
        } catch {}
      }
    }

    if (upstream.status === 503) {
      const retryAfter = upstream.headers.get('retry-after');
      if (retryAfter) res.setHeader('Retry-After', retryAfter);
      return res.status(503).json({
        status: 503,
        error: 'Vidyagram server returned 503 (Service Temporarily Unavailable). Please wait a moment and try again.'
      });
    }

    const json = (await upstream.json().catch(() => null)) as {
      state?: number;
      msg?: string;
      message?: string;
      data?: {
        path?: string[];
        folders?: Array<{ name?: string; videos?: number; pdfs?: number; position?: number; image?: string }>;
        classes?: VidyagramClassObj[];
        pdfs?: Array<{ id?: string; _id?: string; pdfId?: string; course?: string; title?: string; fileName?: string; name?: string; teacherName?: string; createdAt?: string; updatedAt?: string; asset?: { sizeBytes?: number } }>;
      };
    } | null;

    if (isUpstreamUnauthorized(upstream.status, json)) {
      invalidateSession(session);
      clearSessionCookie(res);
      return res.status(401).json({
        status: 401,
        sessionExpired: true,
        error: json?.msg || json?.message || 'Session has been terminated. Please login again.'
      });
    }

    const stateNum = Number(json?.state ?? upstream.status);
    if (!json || !upstream.ok || (json.state && stateNum !== 200)) {
      if (parentId === '-1' && (stateNum === 404 || stateNum === 400 || stateNum === 403)) {
        const topicResult = await fetchTopicAndSectionContents(courseId, '-1', session);
        if (topicResult.errorStatus === 401) {
          return res.status(401).json({ status: 401, sessionExpired: true, error: topicResult.errorMsg });
        }
        if (!topicResult.errorStatus && topicResult.items.length > 0) {
          return res.json({ status: 200, message: 'Success', data: topicResult.items, path: [] });
        }
        const mappedVideos = listBatchMediaItems(courseId);
        if (mappedVideos.length > 0) {
          return res.json({ status: 200, message: 'Success', data: mappedVideos, path: [] });
        }
      }
      if (stateNum === 404 || stateNum === 403) {
        return res.json({ status: 200, message: 'Success', data: [], path: pathArray });
      }
      return res.status(502).json({
        status: stateNum,
        error: json?.msg || `Vidyagram returned status ${stateNum}`
      });
    }

    const folderData = json.data || {};
    const currentPath = Array.isArray(folderData.path) ? folderData.path : pathArray;
    const items: unknown[] = [];

    const folders = [...(folderData.folders || [])].sort((a, b) => (a.position ?? 9999) - (b.position ?? 9999));
    for (const folder of folders) {
      if (!folder.name) continue;
      const nextPath = [...currentPath, folder.name];
      items.push({
        id: JSON.stringify(nextPath),
        course_id: courseId,
        parent_id: parentId,
        Title: folder.name,
        title: folder.name,
        material_type: 'FOLDER',
        type: 'FOLDER',
        thumbnail: wrapImgProxy(folder.image),
        videos_count: folder.videos ?? 0,
        files_count: folder.pdfs ?? 0
      });
    }

    for (const cls of folderData.classes || []) {
      const normalized = normalizeVidyagramClass(cls, courseId, parentId);
      if (normalized) items.push(normalized);
    }

    for (const pdf of folderData.pdfs || []) {
      const pdfId = String(pdf.id || pdf.pdfId || pdf._id || '').trim();
      if (!pdfId) continue;

      const pdfCourseId = String(pdf.course || courseId).trim();
      const pdfTitle = String(pdf.title || pdf.fileName || pdf.name || 'PDF Document').trim();
      const pdfLink = `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(pdfCourseId)}/pdfs/${encodeURIComponent(pdfId)}/access`;

      items.push({
        id: pdfId,
        course_id: pdfCourseId,
        parent_id: parentId,
        Title: pdfTitle,
        title: pdfTitle,
        material_type: 'PDF',
        type: 'PDF',
        pdf_link: pdfLink,
        event_date: pdf.createdAt || pdf.updatedAt || '',
        teacherName: pdf.teacherName || '',
        sizeBytes: pdf.asset?.sizeBytes || 0
      });
    }

    // Fallback: if root /folder was empty, check topic-and-section layout, then mapped batch videos
    if (parentId === '-1' && items.length === 0) {
      const topicResult = await fetchTopicAndSectionContents(courseId, '-1', session);
      if (!topicResult.errorStatus && topicResult.items.length > 0) {
        return res.json({ status: 200, message: 'Success', data: topicResult.items, path: [] });
      }
      const mappedVideos = listBatchMediaItems(courseId);
      if (mappedVideos.length > 0) {
        return res.json({ status: 200, message: 'Success', data: mappedVideos, path: [] });
      }
    }

    return res.json({ status: 200, message: 'Success', data: items, path: currentPath });
  } catch (err: unknown) {
    const error = err as Error;
    return res.status(502).json({ status: 502, error: error.message || 'Failed to load folder contents.' });
  }
});

// API: Live / Recent classes & Tests inside a batch
app.get('/api/course_extras', async (req: Request, res: Response) => {
  const session = resolveSessionFromReq(req);
  if (!session) {
    return res.status(401).json({ live: [], recent: [], tests: [], sessionExpired: true, error: 'Login required.' });
  }

  const valid = await refreshSessionTokenIfNeeded(session);
  if (!valid) {
    return res.status(401).json({ live: [], recent: [], tests: [], sessionExpired: true, error: 'Session expired. Please sign in again.' });
  }

  const courseId = String(req.query.course_id || req.query.batch_id || req.query.id || '').trim();
  if (!courseId) {
    return res.status(400).json({ live: [], recent: [], tests: [], error: 'course_id is required' });
  }

  const access = await verifyBatchAccess(session, courseId);
  if (!access.allowed) {
    if (access.sessionExpired) clearSessionCookie(res);
    return res.status(access.status).json({
      live: [],
      recent: [],
      tests: [],
      ...(access.sessionExpired ? { sessionExpired: true } : {}),
      error: access.error
    });
  }

  try {
    const [todayRes, prevRes, testsRes] = await Promise.all([
      fetchWithTimeout(
        `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/class-tabs`,
        {
          method: 'POST',
          headers: { ...buildAuthHeaders(session), 'Content-Type': 'application/json' },
          body: JSON.stringify({ tab: 'today', limit: 50 })
        },
        10000
      ).catch(() => null),
      fetchWithTimeout(
        `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/class-tabs`,
        {
          method: 'POST',
          headers: { ...buildAuthHeaders(session), 'Content-Type': 'application/json' },
          body: JSON.stringify({ tab: 'previous', limit: 50 })
        },
        10000
      ).catch(() => null),
      fetchWithTimeout(
        `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/tests?userId=${encodeURIComponent(session.userId)}`,
        { headers: buildAuthHeaders(session) },
        10000
      ).catch(() => null)
    ]);

    if (todayRes?.status === 401 || prevRes?.status === 401 || testsRes?.status === 401) {
      const refreshed = await tryRefreshSessionToken(session, true);
      if (!refreshed) {
        return res.status(401).json({
          live: [],
          recent: [],
          tests: [],
          sessionExpired: true,
          error: 'Session has been terminated. Please login again.'
        });
      }
    }

    const live: unknown[] = [];
    const recent: unknown[] = [];
    const seenVideoIds = new Set<string>();

    const collectClasses = (classes: VidyagramClassObj[], preferLive: boolean) => {
      for (const cls of classes) {
        const normalized = normalizeVidyagramClass(cls, courseId, '-1');
        if (!normalized || seenVideoIds.has(normalized.id)) continue;
        seenVideoIds.add(normalized.id);
        if (preferLive || normalized.live_status === 1 || normalized.live_status === 2) {
          live.push(normalized);
        } else {
          recent.push(normalized);
        }
      }
    };

    if (todayRes && todayRes.ok) {
      const tj = (await todayRes.json().catch(() => null)) as {
        data?: { classes?: VidyagramClassObj[] };
        classes?: VidyagramClassObj[];
      } | null;
      collectClasses(tj?.data?.classes || tj?.classes || [], true);
    }

    if (prevRes && prevRes.ok) {
      const pj = (await prevRes.json().catch(() => null)) as {
        data?: { classes?: VidyagramClassObj[] };
        classes?: VidyagramClassObj[];
      } | null;
      collectClasses(pj?.data?.classes || pj?.classes || [], false);
    }

    // Fallback to folder root classes if class-tabs yielded nothing
    if (live.length === 0 && recent.length === 0) {
      const folderRes = await fetchWithTimeout(
        `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/folder?userId=${encodeURIComponent(session.userId)}`,
        { headers: buildAuthHeaders(session) },
        10000
      ).catch(() => null);
      if (folderRes && folderRes.ok) {
        const fj = (await folderRes.json().catch(() => null)) as {
          data?: { classes?: VidyagramClassObj[] };
        } | null;
        collectClasses(fj?.data?.classes || [], false);
      }
    }

    const tests: Array<{
      id: string;
      title: string;
      questions: number;
      marks: number;
      durationMins: number;
      classTitle?: string;
      classId?: string;
    }> = [];

    if (testsRes && testsRes.ok) {
      const testsJson = (await testsRes.json().catch(() => null)) as {
        data?: Array<Record<string, unknown>> | { series?: Array<Record<string, unknown>>; tests?: Array<Record<string, unknown>> };
      } | null;
      const rawTests = Array.isArray(testsJson?.data)
        ? testsJson.data
        : Array.isArray((testsJson?.data as { series?: Array<Record<string, unknown>> } | undefined)?.series)
        ? ((testsJson?.data as { series?: Array<Record<string, unknown>> }).series || [])
        : Array.isArray((testsJson?.data as { tests?: Array<Record<string, unknown>> } | undefined)?.tests)
        ? ((testsJson?.data as { tests?: Array<Record<string, unknown>> }).tests || [])
        : [];
      for (const t of rawTests) {
        const tid = String(t.seriesId || t.id || t._id || '').trim();
        if (!tid) continue;
        tests.push({
          id: tid,
          title: String(t.title || t.series_name || t.name || 'Practice Test'),
          questions: Number(t.totalQuestions || t.questions || t.questionCount || 0),
          marks: Number(t.totalMarks || t.marks || 0),
          durationMins: Number(t.duration || t.durationMins || t.time || 0),
          classTitle: t.classTitle ? String(t.classTitle) : undefined,
          classId: t.classId ? String(t.classId) : undefined
        });
      }
    }

    // If upstream returned nothing for this account on a shared catalog batch,
    // try active batch member sessions server-side (never exposing their tokens).
    if (live.length === 0 && recent.length === 0 && tests.length === 0) {
      const peerSessions = findActiveBatchMemberSessions(courseId, session.sessionId);
      for (const peerSession of peerSessions) {
        try {
          const [pToday, pPrev, pTests] = await Promise.all([
            fetchWithTimeout(
              `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/class-tabs`,
              {
                method: 'POST',
                headers: { ...buildAuthHeaders(peerSession), 'Content-Type': 'application/json' },
                body: JSON.stringify({ tab: 'today', limit: 50 })
              },
              8000
            ).catch(() => null),
            fetchWithTimeout(
              `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/class-tabs`,
              {
                method: 'POST',
                headers: { ...buildAuthHeaders(peerSession), 'Content-Type': 'application/json' },
                body: JSON.stringify({ tab: 'previous', limit: 50 })
              },
              8000
            ).catch(() => null),
            fetchWithTimeout(
              `${VIDYAGRAM_API_BASE}/courses/${encodeURIComponent(courseId)}/tests?userId=${encodeURIComponent(peerSession.userId)}`,
              { headers: buildAuthHeaders(peerSession) },
              8000
            ).catch(() => null)
          ]);

          if (pToday && pToday.ok) {
            const tj = (await pToday.json().catch(() => null)) as {
              data?: { classes?: VidyagramClassObj[] };
              classes?: VidyagramClassObj[];
            } | null;
            collectClasses(tj?.data?.classes || tj?.classes || [], true);
          }

          if (pPrev && pPrev.ok) {
            const pj = (await pPrev.json().catch(() => null)) as {
              data?: { classes?: VidyagramClassObj[] };
              classes?: VidyagramClassObj[];
            } | null;
            collectClasses(pj?.data?.classes || pj?.classes || [], false);
          }

          if (pTests && pTests.ok) {
            const pjTests = (await pTests.json().catch(() => null)) as {
              data?: Array<Record<string, unknown>> | { series?: Array<Record<string, unknown>>; tests?: Array<Record<string, unknown>> };
            } | null;
            const rawPeerTests = Array.isArray(pjTests?.data)
              ? pjTests.data
              : Array.isArray((pjTests?.data as { series?: Array<Record<string, unknown>> } | undefined)?.series)
              ? ((pjTests?.data as { series?: Array<Record<string, unknown>> }).series || [])
              : Array.isArray((pjTests?.data as { tests?: Array<Record<string, unknown>> } | undefined)?.tests)
              ? ((pjTests?.data as { tests?: Array<Record<string, unknown>> }).tests || [])
              : [];
            for (const t of rawPeerTests) {
              const tid = String(t.seriesId || t.id || t._id || '').trim();
              if (!tid) continue;
              tests.push({
                id: tid,
                title: String(t.title || t.series_name || t.name || 'Practice Test'),
                questions: Number(t.totalQuestions || t.questions || t.questionCount || 0),
                marks: Number(t.totalMarks || t.marks || 0),
                durationMins: Number(t.duration || t.durationMins || t.time || 0),
                classTitle: t.classTitle ? String(t.classTitle) : undefined,
                classId: t.classId ? String(t.classId) : undefined
              });
            }
          }

          if (live.length > 0 || recent.length > 0 || tests.length > 0) {
            break;
          }
        } catch {}
      }
    }

    return res.json({ live, recent: recent.slice(0, 30), tests });
  } catch {
    return res.json({ live: [], recent: [], tests: [] });
  }
});

async function detectStreamType(streamUrl: string): Promise<'hls' | 'mp4'> {
  if (/\.m3u8(\?|#|$)/i.test(streamUrl)) return 'hls';
  if (/\.(mp4|webm|mkv|mov|mp3|m4a|aac|ogg|wav|opus|flac)(\?|#|$)/i.test(streamUrl)) return 'mp4';

  try {
    const probe = await fetchWithTimeout(
      streamUrl,
      {
        method: 'GET',
        headers: {
          'User-Agent': UPSTREAM_HEADERS['User-Agent'],
          Origin: VIDYAGRAM_SITE_URL,
          Referer: `${VIDYAGRAM_SITE_URL}/`,
          Range: 'bytes=0-255'
        }
      },
      5000
    );
    const ct = (probe.headers.get('content-type') || '').toLowerCase();
    if (ct.includes('mpegurl') || ct.includes('m3u8')) {
      try {
        await probe.body?.cancel();
      } catch {}
      return 'hls';
    }
    if (ct.startsWith('video/') || ct.startsWith('audio/')) {
      try {
        await probe.body?.cancel();
      } catch {}
      return 'mp4';
    }
    const text = await probe.text().catch(() => '');
    if (text.trimStart().startsWith('#EXTM3U')) return 'hls';
  } catch {}
  return 'hls';
}

// API: Lecture playback stream resolution scoped by Batch ID (any enrolled user in the batch can play)
app.get(['/api/video_details', '/get/fetchVideoDetailsById'], async (req: Request, res: Response) => {
  const session = resolveSessionFromReq(req);
  if (!session) {
    clearSessionCookie(res);
    return res.status(401).json({ success: false, sessionExpired: true, error: 'Please sign in with your Vidyagram ID and password first.' });
  }

  const valid = await refreshSessionTokenIfNeeded(session);
  if (!valid) {
    clearSessionCookie(res);
    return res.status(401).json({ success: false, sessionExpired: true, error: 'Session expired. Please sign in again.' });
  }

  const courseId = String(req.query.course_id || req.query.batch_id || '').trim();
  const videoId = String(req.query.video_id || '').trim();
  const forceRefresh = req.query.force === '1';
  if (!courseId || !videoId) {
    return res.status(400).json({ success: false, error: 'course_id (batch_id) and video_id are required' });
  }

  // Enforce server-side Batch-to-User enrollment check
  const access = await verifyBatchAccess(session, courseId);
  if (!access.allowed) {
    if (access.sessionExpired) clearSessionCookie(res);
    return res.status(access.status).json({
      success: false,
      ...(access.sessionExpired ? { sessionExpired: true } : {}),
      error: access.error
    });
  }

  // Resolve video/audio metadata from Batch-to-Video mapping (persisted on disk)
  const batchMeta = getBatchVideoRecord(courseId, videoId) || findEnrolledBatchVideoRecord(session.userId, videoId);
  const memMeta = classMetaCache.get(`${courseId}_${videoId}`);
  const resolvedYtUrl = batchMeta?.ytUrl || memMeta?.ytUrl || '';
  const resolvedDirectUrl = batchMeta?.directUrl || memMeta?.directUrl || '';
  const resolvedPdfUrl = batchMeta?.pdfUrl || memMeta?.pdfUrl || '';
  const resolvedTitle = batchMeta?.title || memMeta?.title || 'Lecture Video';

  if (resolvedYtUrl) {
    const ytId = extractYoutubeId(resolvedYtUrl);
    if (ytId) {
      return res.json({
        success: true,
        video_id: videoId,
        course_id: courseId,
        batch_id: courseId,
        title: resolvedTitle,
        stream_type: 'youtube',
        decoded_video_link: ytId,
        decoded_pdf_link: resolvedPdfUrl || null
      });
    }
  }

  // Shared Batch-level playback cache (safe because verifyBatchAccess already confirmed enrollment)
  const playbackKey = `${courseId}_${videoId}`;
  const cachedPlayback = !forceRefresh ? playbackCache.get(playbackKey) : undefined;
  if (cachedPlayback && cachedPlayback.expiresAtMs - 60_000 > Date.now()) {
    return res.json({
      success: true,
      video_id: videoId,
      course_id: courseId,
      batch_id: courseId,
      title: resolvedTitle || cachedPlayback.title,
      stream_type: cachedPlayback.streamType,
      decoded_video_link: cachedPlayback.streamUrl,
      file_link: cachedPlayback.streamUrl,
      qualities: [{ quality: 'Auto', url: cachedPlayback.streamUrl }],
      decoded_pdf_link: resolvedPdfUrl || null
    });
  }

  try {
    let upstream = await fetchVidyagramWith401Retry(
      session,
      `${VIDYAGRAM_API_BASE}/classes/${encodeURIComponent(videoId)}/playback`,
      (headers) => ({ headers }),
      { timeoutMs: 12000, maxRetries: 3, label: 'vidyagram/playback', logTextBody: false }
    );

    if (upstream.status === 503) {
      const retryAfter = upstream.headers.get('retry-after');
      if (retryAfter) res.setHeader('Retry-After', retryAfter);
      return res.status(503).json({
        success: false,
        error: 'Vidyagram lecture server returned 503 (Service Temporarily Unavailable). Please wait a moment and try again.'
      });
    }

    let j = (await upstream.json().catch(() => null)) as {
      state?: number;
      msg?: string;
      message?: string;
      url?: string;
      data?: { url?: string; expiresAt?: string; title?: string };
    } | null;

    if (isUpstreamUnauthorized(upstream.status, j)) {
      invalidateSession(session);
      clearSessionCookie(res);
      return res.status(401).json({
        success: false,
        sessionExpired: true,
        error: j?.msg || j?.message || 'Session has been terminated. Please login again.'
      });
    }

    let streamUrl = String(j?.data?.url || j?.url || '').trim();

    // If this enrolled user's upstream token got 403/404 for a mapped video in the SAME batch,
    // try another verified active member of that same batch server-side (never exposing their token).
    if ((!upstream.ok || !streamUrl) && !resolvedDirectUrl) {
      const batchMemberSessions = findActiveBatchMemberSessions(courseId, session.sessionId);
      for (const peerSession of batchMemberSessions) {
        try {
          const peerRes = await fetchVidyagramWith401Retry(
            peerSession,
            `${VIDYAGRAM_API_BASE}/classes/${encodeURIComponent(videoId)}/playback`,
            (headers) => ({ headers }),
            { timeoutMs: 10000, maxRetries: 1, label: 'vidyagram/playback_batch_peer', logTextBody: false }
          );
          if (!peerRes.ok) continue;
          const peerJson = (await peerRes.json().catch(() => null)) as {
            url?: string;
            data?: { url?: string; expiresAt?: string; title?: string };
          } | null;
          const peerUrl = String(peerJson?.data?.url || peerJson?.url || '').trim();
          if (peerUrl) {
            upstream = peerRes;
            j = peerJson;
            streamUrl = peerUrl;
            break;
          }
        } catch {}
      }
    }

    if ((!upstream.ok || !streamUrl) && resolvedDirectUrl) {
      streamUrl = resolvedDirectUrl;
    }

    if (!streamUrl) {
      if (!j) {
        return res.status(502).json({
          success: false,
          error: `Vidyagram playback server returned status ${upstream.status}.`
        });
      }
      const errStatus = upstream.status === 404 ? 404 : 502;
      return res.status(errStatus).json({
        success: false,
        error:
          upstream.status === 403
            ? j.msg || j.message || 'Upstream video server denied playback for the currently active sessions. Please try again shortly.'
            : j.msg || j.message || `Vidyagram returned status ${j.state || upstream.status}`
      });
    }

    const ytId = /youtube\.com|youtu\.be/i.test(streamUrl) ? extractYoutubeId(streamUrl) : '';
    const title = resolvedTitle !== 'Lecture Video' ? resolvedTitle : (j?.data?.title || resolvedTitle);

    if (ytId) {
      return res.json({
        success: true,
        video_id: videoId,
        course_id: courseId,
        batch_id: courseId,
        title,
        stream_type: 'youtube',
        decoded_video_link: ytId,
        decoded_pdf_link: resolvedPdfUrl || null
      });
    }

    const streamType = await detectStreamType(streamUrl);
    let expiresAtMs = Date.now() + 10 * 60 * 1000;
    if (j?.data?.expiresAt) {
      const parsedExp = Date.parse(j.data.expiresAt);
      if (!Number.isNaN(parsedExp)) expiresAtMs = parsedExp;
    } else {
      try {
        const expParam = Number(new URL(streamUrl).searchParams.get('expires') || 0);
        if (expParam > 0) {
          expiresAtMs = expParam < 1e12 ? expParam * 1000 : expParam;
        }
      } catch {}
    }
    playbackCache.set(playbackKey, { streamUrl, streamType, title, batchId: courseId, videoId, expiresAtMs });

    return res.json({
      success: true,
      video_id: videoId,
      course_id: courseId,
      batch_id: courseId,
      title,
      stream_type: streamType,
      decoded_video_link: streamUrl,
      file_link: streamUrl,
      qualities: [{ quality: 'Auto', url: streamUrl }],
      decoded_pdf_link: resolvedPdfUrl || null
    });
  } catch (err: unknown) {
    const error = err as Error;
    return res.status(502).json({ success: false, error: error.message || 'Failed to resolve lecture playback.' });
  }
});

// API: PDF access & proxy using ONLY the logged-in user's session
app.get(['/api/pdf_proxy', '/pdf'], async (req: Request, res: Response) => {
  const session = resolveSessionFromReq(req);
  if (!session) {
    return res.status(401).json({ sessionExpired: true, error: 'Please sign in with your Vidyagram ID and password first.' });
  }

  const valid = await refreshSessionTokenIfNeeded(session);
  if (!valid) {
    return res.status(401).json({ sessionExpired: true, error: 'Session expired. Please sign in again.' });
  }

  const rawUrl = String(req.query.url || '').trim();
  if (!rawUrl) {
    return res.status(400).json({ error: 'Missing url parameter' });
  }

  const batchIdForPdf = String(req.query.batch_id || req.query.course_id || '').trim() || findBatchIdForPdf(rawUrl, session.userId);
  if (batchIdForPdf) {
    const access = await verifyBatchAccess(session, batchIdForPdf);
    if (!access.allowed) {
      if (access.sessionExpired) clearSessionCookie(res);
      return res.status(access.status).json({
        ...(access.sessionExpired ? { sessionExpired: true } : {}),
        error: access.error
      });
    }
  }

  try {
    let targetPdfUrl = rawUrl;
    let fileName = 'vidyagram_notes.pdf';

    if (rawUrl.startsWith(VIDYAGRAM_API_BASE) && rawUrl.endsWith('/access')) {
      let upstream = await fetchVidyagramWith401Retry(
        session,
        rawUrl,
        (headers) => ({ headers }),
        { timeoutMs: 12000, maxRetries: 3, label: 'vidyagram/pdf_access', logTextBody: true }
      );
      if (upstream.status === 503) {
        return res.status(503).json({ error: 'Vidyagram PDF server returned 503. Please try again in a moment.' });
      }
      let j = (await upstream.json().catch(() => null)) as {
        state?: number;
        msg?: string;
        message?: string;
        data?: { url?: string; fileName?: string };
      } | null;
      if (isUpstreamUnauthorized(upstream.status, j)) {
        invalidateSession(session);
        clearSessionCookie(res);
        return res.status(401).json({
          sessionExpired: true,
          error: j?.msg || j?.message || 'Session has been terminated. Please login again.'
        });
      }
      let resolved = String(j?.data?.url || '').trim();
      if ((!upstream.ok || !resolved) && batchIdForPdf) {
        const peerSessions = findActiveBatchMemberSessions(batchIdForPdf, session.sessionId);
        for (const peerSession of peerSessions) {
          try {
            const peerRes = await fetchVidyagramWith401Retry(
              peerSession,
              rawUrl,
              (headers) => ({ headers }),
              { timeoutMs: 10000, maxRetries: 1, label: 'vidyagram/pdf_access_peer', logTextBody: false }
            );
            if (!peerRes.ok) continue;
            const peerJson = (await peerRes.json().catch(() => null)) as {
              data?: { url?: string; fileName?: string };
            } | null;
            const peerUrl = String(peerJson?.data?.url || '').trim();
            if (peerUrl) {
              upstream = peerRes;
              j = peerJson;
              resolved = peerUrl;
              break;
            }
          } catch {}
        }
      }
      if (!upstream.ok || !resolved) {
        return res.status(upstream.status === 403 ? 403 : 404).json({
          error: j?.msg || 'PDF link not available for this account.'
        });
      }
      targetPdfUrl = resolved;
      fileName = j?.data?.fileName || fileName;
    }

    const pdfRes = await fetchWith503Retry(
      targetPdfUrl,
      { headers: { 'User-Agent': UPSTREAM_HEADERS['User-Agent'], Referer: `${VIDYAGRAM_SITE_URL}/` } },
      { timeoutMs: 25000, maxRetries: 3, label: 'vidyagram/pdf_file', logTextBody: false }
    );

    if (pdfRes.status === 503) {
      return res.status(503).json({ error: 'Vidyagram PDF file server returned 503. Please try again in a moment.' });
    }
    if (!pdfRes.ok) {
      return res.status(pdfRes.status).json({ error: `Failed to fetch PDF (${pdfRes.status})` });
    }

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `inline; filename="${fileName.replace(/"/g, '')}"`);
    const buf = Buffer.from(await pdfRes.arrayBuffer());
    return res.end(buf);
  } catch (err: unknown) {
    const error = err as Error;
    return res.status(502).json({ error: error.message || 'Failed to load PDF.' });
  }
});

// API: Streaming HLS/MP4 proxy with Range support & signed token forwarding (requires active session)
app.get(['/video', '/api/video_proxy'], async (req: Request, res: Response) => {
  const session = resolveSessionFromReq(req);
  if (!session) {
    return res.status(401).send('Please sign in first.');
  }

  const rawUrl = String(req.query.url || '').trim();
  if (!rawUrl || !/^https?:\/\//i.test(rawUrl)) {
    return res.status(400).send('Valid stream url parameter is required');
  }

  const batchIdForStream = String(req.query.batch_id || req.query.course_id || '').trim();
  if (batchIdForStream) {
    const access = await verifyBatchAccess(session, batchIdForStream);
    if (!access.allowed) {
      if (access.sessionExpired) clearSessionCookie(res);
      return res.status(access.status).send(access.error);
    }
  }

  const clientAbort = new AbortController();
  const onResClose = () => {
    if (!res.writableEnded) clientAbort.abort();
  };
  res.on('close', onResClose);

  try {
    // Always present one consistent single-viewer identity to Vidyagram & its video CDN
    const baseHeaders: Record<string, string> = {
      'User-Agent': UPSTREAM_HEADERS['User-Agent'],
      Origin: VIDYAGRAM_SITE_URL,
      Referer: `${VIDYAGRAM_SITE_URL}/`
    };
    if (req.headers.range) {
      baseHeaders.Range = req.headers.range as string;
    }

    let response = await fetchWith503Retry(
      rawUrl,
      { headers: baseHeaders },
      { timeoutMs: 20000, maxRetries: 3, label: 'video_proxy', logTextBody: false, signal: clientAbort.signal }
    );

    // Some storage CDNs reject requests carrying an unexpected Origin/Referer with 403
    if (response.status === 403) {
      try {
        await response.body?.cancel();
      } catch {}
      const plainHeaders: Record<string, string> = {
        'User-Agent': baseHeaders['User-Agent']
      };
      if (baseHeaders.Range) plainHeaders.Range = baseHeaders.Range;
      response = await fetchWith503Retry(
        rawUrl,
        { headers: plainHeaders },
        { timeoutMs: 20000, maxRetries: 1, label: 'video_proxy_no_ref', logTextBody: false, signal: clientAbort.signal }
      );
    }

    if (!response.ok) {
      const retryAfter = response.headers.get('retry-after');
      if (retryAfter) res.setHeader('Retry-After', retryAfter);
      try {
        await response.body?.cancel();
      } catch {}
      if (response.status === 503) {
        return res.status(503).send('Vidyagram video server returned 503 (Service Temporarily Unavailable). Please try again in a moment.');
      }
      return res.status(response.status).send(`Video stream error (${response.status})`);
    }

    const ct = response.headers.get('content-type') || '';
    const rawLen = Number(response.headers.get('content-length') || '0');
    const origin = String(req.headers.origin || '').trim();
    if (origin && isSameOriginRequest(req)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Vary', 'Origin');
    }
    res.setHeader('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Range, X-Session-Id');
    res.setHeader('Access-Control-Expose-Headers', 'Content-Length, Content-Range, Accept-Ranges');

    let isPlaylist = ct.includes('mpegurl') || /\.m3u8(\?|#|$)/i.test(rawUrl);
    let playlistBody = '';
    if (isPlaylist) {
      playlistBody = await response.text();
    } else if (
      (ct.startsWith('text/plain') || (!ct && rawLen > 0 && rawLen < 512 * 1024)) &&
      !/\.(ts|m4s|mp4|webm|aac|key)(\?|#|$)/i.test(rawUrl) &&
      (!rawLen || rawLen < 512 * 1024)
    ) {
      const buf = Buffer.from(await response.arrayBuffer());
      const head = buf.subarray(0, 64).toString('utf8').trimStart();
      if (head.startsWith('#EXTM3U')) {
        isPlaylist = true;
        playlistBody = buf.toString('utf8');
      } else {
        res.setHeader('Content-Type', ct || 'video/mp4');
        res.setHeader('Content-Length', String(buf.length));
        return res.status(response.status === 206 ? 206 : 200).end(buf);
      }
    }

    if (isPlaylist) {
      res.setHeader('Content-Type', 'application/vnd.apple.mpegurl');
      res.setHeader('Cache-Control', 'no-store');
      // Extract signed query params (e.g. token, expires, token_path, hdnts, Policy, Signature, Key-Pair-Id)
      // from parent playlist URL and forward them onto sub-playlists, keys, and segments.
      let parentParams: URLSearchParams | null = null;
      try {
        parentParams = new URL(rawUrl).searchParams;
      } catch {}

      const toProxiedUri = (target: string) => {
        const resolved = new URL(target, rawUrl);
        if (parentParams) {
          parentParams.forEach((val, key) => {
            if (!resolved.searchParams.has(key)) {
              resolved.searchParams.set(key, val);
            }
          });
        }
        const batchParam = batchIdForStream ? `&batch_id=${encodeURIComponent(batchIdForStream)}` : '';
        return `/video?session_id=${encodeURIComponent(session.sessionId)}${batchParam}&url=${encodeURIComponent(resolved.toString())}`;
      };

      const rewritten = playlistBody
        .split(/\r?\n/)
        .map((line) => {
          const trimmed = line.trim();
          if (!trimmed) return line;
          if (trimmed.startsWith('#')) {
            return line.replace(/URI="([^"]+)"/gi, (_m, uri) => {
              try {
                return `URI="${toProxiedUri(uri)}"`;
              } catch {
                return `URI="${uri}"`;
              }
            });
          }
          try {
            return toProxiedUri(trimmed);
          } catch {
            return line;
          }
        })
        .join('\n');
      return res.send(rewritten);
    }

    const contentRange = response.headers.get('content-range');
    const contentLength = response.headers.get('content-length');
    const acceptRanges = response.headers.get('accept-ranges') || 'bytes';

    res.setHeader('Content-Type', ct || 'video/mp2t');
    res.setHeader('Accept-Ranges', acceptRanges);
    if (contentLength) res.setHeader('Content-Length', contentLength);
    if (contentRange) res.setHeader('Content-Range', contentRange);
    res.status(response.status === 206 || contentRange ? 206 : 200);

    if (!response.body) return res.end();

    const nodeStream = Readable.fromWeb(response.body as WebReadableStream);
    res.once('close', () => {
      if (!nodeStream.destroyed) nodeStream.destroy();
    });
    nodeStream.on('error', (streamErr) => {
      console.warn('Video stream pipe error:', streamErr.message);
      if (!res.headersSent) res.status(502).end('Stream error');
      else if (!res.writableEnded) res.end();
    });
    nodeStream.pipe(res);
  } catch (err: unknown) {
    if (clientAbort.signal.aborted) return;
    const error = err as Error;
    if (!res.headersSent) res.status(502).send(error.message || 'Stream proxy failure');
    else if (!res.writableEnded) res.end();
  } finally {
    res.off('close', onResClose);
  }
});

// API: Proxy thumbnails
app.get('/api/img_proxy', async (req: Request, res: Response) => {
  const rawUrl = String(req.query.url || '').trim();
  if (!rawUrl || !/^https?:\/\//i.test(rawUrl)) {
    return res.status(400).send('Invalid url');
  }
  try {
    const response = await fetchWithTimeout(rawUrl, {
      headers: { 'User-Agent': UPSTREAM_HEADERS['User-Agent'], Accept: 'image/*,*/*;q=0.8' }
    }, 10000);
    if (!response.ok) return res.status(response.status).send('Image fetch failed');
    const ct = response.headers.get('content-type') || 'image/jpeg';
    if (!ct.startsWith('image/')) return res.status(404).send('Not an image');
    res.setHeader('Content-Type', ct);
    res.setHeader('Cache-Control', 'public, max-age=86400');
    return res.end(Buffer.from(await response.arrayBuffer()));
  } catch {
    return res.status(502).send('Image proxy failure');
  }
});

async function startServer() {
  const isDev = process.env.NODE_ENV !== 'production';
  if (isDev) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa'
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`L2R STUDY server running at http://0.0.0.0:${PORT} (Vidyagram: ${VIDYAGRAM_SITE_URL} -> ${VIDYAGRAM_API_BASE})`);
  });
}

startServer();
