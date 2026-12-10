const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const path = require('path');
const { MongoClient, ObjectId } = require('mongodb');

const app = express();
const PORT = process.env.PORT || 3000;

// 1. Fail-fast startup check: never allow weak or hardcoded fallback passwords
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'admin@ascend.academy').trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const MONGODB_URI = process.env.MONGODB_URI || '';
const CHAT_ON = process.env.CHAT_ENABLED === 'true';

if (!process.env.ADMIN_EMAIL || !ADMIN_PASSWORD || ADMIN_PASSWORD.length < 12 || /^ReplaceWith/i.test(ADMIN_PASSWORD)) {
  console.error('FATAL: set ADMIN_EMAIL and a real ADMIN_PASSWORD (12+ characters, not the example text).');
  process.exit(1);
}
if (!MONGODB_URI) {
  console.error('FATAL: MONGODB_URI environment variable is required for persistent storage.');
  process.exit(1);
}

// 2. Security headers & restricted CORS
app.set('trust proxy', 1);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      scriptSrcAttr: ["'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://googleapis.com"],
      fontSrc: ["'self'", "https://gstatic.com"],
      imgSrc: ["'self'", "data:", "https:"],
      connectSrc: ["'self'"]
    }
  }
}));



app.use(express.json({ limit: '64kb' }));
app.use(express.static(path.join(__dirname, 'public')));

// 3. Rate limiting against brute-force & spam
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts. Please try again in 15 minutes.' }
});

const writeLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 25,
  skip: r => r.method === 'GET',
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many requests. Please wait a minute before posting again.' }
});

app.use('/api/auth/login', authLimiter);
app.use('/api/auth/accept-invite', authLimiter);
app.use('/api/students/login', authLimiter);
app.use('/api/students/register', authLimiter);
app.use('/api/submissions', writeLimiter);
app.use('/api/jobs', writeLimiter);
app.use('/api/chat', writeLimiter);
app.use('/api/', rateLimit({ windowMs: 60 * 1000, max: 300 }));
app.use('/api/chat', (req, res, next) => CHAT_ON ? next() : res.status(404).json({ error: 'Chat is switched off.' }));

// 4. Crypto & Validation Helpers
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, key] = storedHash.split(':');
  const derived = crypto.scryptSync(String(password), salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function sanitizeText(val, maxLen = 300, multiline = false) {
  const bad = multiline ? /[\u0000-\u0009\u000B-\u001F\u007F]/g : /[\u0000-\u001F\u007F]/g;
  return String(val || '').replace(bad, ' ').trim().slice(0, maxLen);
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 160;
}

function isSafeHttpsUrl(raw) {
  if (!raw) return false;
  try {
    const parsed = new URL(String(raw).trim());
    return parsed.protocol === 'https:' && parsed.hostname.includes('.');
  } catch {
    return false;
  }
}

function computeProofHash(payload) {
  return crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}

const DAY = 86400000;
const endOf = (c, weeks) => new Date(new Date(c.startDate).getTime() + weeks * 7 * DAY);
function cohortIn(b) {
  const name = sanitizeText(b.name, 60), start = sanitizeText(b.startDate, 10);
  if (!name || !/^\d{4}-\d{2}-\d{2}$/.test(start) || isNaN(new Date(start))) return { error: 'A cohort needs a name and a start date.' };
  const tracks = (Array.isArray(b.tracks) ? b.tracks : [])
    .map(x => ({ trackId: sanitizeText(x.trackId, 40), weeks: Math.round(Number(x.weeks)) }))
    .filter(x => TRACKS.some(t => t.id === x.trackId) && x.weeks >= 1 && x.weeks <= 52);
  if (!tracks.length) return { error: 'Tick at least one track and give it 1 to 52 weeks.' };
  return { name, startDate: start, graceDays: Math.max(0, Math.min(60, Math.round(Number(b.graceDays) || 0))), open: b.open !== false, tracks };
}

// 5. Track Definitions (No test answers stored or exposed)
const TRACKS = [
  {
    id: 'web-dev',
    name: 'Full-Stack Web Engineering',
    lead: 'Engineering Track Lead',
    description: 'Build production web applications with secure APIs, databases, and responsive UI.',
    deliverables: [
      'Deployed full-stack web application on HTTPS',
      'Public GitHub repository with clean commit history and README',
      'Short walkthrough video demonstrating authentication & core CRUD workflows'
    ]
  },
  {
    id: 'web3',
    name: 'Web3 & Smart Contract Development',
    lead: 'Web3 Track Lead',
    description: 'Write, test, and deploy audited EVM smart contracts and decentralized frontends.',
    deliverables: [
      'Verified smart contract deployed on testnet or Base mainnet',
      'Automated Foundry/Hardhat test suite in public GitHub repository',
      'Frontend dApp interface connected via wallet provider'
    ]
  },
  {
    id: 'product-design',
    name: 'Product Design (UI/UX)',
    lead: 'Design Track Lead',
    description: 'Design end-to-end user experiences, component systems, and interactive prototypes.',
    deliverables: [
      'Interactive Figma prototype with documented user flows',
      'Reusable design system (typography, color tokens, accessible components)',
      'Published UX case study detailing problem, research, and usability testing'
    ]
  },
  {
    id: 'data-ai',
    name: 'Applied Data & AI Engineering',
    lead: 'AI Track Lead',
    description: 'Build reliable data pipelines, ML models, and grounded LLM applications.',
    deliverables: [
      'Live HTTPS demo or reproducible notebook with evaluation benchmarks',
      'Public repository detailing dataset preprocessing and model metrics',
      'Architecture summary covering latency, accuracy, and safety guardrails'
    ]
  }
];

// 6. MongoDB Initialization & Session Store
let db;
const sessions = new Map(); // token -> { role, email, name, trackId, expiresAt }
setInterval(() => { const n = Date.now(); for (const [k, v] of sessions) if (v.expiresAt < n) sessions.delete(k); }, 600000);

function createSession(user) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, {
    role: user.role,
    email: user.email,
    name: user.name,
    trackId: user.trackId || null,
    expiresAt: Date.now() + 12 * 60 * 60 * 1000
  });
  return token;
}

function requireAuth(allowedRoles = []) {
  return (req, res, next) => {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const session = sessions.get(token);
    if (!session || session.expiresAt < Date.now()) {
      sessions.delete(token);
      return res.status(401).json({ error: 'Unauthorized or expired session.' });
    }
    if (allowedRoles.length > 0 && !allowedRoles.includes(session.role)) {
      return res.status(403).json({ error: 'Insufficient permissions for this action.' });
    }
    req.user = session;
    next();
  };
}

async function generateUniqueCertId() {
  const year = new Date().getFullYear();
  for (let i = 0; i < 10; i++) {
    const rand = crypto.randomBytes(4).toString('hex').toUpperCase();
    const certId = `ASC-${year}-${rand}`;
    const existing = await db.collection('submissions').findOne({ certId });
    if (!existing) return certId;
  }
  throw new Error('Failed to generate unique certificate ID');
}

async function initDB() {
  const client = new MongoClient(MONGODB_URI);
  await client.connect();
  db = client.db();

  await db.collection('users').createIndex({ email: 1 }, { unique: true });
  try { await db.collection('submissions').dropIndex('certId_1'); } catch (e) { /* old index not present */ }
  await db.collection('submissions').createIndex({ certId: 1 }, { name: 'certId_unique', unique: true, partialFilterExpression: { certId: { $type: 'string' } } });
  await db.collection('submissions').createIndex({ email: 1, trackId: 1 });
  await db.collection('chat').createIndex({ trackId: 1, createdAt: -1 });
  await db.collection('jobs').createIndex({ createdAt: -1 });
  await db.collection('cohorts').createIndex({ id: 1 }, { unique: true });
  if ((await db.collection('cohorts').countDocuments()) === 0) {
    await db.collection('cohorts').insertOne({ id: 'c-first', name: 'Cohort 1', startDate: new Date().toISOString().slice(0, 10), graceDays: 7, open: true, tracks: TRACKS.map(t => ({ trackId: t.id, weeks: 4 })) });
  }
  await db.collection('invites').createIndex({ token: 1 }, { unique: true });

  // Ensure primary admin exists using environment credentials
  const existingAdmin = await db.collection('users').findOne({ email: ADMIN_EMAIL });
  if (!existingAdmin) {
    await db.collection('users').insertOne({
      email: ADMIN_EMAIL,
      name: 'Ascend Platform Admin',
      role: 'admin',
      trackId: null,
      passwordHash: hashPassword(ADMIN_PASSWORD),
      createdAt: new Date().toISOString()
    });
  } else {
    await db.collection('users').updateOne(
      { email: ADMIN_EMAIL },
      { $set: { role: 'admin', passwordHash: hashPassword(ADMIN_PASSWORD) } }
    );
  }
}

// 7. Public Endpoints (Zero PII leaks)
app.get('/api/tracks', (req, res) => {
  res.json(TRACKS);
});

app.get('/api/verify/:certId', async (req, res) => {
  try {
    const certId = sanitizeText(req.params.certId, 32).toUpperCase();
    const sub = await db.collection('submissions').findOne({ certId, status: 'Approved' });
    if (!sub) {
      return res.status(404).json({ error: 'Certificate not found or pending verification.' });
    }
    // Strip email, studentId, and internal fields
    res.json({
      certId: sub.certId,
      studentName: sub.studentName,
      trackId: sub.trackId,
      trackName: sub.trackName,
      projectTitle: sub.projectTitle,
      projectUrl: sub.projectUrl,
      videoUrl: sub.videoUrl || null,
      summary: sub.summary,
      approvedBy: sub.approvedBy,
      issuedAt: sub.issuedAt,
      proofHash: sub.proofHash,
      revoked: Boolean(sub.revoked),
      revokeReason: sub.revokeReason || null
    });
  } catch (err) {
    res.status(500).json({ error: 'Verification lookup failed.' });
  }
});

app.get('/api/showcase', async (req, res) => {
  try {
    const featured = await db.collection('submissions')
      .find({ status: 'Approved', featured: true, revoked: { $ne: true } })
      .sort({ issuedAt: -1 })
      .limit(30)
      .toArray();

    const safeShowcase = featured.map(sub => ({
      certId: sub.certId,
      studentName: sub.studentName,
      trackId: sub.trackId,
      trackName: sub.trackName,
      projectTitle: sub.projectTitle,
      projectUrl: sub.projectUrl,
      videoUrl: sub.videoUrl || null,
      summary: sub.summary,
      issuedAt: sub.issuedAt
    }));
    res.json(safeShowcase);
  } catch (err) {
    res.status(500).json({ error: 'Failed to load showcase.' });
  }
});

app.get('/api/jobs', async (req, res) => {
  try {
    const jobs = await db.collection('jobs')
      .find({})
      .sort({ createdAt: -1 })
      .limit(50)
      .toArray();

    res.json(jobs.map(j => ({
      id: j._id.toString(),
      title: j.title,
      company: j.company,
      trackId: j.trackId,
      location: j.location,
      applyUrl: j.applyUrl,
      description: j.description,
      createdAt: j.createdAt
    })));
  } catch (err) {
    res.status(500).json({ error: 'Failed to load job board.' });
  }
});

// 8. Student Authentication & Capstone Submission
app.post('/api/students/register', async (req, res) => {
  try {
    const name = sanitizeText(req.body.name, 80);
    const email = sanitizeText(req.body.email, 160).toLowerCase();
    const password = String(req.body.password || '');

    if (name.length < 2) return res.status(400).json({ error: 'Full name must be at least 2 characters.' });
    if (!isValidEmail(email)) return res.status(400).json({ error: 'Valid email address is required.' });
    if (password.length < 8 || password.length > 128) {
      return res.status(400).json({ error: 'Password must be between 8 and 128 characters.' });
    }

    const existing = await db.collection('users').findOne({ email });
    if (existing) return res.status(409).json({ error: 'An account with this email already exists.' });

    const student = {
      name,
      email,
      role: 'student',
      trackId: null,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString()
    };
    await db.collection('users').insertOne(student);
    const token = createSession(student);
    res.status(201).json({ token, user: { name: student.name, email: student.email, role: 'student' } });
  } catch (err) {
    res.status(500).json({ error: 'Registration failed.' });
  }
});

app.post('/api/students/login', async (req, res) => {
  try {
    const email = sanitizeText(req.body.email, 160).toLowerCase();
    const password = String(req.body.password || '');

    const user = await db.collection('users').findOne({ email, role: 'student' });
    if (!user || !verifyPassword(password, user.passwordHash)) {
      return res.status(401).json({ error: 'Invalid student email or password.' });
    }
    const token = createSession(user);
    res.json({ token, user: { name: user.name, email: user.email, role: 'student' } });
  } catch (err) {
    res.status(500).json({ error: 'Login failed.' });
  }
});

app.get('/api/students/me/submissions', requireAuth(['student']), async (req, res) => {
  try {
    const subs = await db.collection('submissions')
      .find({ email: req.user.email, status: { $ne: 'Superseded' } })
      .sort({ createdAt: -1 })
      .limit(100)
      .toArray();
    res.json(subs);
  } catch (err) {
    res.status(500).json({ error: 'Failed to load your submissions.' });
  }
});

app.get('/api/config', (req, res) => res.json({ chat: CHAT_ON }));

app.get('/api/cohorts', async (req, res) => {
  try {
    const cs = await db.collection('cohorts').find({ open: true }).sort({ startDate: -1 }).toArray();
    res.json(cs.map(c => ({
      id: c.id, name: c.name, startDate: c.startDate,
      tracks: c.tracks.map(ct => {
        const t = TRACKS.find(x => x.id === ct.trackId);
        return t && { trackId: t.id, name: t.name, weeks: ct.weeks, endDate: endOf(c, ct.weeks).toISOString().slice(0, 10) };
      }).filter(Boolean)
    })));
  } catch (err) { res.status(500).json({ error: 'Failed to load cohorts.' }); }
});

app.post('/api/submissions', requireAuth(['student']), async (req, res) => {
  try {
    const cohortId = sanitizeText(req.body.cohortId, 40);
    const trackId = sanitizeText(req.body.trackId, 40);
    const projectTitle = sanitizeText(req.body.projectTitle, 120);
    const projectUrl = sanitizeText(req.body.projectUrl, 300);
    const videoUrl = sanitizeText(req.body.videoUrl, 300);
    const summary = sanitizeText(req.body.summary, 1000, true);

    const track = TRACKS.find(t => t.id === trackId);
    const cohort = await db.collection('cohorts').findOne({ id: cohortId, open: true });
    const ct = cohort && cohort.tracks.find(x => x.trackId === trackId);
    if (!track || !ct) return res.status(400).json({ error: 'Pick an open cohort and track.' });
    const now = Date.now();
    if (now < new Date(cohort.startDate).getTime()) return res.status(400).json({ error: `This cohort starts on ${cohort.startDate}.` });
    if (now > endOf(cohort, ct.weeks).getTime() + (cohort.graceDays || 0) * DAY) return res.status(400).json({ error: 'The submission window for this track has closed.' });
    if (projectTitle.length < 3) return res.status(400).json({ error: 'Project title is too short.' });
    if (!isSafeHttpsUrl(projectUrl)) return res.status(400).json({ error: 'Project URL must be a valid https:// link.' });
    if (videoUrl && !isSafeHttpsUrl(videoUrl)) return res.status(400).json({ error: 'Demo video URL must be a valid https:// link.' });
    if (summary.length < 20) return res.status(400).json({ error: 'Please write at least 20 characters describing your capstone.' });

    const dup = await db.collection('submissions').findOne({ email: req.user.email, cohortId, trackId, status: { $in: ['Pending Review', 'Approved'] } });
    if (dup) return res.status(409).json({ error: 'You already have a pending or approved submission for this track.' });
    await db.collection('submissions').updateMany({ email: req.user.email, cohortId, trackId, status: 'Needs Revision' }, { $set: { status: 'Superseded' } });

    const subId = `SUB-${crypto.randomBytes(6).toString('hex').toUpperCase()}`;
    await db.collection('submissions').insertOne({
      subId, studentName: req.user.name, email: req.user.email,
      cohortId, cohortName: cohort.name, trackId: track.id, trackName: track.name,
      projectTitle, projectUrl, videoUrl: videoUrl || null, summary,
      status: 'Pending Review', featured: false, revoked: false,
      approvedBy: null, issuedAt: null, proofHash: null, createdAt: new Date().toISOString()
    });
    res.status(201).json({ message: `Submitted for review. Put this ID in your project README so the reviewer can confirm it is yours: ${subId}`, subId });
  } catch (err) {
    res.status(500).json({ error: 'Failed to submit capstone.' });
  }
});

// 9. Staff / Admin Login, Invite System & Review Dashboard
app.post('/api/auth/login', async (req, res) => {
  try {
    const email = sanitizeText(req.body.email, 160).toLowerCase();
    const password = String(req.body.password || '');

    const user = await db.collection('users').findOne({ email, role: { $in: ['admin', 'tutor'] } });
    if (!user || !verifyPassword(password, user.passwordHash)) {
      return res.status(401).json({ error: 'Invalid staff credentials.' });
    }
    const token = createSession(user);
    res.json({
      token,
      user: { name: user.name, email: user.email, role: user.role, trackId: user.trackId }
    });
  } catch (err) {
    res.status(500).json({ error: 'Staff login failed.' });
  }
});

app.post('/api/admin/invites', requireAuth(['admin']), async (req, res) => {
  try {
    const email = sanitizeText(req.body.email, 160).toLowerCase();
    const trackId = sanitizeText(req.body.trackId, 40);
    if (!isValidEmail(email)) return res.status(400).json({ error: 'Valid tutor email required.' });
    if (!TRACKS.some(t => t.id === trackId)) return res.status(400).json({ error: 'Valid track ID required.' });

    const inviteToken = crypto.randomBytes(24).toString('hex');
    await db.collection('invites').insertOne({
      token: inviteToken,
      email,
      trackId,
      used: false,
      createdAt: new Date().toISOString()
    });
    res.status(201).json({ inviteToken, email, trackId });
  } catch (err) {
    res.status(500).json({ error: 'Failed to create tutor invite.' });
  }
});

app.post('/api/auth/accept-invite', async (req, res) => {
  try {
    const inviteToken = sanitizeText(req.body.inviteToken, 80);
    const name = sanitizeText(req.body.name, 80);
    const password = String(req.body.password || '');

    if (name.length < 2) return res.status(400).json({ error: 'Name must be at least 2 characters.' });
    if (password.length < 10) return res.status(400).json({ error: 'Staff password must be at least 10 characters.' });

    const invite = await db.collection('invites').findOne({ token: inviteToken, used: false });
    if (!invite) return res.status(400).json({ error: 'Invalid or already used invite token.' });

    const existing = await db.collection('users').findOne({ email: invite.email });
    if (existing) return res.status(409).json({ error: 'User with this email already exists.' });

    const tutor = {
      name,
      email: invite.email,
      role: 'tutor',
      trackId: invite.trackId,
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString()
    };

    await db.collection('users').insertOne(tutor);
    await db.collection('invites').updateOne({ token: inviteToken }, { $set: { used: true } });

    const token = createSession(tutor);
    res.status(201).json({
      token,
      user: { name: tutor.name, email: tutor.email, role: tutor.role, trackId: tutor.trackId }
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to activate tutor account.' });
  }
});

app.get('/api/dashboard/submissions', requireAuth(['admin', 'tutor']), async (req, res) => {
  try {
    const query = { status: { $ne: 'Superseded' } };
    if (req.user.role === 'tutor') query.trackId = req.user.trackId;
    res.json(await db.collection('submissions').find(query).sort({ createdAt: -1 }).limit(200).toArray());
  } catch (err) { res.status(500).json({ error: 'Failed to load review queue.' }); }
});

async function ownedSub(req, res) {
  const sub = await db.collection('submissions').findOne({ subId: sanitizeText(req.params.subId, 40) });
  if (!sub) { res.status(404).json({ error: 'Submission not found.' }); return null; }
  if (req.user.role === 'tutor' && sub.trackId !== req.user.trackId) { res.status(403).json({ error: 'You can only manage submissions in your assigned track.' }); return null; }
  return sub;
}

app.post('/api/dashboard/approve/:subId', requireAuth(['admin', 'tutor']), async (req, res) => {
  try {
    const sub = await ownedSub(req, res); if (!sub) return;
    const certId = await generateUniqueCertId();
    const issuedAt = new Date().toISOString();
    const proofHash = computeProofHash({ certId, studentName: sub.studentName, trackId: sub.trackId, projectUrl: sub.projectUrl, approvedBy: req.user.name, issuedAt });
    const r = await db.collection('submissions').updateOne(
      { subId: sub.subId, status: { $in: ['Pending Review', 'Needs Revision'] } },
      { $set: { status: 'Approved', featured: Boolean(req.body.featured), certId, approvedBy: req.user.name, issuedAt, proofHash } }
    );
    if (!r.matchedCount) return res.status(400).json({ error: 'This submission cannot be approved (already approved or replaced).' });
    res.json({ message: 'Certificate issued.', certId, proofHash });
  } catch (err) { res.status(500).json({ error: 'Approval failed.' }); }
});

app.post('/api/dashboard/reject/:subId', requireAuth(['admin', 'tutor']), async (req, res) => {
  try {
    const sub = await ownedSub(req, res); if (!sub) return;
    const feedback = sanitizeText(req.body.feedback, 500, true);
    const r = await db.collection('submissions').updateOne({ subId: sub.subId, status: 'Pending Review' }, { $set: { status: 'Needs Revision', feedback: feedback || 'Please review deliverables and resubmit.' } });
    if (!r.matchedCount) return res.status(400).json({ error: 'Only pending submissions can be sent back.' });
    res.json({ message: 'Submission marked as Needs Revision.' });
  } catch (err) { res.status(500).json({ error: 'Failed to update submission.' }); }
});

app.post('/api/dashboard/feature/:subId', requireAuth(['admin', 'tutor']), async (req, res) => {
  try {
    const sub = await ownedSub(req, res); if (!sub) return;
    if (sub.status !== 'Approved' || sub.revoked) return res.status(400).json({ error: 'Only active approved work can be featured.' });
    await db.collection('submissions').updateOne({ subId: sub.subId }, { $set: { featured: !sub.featured } });
    res.json({ message: sub.featured ? 'Removed from showcase.' : 'Added to showcase.' });
  } catch (err) { res.status(500).json({ error: 'Failed to update showcase.' }); }
});

app.post('/api/dashboard/revoke/:subId', requireAuth(['admin']), async (req, res) => {
  try {
    const reason = sanitizeText(req.body.reason, 300) || 'Failed integrity review';
    const r = await db.collection('submissions').updateOne({ subId: sanitizeText(req.params.subId, 40), status: 'Approved' }, { $set: { revoked: true, revokeReason: reason, featured: false } });
    if (!r.matchedCount) return res.status(400).json({ error: 'Only approved certificates can be revoked.' });
    res.json({ message: 'Certificate revoked.' });
  } catch (err) { res.status(500).json({ error: 'Revoke failed.' }); }
});

app.post('/api/dashboard/restore/:subId', requireAuth(['admin']), async (req, res) => {
  try {
    const r = await db.collection('submissions').updateOne({ subId: sanitizeText(req.params.subId, 40), revoked: true }, { $set: { revoked: false, revokeReason: null } });
    if (!r.matchedCount) return res.status(400).json({ error: 'Nothing to restore.' });
    res.json({ message: 'Certificate restored.' });
  } catch (err) { res.status(500).json({ error: 'Restore failed.' }); }
});

// Cohorts (admin sets each track's duration in weeks) and account help
app.get('/api/admin/cohorts', requireAuth(['admin']), async (req, res) => {
  try { res.json(await db.collection('cohorts').find({}).sort({ startDate: -1 }).toArray()); }
  catch (err) { res.status(500).json({ error: 'Failed to load cohorts.' }); }
});
app.post('/api/admin/cohorts', requireAuth(['admin']), async (req, res) => {
  try {
    const c = cohortIn(req.body || {}); if (c.error) return res.status(400).json(c);
    c.id = 'c-' + crypto.randomBytes(3).toString('hex');
    await db.collection('cohorts').insertOne(c);
    res.status(201).json({ message: 'Cohort created.' });
  } catch (err) { res.status(500).json({ error: 'Failed to create cohort.' }); }
});
app.put('/api/admin/cohorts/:id', requireAuth(['admin']), async (req, res) => {
  try {
    const c = cohortIn(req.body || {}); if (c.error) return res.status(400).json(c);
    const r = await db.collection('cohorts').updateOne({ id: sanitizeText(req.params.id, 40) }, { $set: c });
    if (!r.matchedCount) return res.status(404).json({ error: 'Cohort not found.' });
    res.json({ message: 'Cohort saved.' });
  } catch (err) { res.status(500).json({ error: 'Failed to save cohort.' }); }
});
app.delete('/api/admin/cohorts/:id', requireAuth(['admin']), async (req, res) => {
  try {
    const id = sanitizeText(req.params.id, 40);
    if (await db.collection('submissions').findOne({ cohortId: id })) return res.status(400).json({ error: 'This cohort has submissions. Untick "Open to students" instead.' });
    await db.collection('cohorts').deleteOne({ id });
    res.json({ message: 'Cohort deleted.' });
  } catch (err) { res.status(500).json({ error: 'Failed to delete cohort.' }); }
});
app.post('/api/admin/reset-password', requireAuth(['admin']), async (req, res) => {
  try {
    const email = sanitizeText(req.body.email, 160).toLowerCase();
    const pw = String(req.body.newPassword || '');
    if (pw.length < 8 || pw.length > 128) return res.status(400).json({ error: 'New password must be 8 to 128 characters.' });
    const r = await db.collection('users').updateOne({ email, role: { $in: ['student', 'tutor'] } }, { $set: { passwordHash: hashPassword(pw) } });
    if (!r.matchedCount) return res.status(404).json({ error: 'No student or tutor with that email.' });
    for (const [k, v] of sessions) if (v.email === email) sessions.delete(k);
    res.json({ message: 'Password reset. Tell the user to sign in and keep it private.' });
  } catch (err) { res.status(500).json({ error: 'Reset failed.' }); }
});

// 10. Job Board Posting (Admin/Tutor) & Track Cohort Chat (Authenticated Users)
app.post('/api/jobs', requireAuth(['admin', 'tutor']), async (req, res) => {
  try {
    const title = sanitizeText(req.body.title, 100);
    const company = sanitizeText(req.body.company, 100);
    const trackId = sanitizeText(req.body.trackId, 40);
    const location = sanitizeText(req.body.location, 80);
    const applyUrl = sanitizeText(req.body.applyUrl, 300);
    const description = sanitizeText(req.body.description, 800, true);

    if (title.length < 3 || company.length < 2) {
      return res.status(400).json({ error: 'Job title and company are required.' });
    }
    if (!isSafeHttpsUrl(applyUrl)) {
      return res.status(400).json({ error: 'Application URL must be a valid https:// link.' });
    }

    const job = {
      title,
      company,
      trackId: TRACKS.some(t => t.id === trackId) ? trackId : 'general',
      location: location || 'Remote',
      applyUrl,
      description,
      postedBy: req.user.email,
      createdAt: new Date().toISOString()
    };
    await db.collection('jobs').insertOne(job);
    res.status(201).json({ message: 'Job opportunity published.' });
  } catch (err) {
    res.status(500).json({ error: 'Failed to publish job.' });
  }
});

app.delete('/api/jobs/:id', requireAuth(['admin', 'tutor']), async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) return res.status(400).json({ error: 'Bad job id.' });
    const q = { _id: new ObjectId(req.params.id) };
    if (req.user.role === 'tutor') q.postedBy = req.user.email;
    const r = await db.collection('jobs').deleteOne(q);
    if (!r.deletedCount) return res.status(404).json({ error: 'Job not found or not yours.' });
    res.json({ message: 'Job removed.' });
  } catch (err) { res.status(500).json({ error: 'Failed to remove job.' }); }
});

app.get('/api/chat/:trackId', requireAuth(['student', 'tutor', 'admin']), async (req, res) => {
  try {
    const trackId = sanitizeText(req.params.trackId, 40);
    const msgs = await db.collection('chat')
      .find({ trackId })
      .sort({ createdAt: -1 })
      .limit(50)
      .toArray();

    res.json(msgs.reverse().map(m => ({
      senderName: m.senderName,
      senderRole: m.senderRole,
      text: m.text,
      createdAt: m.createdAt
    })));
  } catch (err) {
    res.status(500).json({ error: 'Failed to load chat messages.' });
  }
});

app.post('/api/chat/:trackId', requireAuth(['student', 'tutor', 'admin']), async (req, res) => {
  try {
    const trackId = sanitizeText(req.params.trackId, 40);
    const text = sanitizeText(req.body.text, 500);
    if (!TRACKS.some(t => t.id === trackId)) return res.status(400).json({ error: 'Invalid track room.' });
    if (!text) return res.status(400).json({ error: 'Message cannot be empty.' });

    const msg = {
      trackId,
      senderName: req.user.name,
      senderEmail: req.user.email,
      senderRole: req.user.role,
      text,
      createdAt: new Date().toISOString()
    };
    await db.collection('chat').insertOne(msg);
    res.status(201).json({
      senderName: msg.senderName,
      senderRole: msg.senderRole,
      text: msg.text,
      createdAt: msg.createdAt
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to send message.' });
  }
});

app.use('/api', (req, res) => res.status(404).json({ error: 'Not found.' }));

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

initDB()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Ascend Platform running securely on port ${PORT}`);
    });
  })
  .catch(err => {
    console.error('Database connection failed:', err);
    process.exit(1);
  });
