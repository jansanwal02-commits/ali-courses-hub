import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import multer from 'multer';
import bcrypt from 'bcryptjs';
import {
  claimInitialAdminPassword,
  config,
  createCourse,
  createFundRequest,
  createMember,
  createOtpRecord,
  findMemberByEmail,
  findMemberById,
  formatMoney,
  getActiveCourses,
  getAdminEmail,
  getAdminStats,
  getAllCoursesDesc,
  getFundRequestsWithEmailDesc,
  getMemberOwnedCourses,
  getSetting,
  getSettingsMap,
  getUploadedFile,
  hasAnyAdmin,
  hideCourseById,
  isAdminEmail,
  purchaseCourse,
  reviewFundRequest,
  saveUploadedFile,
  setSetting,
  verifyAdminCredentials,
  verifyOtpRecord,
} from './db.js';
import { sendOtpEmail } from './mailer.js';
import {
  attachSession,
  ensureCsrf,
  generateOtpCode,
  hashOtp,
  verifyCsrf,
} from './session.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SETTING_KEYS = [
  'jazzcash_title',
  'jazzcash_number',
  'easypaisa_title',
  'easypaisa_number',
  'whatsapp_channel',
  'app_download_url',
  'instagram_url',
  'youtube_url',
  'telegram_url',
  'facebook_url',
  'logo_path',
];

const MAX_UPLOAD_BYTES = 4 * 1024 * 1024;
const ALLOWED_MIME_EXT = {
  'image/jpeg': { ext: 'jpg', mime: 'image/jpeg' },
  'image/png': { ext: 'png', mime: 'image/png' },
  'image/webp': { ext: 'webp', mime: 'image/webp' },
};

function detectImageType(buffer) {
  if (!buffer || buffer.length < 12) return null;
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return { ext: 'jpg', mime: 'image/jpeg' };
  }
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return { ext: 'png', mime: 'image/png' };
  }
  if (
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return { ext: 'webp', mime: 'image/webp' };
  }
  return null;
}

async function storeValidatedImage(file, bucket) {
  if (!file || !file.buffer) return null;
  if (!ALLOWED_MIME_EXT[file.mimetype] || file.size > MAX_UPLOAD_BYTES) return null;
  const detected = detectImageType(file.buffer);
  if (!detected) return null;
  const filename = `${crypto.randomBytes(16).toString('hex')}.${detected.ext}`;
  await saveUploadedFile({
    filename,
    bucket,
    mimeType: detected.mime,
    buffer: file.buffer,
  });
  return `uploads/${bucket}/${filename}`;
}

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES },
});

function handleOptionalUpload(fieldName) {
  return (req, res, next) => {
    upload.single(fieldName)(req, res, (err) => {
      if (err) {
        req.uploadError = err.code === 'LIMIT_FILE_SIZE'
          ? 'File must be under 4 MB.'
          : 'Invalid file upload.';
      }
      next();
    });
  };
}

function safeUrl(raw) {
  const val = String(raw || '').trim();
  if (!val) return '';
  if (val.startsWith('/') && !val.startsWith('//')) return val;
  try {
    const parsed = new URL(val);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return parsed.href;
    }
  } catch {
    return '';
  }
  return '';
}

function safeAssetUrl(raw) {
  const val = String(raw || '').trim();
  if (!val) return '';
  if (/^https?:\/\//i.test(val)) return safeUrl(val);
  if (val.startsWith('/') && !val.startsWith('//')) return val;
  if (val.includes('..') || val.includes('\\') || val.includes(':')) return '';
  return `/${val.replace(/^\/+/, '')}`;
}

function formatLabel(key) {
  return key
    .split('_')
    .map((part) => (part ? part[0].toUpperCase() + part.slice(1) : ''))
    .join(' ');
}

function checkCsrf(req, res) {
  if (!verifyCsrf(req)) {
    res.status(403).type('text/plain').send('Invalid form token. Reload and try again.');
    return false;
  }
  return true;
}

function requireMember(req, res, next) {
  if (!req.sessionData.memberId) {
    return res.redirect('/member/login');
  }
  return next();
}

function requireAdmin(req, res, next) {
  if (!req.sessionData.adminId || !isAdminEmail(req.sessionData.adminEmail)) {
    return res.redirect('/admin/login');
  }
  return next();
}

const asyncHandler = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

async function issueOtpChallenge({ email, role }) {
  const code = generateOtpCode();
  const codeHash = hashOtp(email, role, code);
  await createOtpRecord({ email, role, codeHash, ttlMinutes: 10 });
  const delivery = await sendOtpEmail({ to: email, code, role });
  return delivery;
}

const app = express();
app.set('trust proxy', 1);
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(express.urlencoded({ extended: false }));
app.use(attachSession);

// Shared view locals matching includes/header.php and includes/footer.php
app.use(asyncHandler(async (req, res, next) => {
  const [logoPath, whatsappChannel] = await Promise.all([
    getSetting('logo_path', ''),
    getSetting('whatsapp_channel', ''),
  ]);
  res.locals.title = config.siteName;
  res.locals.logoSrc = safeAssetUrl(logoPath);
  res.locals.whatsappChannel = whatsappChannel;
  res.locals.money = formatMoney;
  res.locals.safeUrl = safeUrl;
  res.locals.safeAssetUrl = safeAssetUrl;
  next();
}));

// Static assets (also served directly by Vercel CDN via vercel.json)
app.use('/assets', express.static(path.join(__dirname, 'public', 'assets')));

// Course thumbnails (public, stored in Postgres BYTEA on Vercel or memory locally)
app.get('/uploads/courses/:filename', asyncHandler(async (req, res) => {
  const filename = path.basename(req.params.filename);
  const file = await getUploadedFile({ filename, bucket: 'courses' });
  if (!file) return res.status(404).send('Not found');
  res.setHeader('Content-Type', file.mimeType);
  res.setHeader('Cache-Control', 'public, max-age=86400');
  return res.send(file.buffer);
}));

// Payment proof screenshots (admin-only!)
app.get('/uploads/payments/:filename', requireAdmin, asyncHandler(async (req, res) => {
  const filename = path.basename(req.params.filename);
  const file = await getUploadedFile({ filename, bucket: 'payments' });
  if (!file) return res.status(404).send('Not found');
  res.setHeader('Content-Type', file.mimeType);
  res.setHeader('Cache-Control', 'private, no-store');
  return res.send(file.buffer);
}));

// Home page
app.get(['/', '/index.php'], asyncHandler(async (req, res) => {
  const courses = await getActiveCourses({ sortTrending: true });
  res.render('index', { title: config.siteName, courses });
}));

// Member login (Step 1: email + password -> sends 6-digit email OTP)
app.get(['/member/login', '/member/login.php'], (req, res) => {
  res.render('member/login', {
    title: 'Member login',
    err: '',
    adminEmail: getAdminEmail(),
    csrf: ensureCsrf(req, res),
  });
});

app.post(['/member/login', '/member/login.php'], asyncHandler(async (req, res) => {
  if (!checkCsrf(req, res)) return;
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  const member = await findMemberByEmail(email);
  if (member && (await bcrypt.compare(password, member.password_hash))) {
    try {
      const delivery = await issueOtpChallenge({ email: member.email, role: 'member' });
      const csrf = ensureCsrf(req, res);
      req.saveSession({
        csrf,
        pendingMember: {
          id: member.id,
          email: member.email,
          previewCode: delivery.previewCode || '',
        },
      });
      return res.redirect('/member/verify-otp');
    } catch (err) {
      return res.render('member/login', {
        title: 'Member login',
        err: err instanceof Error ? err.message : 'Unable to send OTP email.',
        adminEmail: getAdminEmail(),
        csrf: ensureCsrf(req, res),
      });
    }
  }

  res.render('member/login', {
    title: 'Member login',
    err: 'Email or password is incorrect.',
    adminEmail: getAdminEmail(),
    csrf: ensureCsrf(req, res),
  });
}));

// Member OTP verification (Step 2)
app.get(['/member/verify-otp', '/member/verify-otp.php'], (req, res) => {
  const pending = req.sessionData.pendingMember;
  if (!pending) return res.redirect('/member/login');
  res.render('member/verify-otp', {
    title: 'Verify login code',
    email: pending.email,
    previewCode: pending.previewCode || '',
    err: '',
    msg: '',
    csrf: ensureCsrf(req, res),
  });
});

app.post(['/member/verify-otp', '/member/verify-otp.php'], asyncHandler(async (req, res) => {
  if (!checkCsrf(req, res)) return;
  const pending = req.sessionData.pendingMember;
  if (!pending) return res.redirect('/member/login');

  if (req.body.action === 'resend') {
    try {
      const delivery = await issueOtpChallenge({ email: pending.email, role: 'member' });
      req.saveSession({
        csrf: ensureCsrf(req, res),
        pendingMember: {
          id: pending.id,
          email: pending.email,
          previewCode: delivery.previewCode || '',
        },
      });
      return res.render('member/verify-otp', {
        title: 'Verify login code',
        email: pending.email,
        previewCode: delivery.previewCode || '',
        err: '',
        msg: 'A new 6-digit verification code has been issued.',
        csrf: ensureCsrf(req, res),
      });
    } catch (err) {
      return res.render('member/verify-otp', {
        title: 'Verify login code',
        email: pending.email,
        previewCode: pending.previewCode || '',
        err: err instanceof Error ? err.message : 'Unable to resend code.',
        msg: '',
        csrf: ensureCsrf(req, res),
      });
    }
  }

  const code = String(req.body.otp || '').trim();
  if (!/^\d{6}$/.test(code)) {
    return res.render('member/verify-otp', {
      title: 'Verify login code',
      email: pending.email,
      previewCode: pending.previewCode || '',
      err: 'Enter the 6-digit code sent to your email.',
      msg: '',
      csrf: ensureCsrf(req, res),
    });
  }

  const codeHash = hashOtp(pending.email, 'member', code);
  const check = await verifyOtpRecord({ email: pending.email, role: 'member', codeHash });
  if (!check.ok) {
    return res.render('member/verify-otp', {
      title: 'Verify login code',
      email: pending.email,
      previewCode: pending.previewCode || '',
      err: check.error,
      msg: '',
      csrf: ensureCsrf(req, res),
    });
  }

  req.saveSession({
    csrf: crypto.randomBytes(32).toString('hex'),
    memberId: pending.id,
    memberEmail: pending.email,
  });
  return res.redirect('/member/dashboard');
}));

// Member registration (creates account, then verifies email via OTP)
app.get(['/member/register', '/member/register.php'], (req, res) => {
  res.render('member/register', {
    title: 'Create member account',
    err: '',
    csrf: ensureCsrf(req, res),
  });
});

app.post(['/member/register', '/member/register.php'], asyncHandler(async (req, res) => {
  if (!checkCsrf(req, res)) return;
  const name = String(req.body.name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const validEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);

  let errMsg = '';
  if (name && validEmail && password.length >= 10) {
    try {
      const passwordHash = await bcrypt.hash(password, 10);
      const member = await createMember({ name, email, passwordHash });
      const delivery = await issueOtpChallenge({ email: member.email, role: 'member' });
      req.saveSession({
        csrf: ensureCsrf(req, res),
        pendingMember: {
          id: member.id,
          email: member.email,
          previewCode: delivery.previewCode || '',
        },
      });
      return res.redirect('/member/verify-otp');
    } catch {
      errMsg = 'That email may already be registered.';
    }
  } else {
    errMsg = 'Enter your name, valid email and password of at least 10 characters.';
  }

  res.render('member/register', {
    title: 'Create member account',
    err: errMsg,
    csrf: ensureCsrf(req, res),
  });
}));

app.get(['/member/logout', '/member/logout.php'], (req, res) => {
  req.clearSession();
  res.redirect('/member/login');
});

app.get(['/member/dashboard', '/member/dashboard.php'], requireMember, asyncHandler(async (req, res) => {
  const member = await findMemberById(req.sessionData.memberId);
  if (!member) {
    req.clearSession();
    return res.redirect('/member/login');
  }
  const [owned, courses] = await Promise.all([
    getMemberOwnedCourses(member.id),
    getActiveCourses(),
  ]);
  res.render('member/dashboard', {
    title: 'Member dashboard',
    member,
    owned,
    courses,
    csrf: ensureCsrf(req, res),
  });
}));

app.get(['/member/fund', '/member/fund.php'], requireMember, asyncHandler(async (req, res) => {
  const s = await getSettingsMap([
    'jazzcash_title',
    'jazzcash_number',
    'easypaisa_title',
    'easypaisa_number',
  ]);
  res.render('member/fund', {
    title: 'Add wallet funds',
    msg: '',
    ok: false,
    jazzcashTitle: s.jazzcash_title,
    jazzcashNumber: s.jazzcash_number,
    easypaisaTitle: s.easypaisa_title,
    easypaisaNumber: s.easypaisa_number,
    csrf: ensureCsrf(req, res),
  });
}));

app.post(
  ['/member/fund', '/member/fund.php'],
  requireMember,
  handleOptionalUpload('proof'),
  asyncHandler(async (req, res) => {
    if (!checkCsrf(req, res)) return;

    const amount = Number(req.body.amount || 0);
    const method = String(req.body.method || '');
    const sender = String(req.body.sender || '').trim();
    const transactionId = String(req.body.transaction_id || '').trim();

    let msg = '';
    let ok = false;

    if (
      !req.uploadError &&
      Number.isFinite(amount) &&
      amount > 0 &&
      amount <= 1000000 &&
      (method === 'JazzCash' || method === 'Easypaisa') &&
      sender &&
      transactionId &&
      req.file
    ) {
      const proofPath = await storeValidatedImage(req.file, 'payments');
      if (proofPath) {
        await createFundRequest({
          memberId: req.sessionData.memberId,
          amount,
          method,
          senderName: sender,
          transactionId,
          proofPath,
        });
        msg = 'Request submitted. Wallet is credited only after admin verification.';
        ok = true;
      }
    }

    if (!msg) {
      msg = req.uploadError || 'Please complete all fields and upload a valid image under 4 MB.';
    }

    const s = await getSettingsMap([
      'jazzcash_title',
      'jazzcash_number',
      'easypaisa_title',
      'easypaisa_number',
    ]);
    res.render('member/fund', {
      title: 'Add wallet funds',
      msg,
      ok,
      jazzcashTitle: s.jazzcash_title,
      jazzcashNumber: s.jazzcash_number,
      easypaisaTitle: s.easypaisa_title,
      easypaisaNumber: s.easypaisa_number,
      csrf: ensureCsrf(req, res),
    });
  }),
);

app.post(['/member/buy', '/member/buy.php'], requireMember, asyncHandler(async (req, res) => {
  if (!checkCsrf(req, res)) return;
  const courseId = Number(req.body.course_id || 0);
  let msg = '';
  let ok = false;
  try {
    await purchaseCourse({ memberId: req.sessionData.memberId, courseId });
    msg = 'Purchase successful. Course is now in your learning dashboard.';
    ok = true;
  } catch (err) {
    msg = err instanceof Error ? err.message : 'Unable to complete purchase.';
  }
  res.render('member/buy', { title: 'Purchase result', msg, ok });
}));

app.get(['/member/buy', '/member/buy.php'], requireMember, (req, res) => {
  res.status(400).type('text/plain').send('Invalid request');
});

// Admin login (always recognizes jansanwal02@gmail.com as the admin email)
app.get(['/admin/login', '/admin/login.php'], asyncHandler(async (req, res) => {
  const adminConfigured = await hasAnyAdmin();
  res.render('admin/login', {
    title: 'Admin login',
    err: '',
    msg: '',
    adminEmail: getAdminEmail(),
    needsSetup: !adminConfigured,
    csrf: ensureCsrf(req, res),
  });
}));

app.post(['/admin/login', '/admin/login.php'], asyncHandler(async (req, res) => {
  if (!checkCsrf(req, res)) return;
  const adminEmail = getAdminEmail();
  const submittedEmail = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const adminConfigured = await hasAnyAdmin();

  // First-run setup mode when ADMIN_PASSWORD is not set and no admin exists yet
  if (req.body.action === 'setup' && !adminConfigured) {
    try {
      await claimInitialAdminPassword(submittedEmail, password);
      return res.render('admin/login', {
        title: 'Admin login',
        err: '',
        msg: 'Admin password saved. Sign in below to receive your 6-digit email verification code.',
        adminEmail,
        needsSetup: false,
        csrf: ensureCsrf(req, res),
      });
    } catch (err) {
      return res.render('admin/login', {
        title: 'Admin login',
        err: err instanceof Error ? err.message : 'Unable to complete admin setup.',
        msg: '',
        adminEmail,
        needsSetup: true,
        csrf: ensureCsrf(req, res),
      });
    }
  }

  const admin = await verifyAdminCredentials(submittedEmail, password);
  if (admin) {
    try {
      const delivery = await issueOtpChallenge({ email: admin.email, role: 'admin' });
      req.saveSession({
        csrf: ensureCsrf(req, res),
        pendingAdmin: {
          id: admin.id,
          email: admin.email,
          previewCode: delivery.previewCode || '',
        },
      });
      return res.redirect('/admin/verify-otp');
    } catch (err) {
      return res.render('admin/login', {
        title: 'Admin login',
        err: err instanceof Error ? err.message : 'Unable to send OTP email.',
        msg: '',
        adminEmail,
        needsSetup: !adminConfigured,
        csrf: ensureCsrf(req, res),
      });
    }
  }

  res.render('admin/login', {
    title: 'Admin login',
    err: isAdminEmail(submittedEmail)
      ? 'Login details are incorrect.'
      : `Admin access is restricted to ${adminEmail}.`,
    msg: '',
    adminEmail,
    needsSetup: !adminConfigured,
    csrf: ensureCsrf(req, res),
  });
}));

// Admin OTP verification (Step 2)
app.get(['/admin/verify-otp', '/admin/verify-otp.php'], (req, res) => {
  const pending = req.sessionData.pendingAdmin;
  if (!pending || !isAdminEmail(pending.email)) return res.redirect('/admin/login');
  res.render('admin/verify-otp', {
    title: 'Admin verification code',
    email: pending.email,
    previewCode: pending.previewCode || '',
    err: '',
    msg: '',
    csrf: ensureCsrf(req, res),
  });
});

app.post(['/admin/verify-otp', '/admin/verify-otp.php'], asyncHandler(async (req, res) => {
  if (!checkCsrf(req, res)) return;
  const pending = req.sessionData.pendingAdmin;
  if (!pending || !isAdminEmail(pending.email)) return res.redirect('/admin/login');

  if (req.body.action === 'resend') {
    try {
      const delivery = await issueOtpChallenge({ email: pending.email, role: 'admin' });
      req.saveSession({
        csrf: ensureCsrf(req, res),
        pendingAdmin: {
          id: pending.id,
          email: pending.email,
          previewCode: delivery.previewCode || '',
        },
      });
      return res.render('admin/verify-otp', {
        title: 'Admin verification code',
        email: pending.email,
        previewCode: delivery.previewCode || '',
        err: '',
        msg: 'A new 6-digit verification code has been issued.',
        csrf: ensureCsrf(req, res),
      });
    } catch (err) {
      return res.render('admin/verify-otp', {
        title: 'Admin verification code',
        email: pending.email,
        previewCode: pending.previewCode || '',
        err: err instanceof Error ? err.message : 'Unable to resend code.',
        msg: '',
        csrf: ensureCsrf(req, res),
      });
    }
  }

  const code = String(req.body.otp || '').trim();
  if (!/^\d{6}$/.test(code)) {
    return res.render('admin/verify-otp', {
      title: 'Admin verification code',
      email: pending.email,
      previewCode: pending.previewCode || '',
      err: 'Enter the 6-digit code sent to your email.',
      msg: '',
      csrf: ensureCsrf(req, res),
    });
  }

  const codeHash = hashOtp(pending.email, 'admin', code);
  const check = await verifyOtpRecord({ email: pending.email, role: 'admin', codeHash });
  if (!check.ok) {
    return res.render('admin/verify-otp', {
      title: 'Admin verification code',
      email: pending.email,
      previewCode: pending.previewCode || '',
      err: check.error,
      msg: '',
      csrf: ensureCsrf(req, res),
    });
  }

  req.saveSession({
    csrf: crypto.randomBytes(32).toString('hex'),
    adminId: pending.id,
    adminEmail: pending.email,
  });
  return res.redirect('/admin');
}));

app.get(['/admin/logout', '/admin/logout.php'], (req, res) => {
  req.clearSession();
  res.redirect('/admin/login');
});

app.get(['/admin', '/admin/', '/admin/index.php'], requireAdmin, asyncHandler(async (req, res) => {
  const stats = await getAdminStats();
  res.render('admin/index', {
    title: 'Admin Dashboard',
    adminEmail: req.sessionData.adminEmail,
    stats,
  });
}));

app.get(['/admin/courses', '/admin/courses.php'], requireAdmin, asyncHandler(async (req, res) => {
  const rows = await getAllCoursesDesc();
  res.render('admin/courses', {
    title: 'Manage courses',
    msg: '',
    ok: false,
    rows,
    csrf: ensureCsrf(req, res),
  });
}));

app.post(
  ['/admin/courses', '/admin/courses.php'],
  requireAdmin,
  handleOptionalUpload('thumbnail'),
  asyncHandler(async (req, res) => {
    if (!checkCsrf(req, res)) return;
    const action = String(req.body.action || '');
    let msg = '';
    let ok = false;

    if (action === 'delete') {
      await hideCourseById(req.body.id);
      msg = 'Course hidden.';
      ok = true;
    } else {
      const title = String(req.body.title || '').trim();
      const description = String(req.body.description || '').trim();
      const price = Number(req.body.price || 0);
      const isTrending = req.body.trending === '1';
      let thumbnail = '';

      if (req.file && !req.uploadError) {
        const saved = await storeValidatedImage(req.file, 'courses');
        if (saved) thumbnail = saved;
      }

      if (title && Number.isFinite(price) && price > 0) {
        await createCourse({ title, description, price, thumbnail, isTrending });
        msg = 'Course added.';
        ok = true;
      } else {
        msg = 'Enter title and a valid price.';
      }
    }

    const rows = await getAllCoursesDesc();
    res.render('admin/courses', {
      title: 'Manage courses',
      msg,
      ok,
      rows,
      csrf: ensureCsrf(req, res),
    });
  }),
);

app.get(['/admin/payments', '/admin/payments.php'], requireAdmin, asyncHandler(async (req, res) => {
  const rows = await getFundRequestsWithEmailDesc();
  res.render('admin/payments', {
    title: 'Payment review',
    msg: '',
    rows,
    csrf: ensureCsrf(req, res),
  });
}));

app.post(['/admin/payments', '/admin/payments.php'], requireAdmin, asyncHandler(async (req, res) => {
  if (!checkCsrf(req, res)) return;
  const id = Number(req.body.id || 0);
  const action = String(req.body.action || '');
  let msg = '';
  try {
    const status = await reviewFundRequest({ id, action });
    msg = `Request ${status}.`;
  } catch (err) {
    msg = err instanceof Error ? err.message : 'Unable to review request.';
  }
  const rows = await getFundRequestsWithEmailDesc();
  res.render('admin/payments', {
    title: 'Payment review',
    msg,
    rows,
    csrf: ensureCsrf(req, res),
  });
}));

app.get(['/admin/settings', '/admin/settings.php'], requireAdmin, asyncHandler(async (req, res) => {
  const map = await getSettingsMap(SETTING_KEYS);
  const fields = SETTING_KEYS.map((key) => ({
    key,
    label: formatLabel(key),
    value: map[key] || '',
  }));
  res.render('admin/settings', {
    title: 'Website settings',
    msg: '',
    fields,
    csrf: ensureCsrf(req, res),
  });
}));

app.post(['/admin/settings', '/admin/settings.php'], requireAdmin, asyncHandler(async (req, res) => {
  if (!checkCsrf(req, res)) return;
  for (const key of SETTING_KEYS) {
    await setSetting(key, String(req.body[key] || '').trim());
  }
  const map = await getSettingsMap(SETTING_KEYS);
  const fields = SETTING_KEYS.map((key) => ({
    key,
    label: formatLabel(key),
    value: map[key] || '',
  }));
  res.render('admin/settings', {
    title: 'Website settings',
    msg: 'Settings saved.',
    fields,
    csrf: ensureCsrf(req, res),
  });
}));

// Error handler
app.use((err, req, res, _next) => {
  console.error('[ALI COURSES HUB]', err?.message || err);
  res.status(500).type('text/plain').send('Something went wrong. Please try again.');
});

// 404 fallback
app.use((req, res) => {
  res.status(404).type('text/plain').send('Not found');
});

export default app;
