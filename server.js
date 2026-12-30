import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import multer from 'multer';
import crypto from 'crypto';
import fs from 'fs/promises';
import { createClient } from '@supabase/supabase-js';
import path from 'path';
import { fileURLToPath } from 'url';
import { CertificateInputError, checkCertificateImage, listDetails, parseFields, readIssuer } from './lib/certificate-file.js';

const {
  PORT = 3000,
  SUPABASE_URL: rawSupabaseUrl,
  SUPABASE_ANON_KEY: rawSupabaseAnonKey,
  SUPABASE_SERVICE_ROLE_KEY: rawSupabaseServiceRoleKey,
  SUPABASE_BUCKET = 'product-images',
  SIGNED_URL_EXPIRES_IN = 31536000,
  ADMIN_EMAILS = '',
  PUBLIC_BASE_URL = ''
} = process.env;

const normalizeSupabaseKey = (value) => {
  const normalized = String(value || '').trim();
  const jwtStart = normalized.indexOf('eyJ');
  return jwtStart >= 0 ? normalized.slice(jwtStart) : normalized;
};

const SUPABASE_URL = String(rawSupabaseUrl || '').trim();
const SUPABASE_ANON_KEY = normalizeSupabaseKey(rawSupabaseAnonKey);
const SUPABASE_SERVICE_ROLE_KEY = normalizeSupabaseKey(rawSupabaseServiceRoleKey);

if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
  console.error('Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY in environment.');
  process.exit(1);
}

if (SUPABASE_ANON_KEY && SUPABASE_ANON_KEY === SUPABASE_SERVICE_ROLE_KEY) {
  console.warn('SUPABASE_ANON_KEY matches SUPABASE_SERVICE_ROLE_KEY. Update .env with the real anon key for safe browser auth.');
}

const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false }
});

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const LOCAL_CONTACT_SETTINGS_PATH = path.join(__dirname, 'data', 'site-settings.json');
const MAX_UPLOAD_MB = 10;

const app = express();
app.set('views', path.join(__dirname, 'views'));
app.set('view engine', 'ejs');
app.use(cors({
  origin: true,
  credentials: true,
  allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json());

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_MB * 1024 * 1024 }
});
const uploadProductFiles = upload.fields([
  { name: 'image', maxCount: 1 },
  { name: 'certificate', maxCount: 1 }
]);

const sanitizeFilename = (name) => name.replace(/[^a-zA-Z0-9._-]/g, '_');
const normalizeBaseUrl = (url) => String(url || '').trim().replace(/\/+$/, '');
const DEFAULT_CONTACT_SETTINGS = {
  phone: null,
  email: null,
  facebook_url: null,
  qr_image_url: null,
  qr_image_path: null
};
const adminEmailSet = new Set(
  String(ADMIN_EMAILS)
    .split(',')
    .map((email) => email.trim().toLowerCase())
    .filter(Boolean)
);

function isMissingSiteSettingsSchemaError(error) {
  const message = String(error?.message || '');
  return message.includes('site_settings') && (
    message.includes('schema cache') ||
    message.includes('qr_image_url does not exist') ||
    message.includes('qr_image_path does not exist')
  );
}

async function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing Authorization bearer token.' });
  }

  const token = authHeader.slice(7).trim();
  if (!token) {
    return res.status(401).json({ error: 'Missing access token.' });
  }

  const { data, error } = await supabase.auth.getUser(token);
  if (error || !data?.user) {
    return res.status(401).json({ error: 'Invalid or expired token.' });
  }

  req.user = data.user;
  return next();
}

function userHasAdminRole(user) {
  if (!user) return false;
  const email = String(user.email || '').toLowerCase();
  if (adminEmailSet.size > 0 && email && adminEmailSet.has(email)) return true;

  const appRole = user.app_metadata?.role;
  const userRole = user.user_metadata?.role;
  if (appRole === 'admin' || userRole === 'admin') return true;

  const appRoles = user.app_metadata?.roles;
  const userRoles = user.user_metadata?.roles;
  if (Array.isArray(appRoles) && appRoles.includes('admin')) return true;
  if (Array.isArray(userRoles) && userRoles.includes('admin')) return true;

  return false;
}

async function requireAdmin(req, res, next) {
  await requireAuth(req, res, async () => {
    if (!userHasAdminRole(req.user)) {
      return res.status(403).json({ error: 'Admin access required.' });
    }
    return next();
  });
}

const signedUrlExpiresIn = Number(SIGNED_URL_EXPIRES_IN) || 31536000;

async function getSignedImageUrl(imagePath) {
  if (!imagePath) return null;
  const { data, error } = await supabase.storage
    .from(SUPABASE_BUCKET)
    .createSignedUrl(imagePath, signedUrlExpiresIn);

  if (error) {
    console.warn(`Failed to sign image ${imagePath}: ${error.message}`);
    return null;
  }
  return data.signedUrl;
}

async function uploadImage(file) {
  if (!file) return { imageUrl: null, imagePath: null };

  const extension = file.originalname.includes('.')
    ? file.originalname.split('.').pop()
    : 'bin';
  const safeName = sanitizeFilename(file.originalname || `image.${extension}`);
  const fileName = `${crypto.randomUUID()}-${safeName}`;
  const filePath = `products/${fileName}`;

  const { error: uploadError } = await supabase.storage
    .from(SUPABASE_BUCKET)
    .upload(filePath, file.buffer, {
      contentType: file.mimetype,
      upsert: false
    });

  if (uploadError) {
    throw new Error(`Upload failed: ${uploadError.message}`);
  }

  const imageUrl = await getSignedImageUrl(filePath);
  return { imageUrl, imagePath: filePath };
}

async function deleteImage(imagePath) {
  if (!imagePath) return;
  const { error } = await supabase.storage.from(SUPABASE_BUCKET).remove([imagePath]);
  if (error) {
    console.warn(`Failed to delete image ${imagePath}: ${error.message}`);
  }
}

async function resolveImageUrl(record) {
  if (!record) return record;
  const [signedUrl, certificateUrl] = await Promise.all([
    getSignedImageUrl(record.image_path),
    getSignedImageUrl(parseFields(record.description).certificatePath)
  ]);
  return {
    ...record,
    image_url: signedUrl || record.image_url || null,
    certificate_url: certificateUrl
  };
}

/**
 * Works out the description to save and stores a newly uploaded certificate file.
 * The file path always comes from the server, never from the submitted description.
 */
async function prepareCertificate(req, existingDescription = null) {
  const file = req.files?.certificate?.[0];
  const { certificatePath: submittedPath, ...fields } = parseFields(req.body.description);
  const currentPath = parseFields(existingDescription).certificatePath || null;
  const keptPath = req.body.removeCertificate === 'true' ? null : currentPath;

  if (!file && !keptPath) {
    const description = submittedPath === undefined
      ? normalizeOptionalText(req.body.description)
      : JSON.stringify(fields);
    return { description, uploadedPath: null, stalePath: currentPath };
  }

  if (file) checkCertificateImage(file);
  const ownHosts = [req.hostname, PUBLIC_BASE_URL && new URL(PUBLIC_BASE_URL).hostname].filter(Boolean);
  const issuer = readIssuer(fields, ownHosts);
  const uploadedPath = file ? (await uploadImage(file)).imagePath : null;

  return {
    description: JSON.stringify({ ...fields, ...issuer, certificatePath: uploadedPath || keptPath }),
    uploadedPath,
    stalePath: uploadedPath ? currentPath : null
  };
}

function sendSaveError(res, err) {
  const status = err instanceof CertificateInputError ? 400 : 500;
  return res.status(status).json({ error: err.message });
}

function normalizeOptionalText(value) {
  if (value === undefined || value === null) return null;
  const normalized = String(value).trim();
  return normalized === '' ? null : normalized;
}

function normalizeEmail(value) {
  const normalized = normalizeOptionalText(value);
  if (!normalized) return null;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)) {
    throw new Error('Email must be a valid email address.');
  }
  return normalized.toLowerCase();
}

function normalizeFacebookUrl(value) {
  const normalized = normalizeOptionalText(value);
  if (!normalized) return null;

  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    throw new Error('Facebook link must be a valid absolute URL.');
  }

  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Facebook link must start with http:// or https://.');
  }

  return parsed.toString();
}

function normalizeContactSettings(input = {}) {
  return {
    phone: normalizeOptionalText(input.phone),
    email: normalizeEmail(input.email),
    facebook_url: normalizeFacebookUrl(input.facebook_url)
  };
}

async function resolveContactSettings(settings) {
  if (!settings) return { ...DEFAULT_CONTACT_SETTINGS };

  if (!settings.qr_image_path) {
    return {
      ...DEFAULT_CONTACT_SETTINGS,
      ...settings,
      qr_image_url: settings.qr_image_url || null
    };
  }

  const signedUrl = await getSignedImageUrl(settings.qr_image_path);
  return {
    ...DEFAULT_CONTACT_SETTINGS,
    ...settings,
    qr_image_url: signedUrl || settings.qr_image_url || null
  };
}

async function getContactSettings() {
  const { data, error } = await supabase
    .from('site_settings')
    .select('phone, email, facebook_url, qr_image_url, qr_image_path')
    .eq('key', 'global')
    .maybeSingle();

  if (error) {
    if (isMissingSiteSettingsSchemaError(error)) {
      return readLocalContactSettings();
    }
    throw new Error(error.message);
  }

  return resolveContactSettings({
    ...DEFAULT_CONTACT_SETTINGS,
    ...(data || {})
  });
}

async function readLocalContactSettings() {
  try {
    const raw = await fs.readFile(LOCAL_CONTACT_SETTINGS_PATH, 'utf8');
    const parsed = JSON.parse(raw);
    return resolveContactSettings({
      ...DEFAULT_CONTACT_SETTINGS,
      ...parsed
    });
  } catch (err) {
    if (err?.code === 'ENOENT') {
      return { ...DEFAULT_CONTACT_SETTINGS };
    }
    throw new Error(`Unable to read local contact settings: ${err.message}`);
  }
}

async function writeLocalContactSettings(settings) {
  await fs.mkdir(path.dirname(LOCAL_CONTACT_SETTINGS_PATH), { recursive: true });
  await fs.writeFile(
    LOCAL_CONTACT_SETTINGS_PATH,
    JSON.stringify({
      ...DEFAULT_CONTACT_SETTINGS,
      ...settings
    }, null, 2),
    'utf8'
  );

  return resolveContactSettings({
    ...DEFAULT_CONTACT_SETTINGS,
    ...settings
  });
}

async function renderPublicIndex(req, res) {
  let contactSettings = DEFAULT_CONTACT_SETTINGS;

  try {
    contactSettings = await getContactSettings();
  } catch (err) {
    console.warn(`Failed to load contact settings: ${err.message}`);
  }

  return res.render('index', {
    contactSettings
  });
}

app.get(['/', '/index.html'], renderPublicIndex);

app.get('/api/status', (req, res) => {
  res.json({ status: 'ok', service: 'products-api' });
});

app.get('/config', (req, res) => {
  if (!SUPABASE_URL || !SUPABASE_ANON_KEY) {
    return res.status(500).json({ error: 'Missing SUPABASE_URL or SUPABASE_ANON_KEY.' });
  }
  return res.json({
    supabaseUrl: SUPABASE_URL,
    supabaseAnonKey: SUPABASE_ANON_KEY,
    publicBaseUrl: normalizeBaseUrl(PUBLIC_BASE_URL)
  });
});

app.get('/auth/me', requireAuth, async (req, res) => {
  return res.json({
    user: {
      id: req.user.id,
      email: req.user.email || null
    },
    isAdmin: userHasAdminRole(req.user)
  });
});

app.get('/settings/contact', requireAdmin, async (req, res) => {
  try {
    return res.json(await getContactSettings());
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.put('/settings/contact', requireAdmin, upload.single('qrImage'), async (req, res) => {
  try {
    const payload = normalizeContactSettings(req.body || {});
    const removeQrImage = String(req.body?.removeQrImage || '').toLowerCase() === 'true';
    const existingSettings = await getContactSettings();
    let nextQrImagePath = existingSettings.qr_image_path || null;
    let nextQrImageUrl = existingSettings.qr_image_url || null;

    if (req.file) {
      const uploadedQrImage = await uploadImage(req.file);
      nextQrImagePath = uploadedQrImage.imagePath;
      nextQrImageUrl = uploadedQrImage.imageUrl;
    } else if (removeQrImage) {
      nextQrImagePath = null;
      nextQrImageUrl = null;
    }

    if (req.file && existingSettings.qr_image_path) {
      await deleteImage(existingSettings.qr_image_path);
    } else if (removeQrImage && existingSettings.qr_image_path) {
      await deleteImage(existingSettings.qr_image_path);
    }

    const settingsRecord = {
      key: 'global',
      ...payload,
      qr_image_path: nextQrImagePath,
      qr_image_url: nextQrImageUrl
    };

    const { data, error } = await supabase
      .from('site_settings')
      .upsert(settingsRecord, {
        onConflict: 'key'
      })
      .select('phone, email, facebook_url, qr_image_url, qr_image_path')
      .single();

    if (error) {
      if (isMissingSiteSettingsSchemaError(error)) {
        return res.json(await writeLocalContactSettings(settingsRecord));
      }
      return res.status(500).json({ error: error.message });
    }

    return res.json(await resolveContactSettings({
      ...DEFAULT_CONTACT_SETTINGS,
      ...(data || {})
    }));
  } catch (err) {
    const statusCode = err.message.includes('must') || err.message.includes('valid') ? 400 : 500;
    return res.status(statusCode).json({ error: err.message });
  }
});

app.get(['/admin', '/admin.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'admin.html'));
});

// Public endpoint to get certificate by name (certId) - no auth required
app.get('/certificate/:name', async (req, res) => {
  const { name } = req.params;
  const { data, error } = await supabase
    .from('products')
    .select('*')
    .eq('name', name)
    .single();

  if (error) return res.status(404).json({ error: 'Certificate not found.' });
  return res.json(await resolveImageUrl(data));
});

// Public page that shows the uploaded certificate file
app.get('/report/:name', async (req, res) => {
  const { name } = req.params;

  try {
    const { data, error } = await supabase
      .from('products')
      .select('*')
      .eq('name', name)
      .order('created_at', { ascending: false })
      .limit(1);

    if (error) throw new Error(error.message);
    if (data.length === 0) {
      return res.status(404).render('certificate', {
        certificate: null,
        notice: {
          title: 'Certificate not found',
          message: `No certificate matches "${name}". Check the number, then search again.`
        }
      });
    }

    const fields = parseFields(data[0].description);
    const { certificatePath, issuer, issuerUrl } = fields;
    if (!certificatePath) return res.redirect(`/?id=${encodeURIComponent(name)}`);

    const imageUrl = await getSignedImageUrl(certificatePath);
    if (!imageUrl) throw new Error('Certificate file is missing from storage.');
    return res.render('certificate', {
      certificate: { id: name, imageUrl, issuer, issuerUrl, details: listDetails(fields) }
    });
  } catch (err) {
    console.error(`Failed to load certificate ${name}: ${err.message}`);
    return res.status(500).render('certificate', {
      certificate: null,
      notice: {
        title: 'Certificate unavailable',
        message: 'The certificate could not be loaded. Try again in a few minutes.'
      }
    });
  }
});

// Public endpoint to get all certificate names for random selection
app.get('/certificates/names', async (req, res) => {
  const { data, error } = await supabase
    .from('products')
    .select('name')
    .order('created_at', { ascending: false });

  if (error) return res.status(500).json({ error: error.message });
  return res.json(data.map(p => p.name));
});

app.get('/products', requireAdmin, async (req, res) => {
  const { data, error } = await supabase
    .from('products')
    .select('*')
    .order('created_at', { ascending: false });

  if (error) return res.status(500).json({ error: error.message });
  const withUrls = await Promise.all(data.map(resolveImageUrl));
  return res.json(withUrls);
});

app.get('/products/:id', requireAdmin, async (req, res) => {
  const { id } = req.params;
  const { data, error } = await supabase
    .from('products')
    .select('*')
    .eq('id', id)
    .single();

  if (error) return res.status(404).json({ error: error.message });
  return res.json(await resolveImageUrl(data));
});

app.post('/products', requireAdmin, uploadProductFiles, async (req, res) => {
  let uploadedPath = null;
  try {
    const { name, price } = req.body;

    if (!name || String(name).trim() === '') {
      return res.status(400).json({ error: 'Name is required.' });
    }

    const parsedPrice = Number(price);
    if (Number.isNaN(parsedPrice) || parsedPrice < 0) {
      return res.status(400).json({ error: 'Price must be a non-negative number.' });
    }

    const certificate = await prepareCertificate(req);
    uploadedPath = certificate.uploadedPath;
    const { imageUrl, imagePath } = await uploadImage(req.files?.image?.[0]);

    const { data, error } = await supabase
      .from('products')
      .insert({
        name: String(name).trim(),
        description: certificate.description,
        price: parsedPrice,
        image_url: imageUrl,
        image_path: imagePath
      })
      .select('*')
      .single();

    if (error) throw new Error(error.message);
    return res.status(201).json(data);
  } catch (err) {
    await deleteImage(uploadedPath);
    return sendSaveError(res, err);
  }
});

app.put('/products/:id', requireAdmin, uploadProductFiles, async (req, res) => {
  let uploadedPath = null;
  try {
    const { id } = req.params;
    const { name, description, price } = req.body;

    const { data: existing, error: existingError } = await supabase
      .from('products')
      .select('*')
      .eq('id', id)
      .single();

    if (existingError || !existing) {
      return res.status(404).json({ error: 'Product not found.' });
    }

    const updates = {};
    if (name !== undefined) {
      if (String(name).trim() === '') {
        return res.status(400).json({ error: 'Name cannot be empty.' });
      }
      updates.name = String(name).trim();
    }

    if (price !== undefined) {
      const parsedPrice = Number(price);
      if (Number.isNaN(parsedPrice) || parsedPrice < 0) {
        return res.status(400).json({ error: 'Price must be a non-negative number.' });
      }
      updates.price = parsedPrice;
    }

    let stalePath = null;
    if (description !== undefined) {
      const certificate = await prepareCertificate(req, existing.description);
      updates.description = certificate.description;
      uploadedPath = certificate.uploadedPath;
      stalePath = certificate.stalePath;
    }

    const imageFile = req.files?.image?.[0];
    if (imageFile) {
      await deleteImage(existing.image_path);
      const { imageUrl, imagePath } = await uploadImage(imageFile);
      updates.image_url = imageUrl;
      updates.image_path = imagePath;
    } else if (existing.image_path) {
      updates.image_url = await getSignedImageUrl(existing.image_path);
    }

    const { data, error } = await supabase
      .from('products')
      .update(updates)
      .eq('id', id)
      .select('*')
      .single();

    if (error) throw new Error(error.message);
    await deleteImage(stalePath);
    return res.json(data);
  } catch (err) {
    await deleteImage(uploadedPath);
    return sendSaveError(res, err);
  }
});

app.delete('/products/:id', requireAdmin, async (req, res) => {
  try {
    const { id } = req.params;

    const { data: existing, error: existingError } = await supabase
      .from('products')
      .select('*')
      .eq('id', id)
      .single();

    if (existingError || !existing) {
      return res.status(404).json({ error: 'Product not found.' });
    }

    await deleteImage(existing.image_path);

    const { error } = await supabase
      .from('products')
      .delete()
      .eq('id', id);

    if (error) return res.status(500).json({ error: error.message });
    await deleteImage(parseFields(existing.description).certificatePath);
    return res.json({ success: true });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

// Serve only public/, never the whole project folder. Vercel serves public/ itself.
app.use(express.static(path.join(__dirname, 'public')));

app.use((err, req, res, next) => {
  if (!(err instanceof multer.MulterError)) return next(err);
  const message = err.code === 'LIMIT_FILE_SIZE'
    ? `The file is too large. The limit is ${MAX_UPLOAD_MB} MB.`
    : 'The upload was not accepted. Choose the file again.';
  return res.status(400).json({ error: message });
});

app.listen(PORT, () => {
  console.log(`Server listening on port ${PORT}`);
});
