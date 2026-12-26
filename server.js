require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// MongoDB Connection
mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log('MongoDB Connected'))
  .catch(err => console.error('DB Error:', err));

// License Schema
const licenseSchema = new mongoose.Schema({
  key: { type: String, required: true, unique: true },
  customerName: { type: String, required: true },
  contact: { type: String, default: '' },
  deviceId: { type: String, default: null },
  status: { type: String, enum: ['active', 'blocked'], default: 'active' },
  expiryDate: { type: Date, required: true },
  lastIp: { type: String, default: 'Never' },
  lastUsed: { type: Date, default: null },
  usageCount: { type: Number, default: 0 },
  createdAt: { type: Date, default: Date.now }
});

const License = mongoose.model('License', licenseSchema);

// Helper: Random License Key Generator
function generateKey(prefix = 'DEVX') {
  const part = () => crypto.randomBytes(2).toString('hex').toUpperCase();
  return `${prefix}-${part()}-${part()}-${part()}`;
}

// Middleware: Admin Authentication
function authAdmin(req, res, next) {
  const token = req.headers['x-admin-secret'];
  if (!token || token !== process.env.ADMIN_SECRET) {
    return res.status(401).json({ ok: false, msg: 'Unauthorized Admin Access' });
  }
  next();
}

// Express 4 doesn't catch rejected promises; without this a failed query crashes the server
const wrap = (handler) => (req, res, next) => handler(req, res, next).catch(next);

// ==========================================
// 1. EXTENSION ENDPOINT (Customer Verification)
// ==========================================
app.post('/api/verify', async (req, res) => {
  try {
    const { key, deviceId } = req.body;
    const ip = req.headers['x-forwarded-for']?.split(',')[0] || req.socket.remoteAddress;

    if (!key || !deviceId) {
      return res.status(400).json({ ok: false, msg: 'Key and Device ID required' });
    }

    const license = await License.findOne({ key: key.trim().toUpperCase() });
    if (!license) return res.status(404).json({ ok: false, msg: 'Invalid License Key' });
    if (license.status === 'blocked') return res.status(403).json({ ok: false, msg: 'Key is Blocked by Admin' });
    if (new Date() > new Date(license.expiryDate)) {
      return res.status(403).json({ ok: false, msg: 'Key has Expired' });
    }

    // Device Lock (Anti-Sharing)
    if (!license.deviceId) {
      license.deviceId = deviceId;
    } else if (license.deviceId !== deviceId) {
      return res.status(403).json({ ok: false, msg: 'Key already bound to another device!' });
    }

    license.lastIp = ip;
    license.lastUsed = new Date();
    license.usageCount += 1;
    await license.save();

    // Verified Response + Dynamic Payload (aap yahan secret config ya script rules bhej sakte hain)
    res.json({
      ok: true,
      msg: 'Verified Successfully',
      customer: license.customerName,
      expiry: license.expiryDate,
      payload: {
        active: true,
        configVersion: '1.0',
        // Yahan apni script ke dynamic parameters rakhein
      }
    });
  } catch (err) {
    res.status(500).json({ ok: false, msg: 'Server Error' });
  }
});

// ==========================================
// 2. ADMIN ENDPOINTS (Full Control)
// ==========================================

// Saari keys dekhein
app.get('/admin/keys', authAdmin, wrap(async (req, res) => {
  const keys = await License.find().sort({ createdAt: -1 });
  res.json({ ok: true, keys });
}));

// Nayi key banayein
app.post('/admin/create', authAdmin, wrap(async (req, res) => {
  const { customerName, contact, days, prefix } = req.body;
  const expiryDate = new Date();
  expiryDate.setDate(expiryDate.getDate() + Number(days || 30));

  const newLicense = await License.create({
    key: generateKey(prefix || 'DEVX'),
    customerName: customerName || 'Customer',
    contact: contact || '',
    expiryDate
  });
  res.json({ ok: true, license: newLicense });
}));

// Block / Unblock key
app.post('/admin/toggle-status/:id', authAdmin, wrap(async (req, res) => {
  const license = await License.findById(req.params.id);
  if (!license) return res.status(404).json({ ok: false, msg: 'Not found' });
  license.status = license.status === 'active' ? 'blocked' : 'active';
  await license.save();
  res.json({ ok: true, status: license.status });
}));

// Device ID Reset (agar customer PC change kare)
app.post('/admin/reset-device/:id', authAdmin, wrap(async (req, res) => {
  await License.findByIdAndUpdate(req.params.id, { deviceId: null });
  res.json({ ok: true, msg: 'Device unlocked' });
}));

// Key Delete karein
app.delete('/admin/delete/:id', authAdmin, wrap(async (req, res) => {
  await License.findByIdAndDelete(req.params.id);
  res.json({ ok: true, msg: 'Key deleted' });
}));

// Admin UI route
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

// Answer failed requests with JSON so the admin panel can show the reason
app.use((err, req, res, next) => {
  console.error(err);
  if (res.headersSent) return next(err);
  if (mongoose.connection.readyState !== 1) {
    return res.status(503).json({ ok: false, msg: 'Database not connected. Check MONGO_URI.' });
  }
  res.status(err.status || 500).json({ ok: false, msg: 'Server Error' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
