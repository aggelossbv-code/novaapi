const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 8000;

app.use(cors());
app.use(express.json());

// In-memory storage (replace with database in production)
const licenses = new Map();
const activeSessions = new Map();

// Helper function to hash HWID
function hashHWID(hwid) {
    return crypto.createHash('sha256').update(hwid).digest('hex');
}

// Generate a license key (admin endpoint)
app.post('/api/admin/generate', (req, res) => {
    const { adminKey, duration } = req.body;
    
    if (adminKey !== process.env.ADMIN_KEY) {
        return res.status(403).json({ success: false, message: 'Unauthorized' });
    }
    
    const licenseKey = crypto.randomBytes(16).toString('hex').toUpperCase();
    const expiresAt = duration ? Date.now() + (duration * 24 * 60 * 60 * 1000) : null;
    
    licenses.set(licenseKey, {
        key: licenseKey,
        hwid: null,
        activated: false,
        createdAt: Date.now(),
        expiresAt: expiresAt,
        lastUsed: null
    });
    
    res.json({ 
        success: true, 
        licenseKey: licenseKey,
        expiresAt: expiresAt 
    });
});

// Validate and activate license
app.post('/api/validate', (req, res) => {
    const { licenseKey, hwid } = req.body;
    
    if (!licenseKey || !hwid) {
        return res.status(400).json({ 
            success: false, 
            message: 'Missing license key or HWID' 
        });
    }
    
    const license = licenses.get(licenseKey);
    
    if (!license) {
        return res.json({ 
            success: false, 
            message: 'Invalid license key' 
        });
    }
    
    // Check expiration
    if (license.expiresAt && Date.now() > license.expiresAt) {
        return res.json({ 
            success: false, 
            message: 'License expired' 
        });
    }
    
    const hashedHWID = hashHWID(hwid);
    
    // First time activation
    if (!license.activated) {
        license.hwid = hashedHWID;
        license.activated = true;
        license.lastUsed = Date.now();
        
        const sessionToken = crypto.randomBytes(32).toString('hex');
        activeSessions.set(sessionToken, {
            licenseKey: licenseKey,
            hwid: hashedHWID,
            createdAt: Date.now()
        });
        
        return res.json({ 
            success: true, 
            message: 'License activated',
            sessionToken: sessionToken,
            expiresAt: license.expiresAt
        });
    }
    
    // Check HWID match
    if (license.hwid !== hashedHWID) {
        return res.json({ 
            success: false, 
            message: 'HWID mismatch' 
        });
    }
    
    license.lastUsed = Date.now();
    
    const sessionToken = crypto.randomBytes(32).toString('hex');
    activeSessions.set(sessionToken, {
        licenseKey: licenseKey,
        hwid: hashedHWID,
        createdAt: Date.now()
    });
    
    res.json({ 
        success: true, 
        message: 'License valid',
        sessionToken: sessionToken,
        expiresAt: license.expiresAt
    });
});

// Heartbeat to keep session alive
app.post('/api/heartbeat', (req, res) => {
    const { sessionToken } = req.body;
    
    if (!sessionToken) {
        return res.status(400).json({ 
            success: false, 
            message: 'Missing session token' 
        });
    }
    
    const session = activeSessions.get(sessionToken);
    
    if (!session) {
        return res.json({ 
            success: false, 
            message: 'Invalid session' 
        });
    }
    
    const license = licenses.get(session.licenseKey);
    
    if (!license) {
        return res.json({ 
            success: false, 
            message: 'License not found' 
        });
    }
    
    if (license.expiresAt && Date.now() > license.expiresAt) {
        activeSessions.delete(sessionToken);
        return res.json({ 
            success: false, 
            message: 'License expired' 
        });
    }
    
    license.lastUsed = Date.now();
    
    res.json({ 
        success: true, 
        message: 'Session active' 
    });
});

// Delete license (admin endpoint)
app.post('/api/admin/delete', (req, res) => {
    const { adminKey, licenseKey } = req.body;
    
    if (adminKey !== process.env.ADMIN_KEY) {
        return res.status(403).json({ success: false, message: 'Unauthorized' });
    }
    
    if (licenses.delete(licenseKey)) {
        res.json({ success: true, message: 'License deleted' });
    } else {
        res.json({ success: false, message: 'License not found' });
    }
});

// List all licenses (admin endpoint)
app.post('/api/admin/list', (req, res) => {
    const { adminKey } = req.body;
    
    if (adminKey !== process.env.ADMIN_KEY) {
        return res.status(403).json({ success: false, message: 'Unauthorized' });
    }
    
    const licenseList = Array.from(licenses.values()).map(l => ({
        key: l.key,
        activated: l.activated,
        createdAt: new Date(l.createdAt).toISOString(),
        expiresAt: l.expiresAt ? new Date(l.expiresAt).toISOString() : 'Never',
        lastUsed: l.lastUsed ? new Date(l.lastUsed).toISOString() : 'Never'
    }));
    
    res.json({ success: true, licenses: licenseList });
});

// Health check
app.get('/health', (req, res) => {
    res.json({ status: 'ok', timestamp: Date.now() });
});

app.get('/', (req, res) => {
    res.json({ 
        status: 'License API Running',
        version: '1.0.0',
        endpoints: ['/api/validate', '/api/heartbeat', '/health']
    });
});

app.listen(PORT, '0.0.0.0', () => {
    console.log(`License API running on port ${PORT}`);
});

