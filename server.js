
const express = require('express');
const argon2 = require('argon2');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
require('dotenv').config(); 

const app = express();

app.use(express.json());
app.use(cookieParser());

// CORS configuration
app.use(cors({
    origin: 'https://your-frontend-domain.com', // replace with frontend URL
    credentials: true
}));

// Rate limiting
const limiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 minutes
    max: 100, 
    message: 'Too many requests from this IP, try again later'
});
app.use(limiter);

app.post('/vendor-login', async (req, res) => {
    try {
        const { vendorName, password } = req.body;

        if (!vendorName || !password) {
            return res.status(400).json({ error: 'Vendor name and password required' });
        }

        const hashedPassword = await argon2.hash(password);
        console.log(`Hashed password for ${vendorName}:, hashedPassword`);

        res.cookie('vendor_auth', vendorName, {
            httpOnly: true,
            maxAge: 24 * 60 * 60 * 1000,
            sameSite: 'strict',
            secure: true
        });

        res.json(`{ message: Welcome, ${vendorName}! }`);
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ error: 'Internal server error' });
    }
});

function authenticateVendor(req, res, next) {
    const vendor = req.cookies.vendor_auth;
    if (!vendor) {
        return res.status(401).json({ error: 'Unauthorized: No valid cookie found' });
    }
    req.vendor = vendor;
    next();
}

app.get('/dashboard', authenticateVendor, (req, res) => {
    res.json(`{ message: Welcome to your dashboard, ${req.vendor} }`);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Secure vendor panel running on port ${PORT}`);
});
