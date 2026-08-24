const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');

const app = express();
app.use(cors());
app.use(express.json());

const JWT_SECRET = 'rgram_secret';
const WORK_REWARD = 10;
const STARS_PER_VIRTUAL_USD = 50;
const COOLDOWN_MS = 3600000;

const users = new Map();
let userIdCounter = 1;

function findUserByPhone(phone) {
  for (let u of users.values()) if (u.phone === phone) return u;
  return null;
}

function findUserByEmail(email) {
  for (let u of users.values()) if (u.email === email) return u;
  return null;
}

function findUserByUsername(username) {
  for (let u of users.values()) if (u.mainUsername === username) return u;
  return null;
}

function generatePhone(prefix = '+888') {
  return prefix + Math.floor(100000000 + Math.random() * 900000000);
}

function createUser({ name, phone, email, password, mainUsername, tonWallet }) {
  const id = String(userIdCounter++);
  const user = {
    id,
    name,
    phone,
    email: email || null,
    mainUsername,
    tonWalletAddress: tonWallet || '',
    isWalletVerified: !!tonWallet,
    passwordHash: bcrypt.hashSync(password, 10),
    is2FAEnabled: false,
    secondFactorCode: '',
    isDeleted: false,
    virtualUsdBalance: 0,
    starsBalance: 0,
    lastWorkTimestamp: null,
    gifts: []
  };
  users.set(id, user);
  return user;
}

app.post('/api/auth/register/email', (req, res) => {
  try {
    const { email, password, name } = req.body;
    if (!email || !password || !name) return res.status(400).json({ error: 'All fields required' });
    if (findUserByEmail(email)) return res.status(400).json({ error: 'Email already used' });
    const phone = generatePhone('+888');
    let mainUsername = name.replace(/\s/g, '').toLowerCase();
    let attempt = 0;
    while (findUserByUsername(mainUsername) && attempt < 20) {
      mainUsername = name.replace(/\s/g, '').toLowerCase() + (Math.floor(Math.random() * 1000));
      attempt++;
    }
    const user = createUser({ name, phone, email, password, mainUsername });
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/auth/register/country', (req, res) => {
  try {
    const { countryCode, password, name } = req.body;
    if (!countryCode || !password || !name) return res.status(400).json({ error: 'All fields required' });
    if (!['+375', '+7'].includes(countryCode)) return res.status(400).json({ error: 'Invalid country code' });
    const phone = generatePhone(countryCode);
    let mainUsername = name.replace(/\s/g, '').toLowerCase();
    let attempt = 0;
    while (findUserByUsername(mainUsername) && attempt < 20) {
      mainUsername = name.replace(/\s/g, '').toLowerCase() + (Math.floor(Math.random() * 1000));
      attempt++;
    }
    const user = createUser({ name, phone, password, mainUsername });
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/auth/register/ton', (req, res) => {
  try {
    const { walletAddress, name, password } = req.body;
    if (!walletAddress || !name || !password) return res.status(400).json({ error: 'All fields required' });
    if (!/^[A-Za-z0-9_-]{48}$/.test(walletAddress)) {
      return res.status(400).json({ error: 'Invalid TON address' });
    }
    const phone = generatePhone('+888');
    let mainUsername = name.replace(/\s/g, '').toLowerCase();
    let attempt = 0;
    while (findUserByUsername(mainUsername) && attempt < 20) {
      mainUsername = name.replace(/\s/g, '').toLowerCase() + (Math.floor(Math.random() * 1000));
      attempt++;
    }
    const user = createUser({ name, phone, password, mainUsername, tonWallet: walletAddress });
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/auth/login', (req, res) => {
  try {
    const { phone, password } = req.body;
    if (!phone || !password) return res.status(400).json({ error: 'Phone and password required' });
    const user = findUserByPhone(phone);
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });
    if (user.isDeleted) return res.status(403).json({ error: 'Account deleted' });
    const valid = bcrypt.compareSync(password, user.passwordHash);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials' });
    if (user.is2FAEnabled) {
      return res.json({ status: '2FA_REQUIRED', userId: user.id });
    }
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/auth/verify-2fa', (req, res) => {
  try {
    const { userId, code } = req.body;
    const user = users.get(userId);
    if (!user) return res.status(404).json({ error: 'User not found' });
    if (user.secondFactorCode !== code) return res.status(401).json({ error: 'Invalid 2FA code' });
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, user });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

function auth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = users.get(decoded.id);
    if (!user || user.isDeleted) return res.status(401).json({ error: 'Unauthorized' });
    req.user = user;
    next();
  } catch (e) { res.status(401).json({ error: 'Invalid token' }); }
}

app.get('/api/users', auth, (req, res) => {
  const all = Array.from(users.values()).filter(u => !u.isDeleted);
  res.json(all.map(u => ({ ...u, passwordHash: undefined })));
});

app.post('/api/job/work', auth, (req, res) => {
  const user = req.user;
  const now = Date.now();
  if (user.lastWorkTimestamp) {
    const elapsed = now - user.lastWorkTimestamp;
    if (elapsed < COOLDOWN_MS) {
      const remaining = Math.ceil((COOLDOWN_MS - elapsed) / 1000);
      return res.status(400).json({ error: 'Cooldown', remainingSeconds: remaining });
    }
  }
  user.virtualUsdBalance += WORK_REWARD;
  user.lastWorkTimestamp = now;
  res.json({ success: true, newBalance: user.virtualUsdBalance });
});

app.post('/api/stars/exchange', auth, (req, res) => {
  const { virtualUsdAmount } = req.body;
  if (!virtualUsdAmount || virtualUsdAmount <= 0) return res.status(400).json({ error: 'Invalid amount' });
  const user = req.user;
  if (user.virtualUsdBalance < virtualUsdAmount) return res.status(400).json({ error: 'Insufficient virtual USD' });
  const stars = virtualUsdAmount * STARS_PER_VIRTUAL_USD;
  user.virtualUsdBalance -= virtualUsdAmount;
  user.starsBalance += stars;
  res.json({ success: true, newVirtualUsdBalance: user.virtualUsdBalance, newStarsBalance: user.starsBalance });
});

app.post('/api/gifts/purchase', auth, (req, res) => {
  const { recipientId, giftName, isNft, rarityPercent, modelUrl, patternName, backgroundHex } = req.body;
  if (!recipientId || !giftName) return res.status(400).json({ error: 'Recipient and gift name required' });
  const sender = req.user;
  const recipient = users.get(recipientId);
  if (!recipient || recipient.isDeleted) return res.status(404).json({ error: 'Recipient not found' });
  const cost = isNft ? 1000 : 100;
  if (sender.starsBalance < cost) return res.status(400).json({ error: 'Not enough stars' });
  sender.starsBalance -= cost;
  const gift = {
    id: uuidv4(),
    name: giftName,
    isNft: isNft || false,
    nftAddress: isNft ? 'TON:' + uuidv4() : '',
    rarityPercent: rarityPercent || 0,
    modelUrl: modelUrl || '',
    patternName: patternName || '',
    backgroundHex: backgroundHex || '#000000',
    senderName: sender.name,
    purchaseDate: new Date()
  };
  recipient.gifts.push(gift);
  res.json({ success: true, gift, recipientName: recipient.name });
});

app.post('/api/gifts/transfer-nft', auth, (req, res) => {
  const { recipientId, giftId } = req.body;
  if (!recipientId || !giftId) return res.status(400).json({ error: 'Recipient and gift id required' });
  const sender = req.user;
  const recipient = users.get(recipientId);
  if (!recipient || recipient.isDeleted) return res.status(404).json({ error: 'Recipient not found' });
  const idx = sender.gifts.findIndex(g => g.id === giftId);
  if (idx === -1) return res.status(404).json({ error: 'Gift not found' });
  const gift = sender.gifts[idx];
  if (!gift.isNft) return res.status(400).json({ error: 'Not an NFT' });
  sender.gifts.splice(idx, 1);
  recipient.gifts.push(gift);
  res.json({ success: true, gift });
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Server running on port ${port}`));
