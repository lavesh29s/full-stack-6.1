<!-- index.html -->
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>JWT Auth Demo (Full Stack)</title>
  <style>
    body { font-family: sans-serif; padding: 20px; }
    input, button { margin: 5px 0; padding: 8px; width: 200px; display: block; }
    #status { margin-top: 15px; color: green; }
    #error  { margin-top: 15px; color: red;   }
  </style>
</head>
<body>

  <h1>Register / Login</h1>

  <input type="text" id="username" placeholder="Username">
  <input type="password" id="password" placeholder="Password">

  <button id="registerBtn">Register</button>
  <button id="loginBtn">Login</button>

  <h2>Protected Route: Get Profile</h2>
  <button id="profileBtn" disabled>Get My Profile</button>

  <div id="status"></div>
  <div id="error"></div>

  <script>
    let token = null;

    const usernameInput = document.getElementById('username');
    const passwordInput = document.getElementById('password');
    const statusDiv  = document.getElementById('status');
    const errorDiv   = document.getElementById('error');

    document.getElementById('registerBtn').addEventListener('click', async () => {
      statusDiv.textContent = '';
      errorDiv.textContent  = '';
      try {
        const res = await fetch('http://localhost:5000/api/auth/register', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: usernameInput.value, password: passwordInput.value })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.message || 'Registration failed');
        statusDiv.textContent = 'Registration successful. Please login.';
      } catch (err) {
        errorDiv.textContent = err.message;
      }
    });

    document.getElementById('loginBtn').addEventListener('click', async () => {
      statusDiv.textContent = '';
      errorDiv.textContent  = '';
      try {
        const res = await fetch('http://localhost:5000/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: usernameInput.value, password: passwordInput.value })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.message || 'Login failed');
        token = data.token;
        statusDiv.textContent = 'Login successful. Token acquired.';
        document.getElementById('profileBtn').disabled = false;
      } catch (err) {
        errorDiv.textContent = err.message;
      }
    });

    document.getElementById('profileBtn').addEventListener('click', async () => {
      statusDiv.textContent = '';
      errorDiv.textContent  = '';
      if (!token) { errorDiv.textContent = 'No token. Login first.'; return; }
      try {
        const res = await fetch('http://localhost:5000/api/users/me', {
          method: 'GET',
          headers: { 'Authorization': 'Bearer ' + token }
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.message || 'Getting profile failed');
        statusDiv.textContent = `Profile: ${JSON.stringify(data.user)}`;
      } catch (err) {
        errorDiv.textContent = err.message;
      }
    });

  </script>

</body>
</html>
// server.js (run with node server.js)
require('dotenv').config();
const express     = require('express');
const mongoose    = require('mongoose');
const bcrypt      = require('bcryptjs');
const jwt         = require('jsonwebtoken');
const bodyParser  = require('body-parser');
const cors        = require('cors');

const app = express();
app.use(bodyParser.json());
app.use(cors());

// 1. Setup MongoDB
mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/jwtdemo', {
  useNewUrlParser: true,
  useUnifiedTopology: true
}).then(() => console.log('MongoDB connected'))
  .catch(err => console.error('MongoDB error:', err));

// 2. User Schema
const userSchema = new mongoose.Schema({
  username: { type: String, unique: true },
  password: String
});
const User = mongoose.model('User', userSchema);

// 3. Helper to generate token
function generateToken(user) {
  return jwt.sign(
    { userId: user._id, username: user.username },
    process.env.JWT_SECRET,
    { expiresIn: '1h' }
  );
}

// 4. Auth routes: register & login
app.post('/api/auth/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ message: 'Username & password required' });
  }
  const existing = await User.findOne({ username });
  if (existing) {
    return res.status(409).json({ message: 'Username already taken' });
  }
  const hashed = await bcrypt.hash(password, 10);
  const user   = new User({ username, password: hashed });
  await user.save();
  res.status(201).json({ message: 'Registered successfully' });
});

app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ message: 'Username & password required' });
  }
  const user = await User.findOne({ username });
  if (!user) {
    return res.status(401).json({ message: 'Invalid credentials' });
  }
  const ok = await bcrypt.compare(password, user.password);
  if (!ok) {
    return res.status(401).json({ message: 'Invalid credentials' });
  }
  const token = generateToken(user);
  res.json({ token });
});

// 5. Middleware for protected routes
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.status(401).json({ message: 'Access denied' });
  const token = authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Access denied' });

  jwt.verify(token, process.env.JWT_SECRET, (err, payload) => {
    if (err) return res.status(403).json({ message: 'Invalid token' });
    req.user = payload;
    next();
  });
}

// 6. Protected route
app.get('/api/users/me', authenticateToken, async (req, res) => {
  const user = await User.findById(req.user.userId).select('-password');
  if (!user) return res.status(404).json({ message: 'User not found' });
  res.json({ user });
});

// 7. Start server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
