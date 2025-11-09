// DLP Monitor Backend Server
// Run: node server.js

const express = require('express');
const cors = require('cors');
const fs = require('fs').promises;
const path = require('path');

const app = express();
const PORT = 8080;
const DATA_FILE = path.join(__dirname, 'violations.json');

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static('.')); // Serve static files from the current directory

// In-memory storage (backup)
let violations = [];

// Load violations from file on startup
async function loadViolations() {
  try {
    const data = await fs.readFile(DATA_FILE, 'utf8');
    violations = JSON.parse(data);
    console.log(`✅ Loaded ${violations.length} violations from file`);
  } catch (error) {
    console.log('📝 No existing violations file, starting fresh');
    violations = [];
  }
}

// Save violations to file
async function saveViolations() {
  try {
    await fs.writeFile(DATA_FILE, JSON.stringify(violations, null, 2));
  } catch (error) {
    console.error('❌ Error saving violations:', error);
  }
}

// API Routes

// Get all violations
app.get('/api/violations', (req, res) => {
  const { startDate, endDate, user, type, platform } = req.query;
  
  let filtered = [...violations];
  
  // Apply filters
  if (startDate) {
    filtered = filtered.filter(v => new Date(v.timestamp) >= new Date(startDate));
  }
  if (endDate) {
    filtered = filtered.filter(v => new Date(v.timestamp) <= new Date(endDate));
  }
  if (user) {
    filtered = filtered.filter(v => v.username.toLowerCase().includes(user.toLowerCase()));
  }
  if (type) {
    filtered = filtered.filter(v => v.violationType === type);
  }
  if (platform) {
    filtered = filtered.filter(v => v.platform.includes(platform));
  }
  
  res.json(filtered);
});

// Add new violation
app.post('/api/violations', async (req, res) => {
  try {
    const violation = {
      id: Date.now(),
      ...req.body,
      timestamp: req.body.timestamp || new Date().toISOString(),
      userIP: req.body.userIP || req.ip || 'N/A'  // Use the IP from request body or try to get from request
    };
    
    violations.unshift(violation); // Add to beginning
    
    // Keep only last 1000 violations
    if (violations.length > 1000) {
      violations = violations.slice(0, 1000);
    }
    
    await saveViolations();
    
    console.log(`🚨 New violation: ${violation.violationType} by ${violation.username}`);
    
    res.status(201).json(violation);
  } catch (error) {
    console.error('Error creating violation:', error);
    res.status(500).json({ error: 'Failed to create violation' });
  }
});

// Get statistics
app.get('/api/stats', (req, res) => {
  const now = new Date();
  const todayStart = new Date(now.setHours(0, 0, 0, 0));
  const weekStart = new Date(now.setDate(now.getDate() - 7));
  
  const stats = {
    total: violations.length,
    today: violations.filter(v => new Date(v.timestamp) >= todayStart).length,
    thisWeek: violations.filter(v => new Date(v.timestamp) >= weekStart).length,
    uniqueUsers: new Set(violations.map(v => v.username)).size,
    byType: {},
    byPlatform: {},
    byUser: {}
  };
  
  violations.forEach(v => {
    // Count by type
    stats.byType[v.violationType] = (stats.byType[v.violationType] || 0) + 1;
    
    // Count by platform
    stats.byPlatform[v.platform] = (stats.byPlatform[v.platform] || 0) + 1;
    
    // Count by user
    stats.byUser[v.username] = (stats.byUser[v.username] || 0) + 1;
  });
  
  // Find top violators
  stats.topViolators = Object.entries(stats.byUser)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([username, count]) => ({ username, count }));
  
  res.json(stats);
});

// Get violations by user
app.get('/api/users/:username/violations', (req, res) => {
  const username = req.params.username;
  const userViolations = violations.filter(v => v.username === username);
  res.json(userViolations);
});

// Delete violation (admin only)
app.delete('/api/violations/:id', async (req, res) => {
  const id = parseInt(req.params.id);
  const index = violations.findIndex(v => v.id === id);
  
  if (index === -1) {
    return res.status(404).json({ error: 'Violation not found' });
  }
  
  violations.splice(index, 1);
  await saveViolations();
  
  res.json({ message: 'Violation deleted' });
});

// Clear all violations (admin only)
app.delete('/api/violations', async (req, res) => {
  violations = [];
  await saveViolations();
  res.json({ message: 'All violations cleared' });
});

// Export violations as CSV
app.get('/api/export', (req, res) => {
  const csv = [
    ['ID', 'Timestamp', 'Username', 'Violation Type', 'Detected Value', 'Platform', 'URL', 'Prompt Snippet'],
    ...violations.map(v => [
      v.id,
      v.timestamp,
      v.username,
      v.violationType,
      v.detectedValue,
      v.platform,
      v.url,
      `"${v.promptSnippet.replace(/"/g, '""')}"`
    ])
  ].map(row => row.join(',')).join('\n');
  
  res.header('Content-Type', 'text/csv');
  res.header('Content-Disposition', `attachment; filename="violations-${Date.now()}.csv"`);
  res.send(csv);
});

// Serve dashboard for root route
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'dashboard.html'));
});

// Health check
app.get('/health', (req, res) => {
  res.json({ 
    status: 'ok', 
    violations: violations.length,
    uptime: process.uptime()
  });
});

// Start server
loadViolations().then(() => {
  app.listen(PORT, () => {
    console.log(`
╔════════════════════════════════════════╗
║   DLP Monitor Backend Server           ║
║   Running on http://localhost:${PORT}   ║
╚════════════════════════════════════════╝

📊 API Endpoints:
   GET  /api/violations - Get all violations
   POST /api/violations - Log new violation
   GET  /api/stats - Get statistics
   GET  /api/export - Export as CSV
   GET  /health - Health check

🎯 Dashboard: Open dashboard.html in browser
    `);
  });
});

// Graceful shutdown
process.on('SIGINT', async () => {
  console.log('\n🛑 Shutting down gracefully...');
  await saveViolations();
  process.exit(0);
});