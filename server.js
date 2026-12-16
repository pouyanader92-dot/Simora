const express = require('express');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.static(path.join(__dirname, 'public'), {
  maxAge: '1h'
}));

app.get('/health', (req, res) => {
  res.json({ ok: true, app: 'simora-interview-form' });
});

app.use((req, res) => {
  res.status(404).sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Simora interview form: http://localhost:${PORT}`);
});