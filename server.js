'use strict';

const express = require('express');
const path = require('path');
const { analyzeUrl } = require('./src/analyzer');
const { queryReputation, queryOpenPhish } = require('./src/reputation');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: false }));

// Static frontend
app.use(express.static(path.join(__dirname, 'public')));

// Health
app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

// Analyze endpoint
app.post('/api/analyze', async (req, res) => {
  const { url } = req.body || {};
  if (!url || typeof url !== 'string' || url.length > 4096) {
    return res.status(400).json({
      error: 'Parámetro "url" inválido. Debe ser una cadena no vacía (<= 4096 caracteres).'
    });
  }

  try {
    const result = analyzeUrl(url);

    // Optional reputation checks (non-blocking with small timeouts)
    let sinking = { enabled: false };
    let openphish = { enabled: false };
    try {
      const hostname = (() => {
        let toParse = url;
        if (!/^\w+:\/\//i.test(toParse)) toParse = `http://${toParse}`;
        const u = new URL(toParse);
        return u.hostname;
      })();
      [sinking, openphish] = await Promise.all([
        queryReputation(hostname),
        queryOpenPhish(hostname)
      ]);
    } catch (_e) {}

    // Combine signals
    const signals = [];
    if (sinking.enabled && sinking.hit) signals.push(sinking);
    if (openphish.enabled && openphish.hit) signals.push(openphish);

    for (const sig of signals) {
      result.vulnerabilidades.push({ tipo: 'Reputación', detalle: `Listado como phishing por ${sig.provider}` });
      result.riesgo = Math.min(100, (result.riesgo || 0) + 40);
    }

    if (signals.length > 0) {
      result.nivel = result.riesgo >= 70 ? 'peligroso' : (result.riesgo >= 30 ? 'sospechoso' : 'seguro');
      result.clasificacion = result.nivel;
    }

    res.json({ ...result, reputation: { sinking, openphish } });
  } catch (_err) {
    res.status(500).json({ error: 'Error interno al analizar la URL.' });
  }
});

app.listen(PORT, () => {
  // eslint-disable-next-line no-console
  console.log(`Servidor iniciado en http://localhost:${PORT}`);
});


