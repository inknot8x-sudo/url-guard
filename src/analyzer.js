'use strict';

// ---------- Utilities ----------
const decodeSafely = (value, maxDepth = 3) => {
  let current = String(value);
  for (let i = 0; i < maxDepth; i++) {
    try {
      const decoded = decodeURIComponent(current);
      if (decoded === current) break;
      current = decoded;
    } catch (_e) {
      break;
    }
  }
  return current;
};

const countPercentSigns = (s) => (s.match(/%/g) || []).length;

const getBaseDomain = (hostname) => {
  const parts = String(hostname || '').toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  return parts.slice(-2).join('.');
};

const getSubdomains = (hostname) => {
  const parts = String(hostname || '').toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return [];
  return parts.slice(0, -2);
};

const editDistance = (a, b) => {
  const s = a.toLowerCase();
  const t = b.toLowerCase();
  const m = s.length;
  const n = t.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = s[i - 1] === t[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[m][n];
};

// ---------- Configuration ----------
const ALLOWLIST_BASE_DOMAINS = new Set([
  'google.com', 'google.es', 'google.co', 'google.co.uk',
  'microsoft.com', 'live.com', 'office.com', 'bing.com',
  'wikipedia.org', 'wikimedia.org',
  'apple.com', 'icloud.com', 'itunes.apple.com',
  'github.com', 'npmjs.com',
  'amazon.com', 'aws.amazon.com',
  'facebook.com', 'meta.com', 'instagram.com', 'whatsapp.com',
  'netflix.com', 'paypal.com', 'linkedin.com', 'x.com', 'twitter.com',
  'dropbox.com'
]);

const POPULAR_BRANDS = [
  'google', 'microsoft', 'wikipedia', 'facebook', 'apple', 'amazon', 'netflix', 'paypal', 'github', 'linkedin',
  'twitter', 'instagram', 'youtube', 'tiktok', 'spotify', 'uber', 'airbnb', 'dropbox', 'slack', 'zoom'
];

const SUSPICIOUS_KEYWORDS = [
  'login', 'support', 'security', 'account', 'verify', 'update', 'reset', 'password', 'billing', 'payment',
  'secure', 'auth', 'signin', 'signup', 'confirm', 'validate', 'admin', 'portal', 'dashboard'
];

const CHARACTER_SUBSTITUTIONS = {
  'o': ['0', 'O'],
  'l': ['1', 'I', '|'],
  'i': ['1', 'l', 'I'],
  'e': ['3'],
  'a': ['@', '4'],
  's': ['5', '$'],
  't': ['7'],
  'b': ['6', '8'],
  'g': ['9', '6'],
  '0': ['o', 'O'],
  '1': ['l', 'I', '|'],
  '3': ['e', 'E'],
  '4': ['a', 'A'],
  '5': ['s', 'S'],
  '7': ['t', 'T'],
  '6': ['b', 'g', 'G'],
  '8': ['b', 'B'],
  '9': ['g', 'G']
};

const REDIRECT_PARAM_CANDIDATES = ['redirect', 'url', 'next', 'dest', 'destination', 'return', 'goto', 'q', 'target'];

// Thresholds
const SCORE_THRESHOLDS = {
  suspicious: 30,
  malicious: 70
};

// ---------- Detections ----------
const looksLikeXssValue = (value) => {
  const vLower = String(value || '').toLowerCase();
  const decodedOnce = decodeSafely(vLower, 1);
  const decodedTwice = decodeSafely(vLower, 2);
  const patterns = [
    /javascript:\s*/i,
    /<\s*script\b/i,
    /&lt;\s*script\b/i,
    /on\w+\s*=\s*['\"][^'\"]+['\"]/i
  ];
  return patterns.some((re) => re.test(vLower) || re.test(decodedOnce) || re.test(decodedTwice));
};

const detectXssInParams = (parsedUrl) => {
  const findings = [];
  const params = new URLSearchParams(parsedUrl.search || '');
  for (const [key, value] of params.entries()) {
    const v = String(value || '');
    if (looksLikeXssValue(v)) {
      findings.push({ tipo: 'XSS', detalle: `Parámetro '${key}' contiene patrón XSS`, score: 70 });
    }
  }
  return findings;
};

const isExternalAbsoluteUrl = (value, currentHostBase) => {
  const raw = String(value || '').trim();
  const decoded = decodeSafely(raw, 2);
  try {
    // Absolute URL
    const u = new URL(decoded);
    const base = getBaseDomain(u.hostname);
    return base && base !== currentHostBase;
  } catch (_e) {
    // Protocol-relative //example.com
    if (/^\/\//.test(decoded)) {
      try {
        const u2 = new URL('http:' + decoded);
        const base2 = getBaseDomain(u2.hostname);
        return base2 && base2 !== currentHostBase;
      } catch (_e2) {}
    }
  }
  return false;
};

const detectExternalRedirects = (parsedUrl) => {
  const findings = [];
  const params = new URLSearchParams(parsedUrl.search || '');
  const currentBase = getBaseDomain(parsedUrl.hostname);
  for (const [key, value] of params.entries()) {
    if (!REDIRECT_PARAM_CANDIDATES.includes(key.toLowerCase())) continue;
    if (isExternalAbsoluteUrl(value, currentBase)) {
      findings.push({ tipo: 'Redireccionamiento abierto', detalle: `Parámetro '${key}' apunta a dominio externo`, score: 55 });
    }
  }
  return findings;
};

const detectMultipleEncodings = (parsedUrl) => {
  const findings = [];
  const full = `${parsedUrl.protocol}//${parsedUrl.hostname}${parsedUrl.pathname}${parsedUrl.search}`;
  const percentCount = countPercentSigns(full);
  const once = decodeSafely(full, 1);
  const twice = decodeSafely(full, 2);
  if (/%3c\s*script\s*%3e/i.test(once) || /<\s*script\s*>/i.test(twice)) {
    findings.push({ tipo: 'Evasión/Encoding', detalle: 'Codificación múltiple revelando <script>', score: 40 });
  }
  if (percentCount >= 10) {
    findings.push({ tipo: 'Evasión/Encoding', detalle: 'Uso excesivo de % en la URL', score: 15 });
  }
  if (once !== twice && /%[0-9a-fA-F]{2}/.test(once)) {
    findings.push({ tipo: 'Evasión/Encoding', detalle: 'Posible doble codificación en parámetros', score: 15 });
  }
  return findings;
};

const detectConfusingSubdomains = (parsedUrl) => {
  const findings = [];
  const base = getBaseDomain(parsedUrl.hostname);
  const subs = getSubdomains(parsedUrl.hostname);
  if (subs.length >= 3) {
    findings.push({ tipo: 'Phishing - subdominios', detalle: `Exceso de subdominios (${subs.length})`, score: 20 });
  }
  // If brand name appears in subdomains but base domain is different, flag
  const subJoined = subs.join('.');
  for (const brand of POPULAR_BRANDS) {
    if (subJoined.includes(brand) && !base.includes(brand)) {
      findings.push({ tipo: 'Phishing - impersonación', detalle: `Marca '${brand}' en subdominios pero dominio base es '${base}'`, score: 40 });
      break;
    }
  }
  return findings;
};

const normalizeForComparison = (text) => {
  let normalized = text.toLowerCase();
  // Apply character substitutions (only replace numbers/symbols with letters)
  normalized = normalized.replace(/0/g, 'o');
  normalized = normalized.replace(/1/g, 'l');
  normalized = normalized.replace(/3/g, 'e');
  normalized = normalized.replace(/4/g, 'a');
  normalized = normalized.replace(/5/g, 's');
  normalized = normalized.replace(/7/g, 't');
  normalized = normalized.replace(/6/g, 'b');
  normalized = normalized.replace(/8/g, 'b');
  normalized = normalized.replace(/9/g, 'g');
  normalized = normalized.replace(/@/g, 'a');
  normalized = normalized.replace(/\$/g, 's');
  return normalized;
};

const detectTyposquatting = (parsedUrl) => {
  const findings = [];
  const hostname = parsedUrl.hostname || '';
  const base = getBaseDomain(hostname);
  const label = base.split('.')[0] || '';
  const subdomains = getSubdomains(hostname);
  const fullDomain = hostname.toLowerCase();
  
  if (!label) return findings;

  // Check main domain label against popular brands using edit distance
  const normalizedLabel = normalizeForComparison(label);
  for (const brand of POPULAR_BRANDS) {
    // Check edit distance for typosquatting detection
    const dist = editDistance(normalizedLabel, brand);
    if (dist > 0 && dist <= 2) {
      const originalLabel = label;
      const score = dist === 1 ? 50 : 40;
      findings.push({ 
        tipo: 'Typosquatting', 
        detalle: `Dominio '${originalLabel}' similar a '${brand}' (distancia ${dist})`, 
        score 
      });
      break;
    }
  }

  // Check for suspicious keywords in subdomains AND main domain combined with brand-like domains
  const suspiciousInSubs = subdomains.some(sub => 
    SUSPICIOUS_KEYWORDS.some(keyword => sub.includes(keyword))
  );
  
  const suspiciousInMain = SUSPICIOUS_KEYWORDS.some(keyword => 
    label.toLowerCase().includes(keyword)
  );
  
  if (suspiciousInSubs || suspiciousInMain) {
    const brandLike = POPULAR_BRANDS.some(brand => 
      normalizedLabel.includes(brand) || brand.includes(normalizedLabel)
    );
    if (brandLike) {
      const location = suspiciousInMain ? 'dominio principal' : 'subdominios';
      findings.push({ 
        tipo: 'Phishing - Keywords', 
        detalle: `Palabras clave sospechosas en ${location} con dominio similar a marca conocida`, 
        score: 40 
      });
    }
  }

  // Check for excessive hyphens (common in phishing)
  const hyphenCount = (fullDomain.match(/-/g) || []).length;
  if (hyphenCount >= 3) {
    const brandLike = POPULAR_BRANDS.some(brand => 
      normalizedLabel.includes(brand) || brand.includes(normalizedLabel)
    );
    if (brandLike) {
      findings.push({ 
        tipo: 'Phishing - Estructura', 
        detalle: `Uso excesivo de guiones (${hyphenCount}) en dominio similar a marca conocida`, 
        score: 30 
      });
    }
  }

  // Brand prefix/suffix impersonation like 'dropbox-files'
  for (const brand of POPULAR_BRANDS) {
    if (normalizedLabel !== brand && (normalizedLabel.startsWith(brand + '-') || normalizedLabel.endsWith('-' + brand))) {
      findings.push({ tipo: 'Phishing - Impersonación', detalle: `Dominio con prefijo/sufijo alrededor de marca '${brand}'`, score: 35 });
      break;
    }
  }

  return findings;
};

const isAllowlistedDomain = (hostname) => {
  const base = getBaseDomain(hostname);
  if (ALLOWLIST_BASE_DOMAINS.has(base)) return true;
  // Some services use regional TLDs; if exact base not found, allow well-known base labels
  const label = base.split('.')[0];
  return ['google', 'microsoft', 'wikipedia', 'github', 'amazon', 'apple', 'facebook', 'linkedin', 'paypal', 'netflix', 'dropbox'].includes(label);
};

// Path keyword signals
const detectSensitivePathKeywords = (parsedUrl) => {
  const findings = [];
  const pathname = (parsedUrl.pathname || '').toLowerCase();
  if (!pathname) return findings;
  const pathKeywords = ['login', 'signin', 'account', 'reset', 'password', 'verify', 'auth'];
  for (const kw of pathKeywords) {
    if (pathname.includes('/' + kw)) {
      findings.push({ tipo: 'Phishing - Ruta', detalle: `Ruta contiene palabra sensible '${kw}'`, score: 20 });
      break;
    }
  }
  return findings;
};

// ---------- Main Analyzer ----------
function analyzeUrl(inputUrl) {
  const original = String(inputUrl || '');
  const trimmed = original.trim();

  let toParse = trimmed;
  if (!/^\w+:\/\//i.test(toParse)) {
    toParse = `http://${toParse}`;
  }

  let parsed;
  try {
    parsed = new URL(toParse);
  } catch (_e) {
    return {
      url: original,
      vulnerabilidades: [{ tipo: 'Formato', detalle: 'URL inválida' }],
      riesgo: 0,
      nivel: 'sospechoso',
      detalles: [{ tipo: 'Formato', detalle: 'URL inválida', score: 0 }]
    };
  }

  const findings = [];

  // Detections
  findings.push(...detectXssInParams(parsed));
  findings.push(...detectExternalRedirects(parsed));
  findings.push(...detectMultipleEncodings(parsed));
  findings.push(...detectConfusingSubdomains(parsed));
  findings.push(...detectTyposquatting(parsed));
  findings.push(...detectSensitivePathKeywords(parsed));

  // Scoring
  let score = findings.reduce((sum, f) => sum + (f.score || 0), 0);

  // Allowlist: if on allowlisted domain and only low/medium signals, reduce score significantly
  if (isAllowlistedDomain(parsed.hostname)) {
    const reduction = findings.every(f => f.tipo !== 'XSS' && f.tipo !== 'Redireccionamiento abierto') ? 25 : 10;
    score = Math.max(0, score - reduction);
  }

  // Classification with new levels
  let nivel = 'seguro';
  if (score >= SCORE_THRESHOLDS.malicious) nivel = 'peligroso';
  else if (score >= SCORE_THRESHOLDS.suspicious) nivel = 'sospechoso';

  // Outputs
  const vulnerabilidades = findings.map(({ tipo, detalle }) => ({ tipo, detalle }));
  const detalles = findings.map(({ tipo, detalle, score: s }) => ({ tipo, detalle, score: s || 0 }));

  return {
    url: original,
    vulnerabilidades,
    riesgo: score,
    nivel,
    clasificacion: nivel,
    detalles
  };
}

module.exports = { analyzeUrl };


