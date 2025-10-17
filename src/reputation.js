'use strict';

// Optional external reputation check using SinkingYachts phishing API and OpenPhish feed
// Enable by setting ENABLE_REPUTATION=1 (and optionally REPUTATION_API_BASE)
// Optionally enable OpenPhish via ENABLE_OPENPHISH=1 (and OPENPHISH_FEED_URL)
// Node 18+ has global fetch

const DEFAULT_API_BASE = 'https://phish.sinking.yachts/v2/check';
const DEFAULT_OPENPHISH_FEED = 'https://openphish.com/feed.txt';

// Simple in-memory cache for OpenPhish feed
let openPhishCache = {
  fetchedAt: 0,
  ttlMs: 10 * 60 * 1000, // 10 minutes
  entries: new Set()
};

async function queryReputation(hostname, options = {}) {
  if (!hostname) return { enabled: false, hit: false };
  const enabled = process.env.ENABLE_REPUTATION === '1';
  if (!enabled) return { enabled: false, hit: false };

  const apiBase = process.env.REPUTATION_API_BASE || DEFAULT_API_BASE;
  const provider = options.provider || 'SinkingYachts';
  const timeoutMs = options.timeoutMs || 1500;

  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const url = `${apiBase}/${encodeURIComponent(hostname)}`;
    const res = await fetch(url, { signal: controller.signal });
    clearTimeout(t);
    if (!res.ok) {
      return { enabled: true, hit: false, provider, error: `HTTP ${res.status}` };
    }
    const data = await res.json().catch(() => null);
    let hit = false;
    if (typeof data === 'boolean') {
      hit = data;
    } else if (data && (data.exists === true || data.match === true || data.found === true)) {
      hit = true;
    }
    return hit
      ? { enabled: true, hit: true, provider, detail: 'Listado como phishing' }
      : { enabled: true, hit: false, provider };
  } catch (_e) {
    clearTimeout(t);
    return { enabled: true, hit: false, provider, error: 'timeout_or_network' };
  }
}

async function refreshOpenPhishCache(timeoutMs = 2000) {
  const now = Date.now();
  const feedUrl = process.env.OPENPHISH_FEED_URL || DEFAULT_OPENPHISH_FEED;
  if (now - openPhishCache.fetchedAt < openPhishCache.ttlMs && openPhishCache.entries.size > 0) {
    return openPhishCache;
  }
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(feedUrl, { signal: controller.signal });
    clearTimeout(t);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    const set = new Set();
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      try {
        const u = new URL(trimmed);
        set.add(u.hostname.toLowerCase());
      } catch (_e) {}
    }
    openPhishCache = { fetchedAt: Date.now(), ttlMs: openPhishCache.ttlMs, entries: set };
    return openPhishCache;
  } catch (_e) {
    clearTimeout(t);
    // keep previous cache if exists
    return openPhishCache;
  }
}

async function queryOpenPhish(hostname) {
  const enabled = process.env.ENABLE_OPENPHISH === '1';
  if (!enabled || !hostname) return { enabled: false, hit: false };
  await refreshOpenPhishCache();
  const hit = openPhishCache.entries.has(String(hostname).toLowerCase());
  return hit
    ? { enabled: true, hit: true, provider: 'OpenPhish', detail: 'Detectado en OpenPhish feed' }
    : { enabled: true, hit: false, provider: 'OpenPhish' };
}

module.exports = { queryReputation, queryOpenPhish };
