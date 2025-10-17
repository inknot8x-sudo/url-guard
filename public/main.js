(() => {
  const form = document.getElementById('analyze-form');
  const input = document.getElementById('url');
  const result = document.getElementById('result');
  const resultUrl = result.querySelector('.result-url');
  const riskLevel = result.querySelector('.risk-level');
  const riskScore = result.querySelector('.risk-score');
  const riskFill = result.querySelector('.risk-fill');
  const vulnerabilitiesSection = result.querySelector('.vulnerabilities-section');
  const resultList = result.querySelector('.result-list');
  const shareBtn = document.getElementById('share-link');
  const themeToggle = document.getElementById('theme-toggle');
  const historyList = document.getElementById('history-list');
  const clearHistoryBtn = document.getElementById('clear-history');

  // Theme
  const applyTheme = (t) => {
    document.body.classList.toggle('light', t === 'light');
    localStorage.setItem('theme', t);
  };
  applyTheme(localStorage.getItem('theme') || 'dark');
  themeToggle.addEventListener('click', () => {
    const next = document.body.classList.contains('light') ? 'dark' : 'light';
    applyTheme(next);
  });

  // History
  const HISTORY_KEY = 'urlGuardHistoryV1';
  const loadHistory = () => JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
  const saveHistory = (items) => localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, 20)));
  const addHistory = (entry) => {
    const items = loadHistory();
    items.unshift(entry);
    saveHistory(items);
    renderHistory();
  };
  const renderHistory = () => {
    const items = loadHistory();
    historyList.innerHTML = '';
    for (const item of items) {
      const li = document.createElement('li');
      const urlSpan = document.createElement('span');
      urlSpan.className = 'history-url';
      urlSpan.textContent = item.url;
      const actions = document.createElement('div');
      actions.className = 'history-actions';
      const rerun = document.createElement('button');
      rerun.textContent = 'Re-analizar';
      rerun.addEventListener('click', () => {
        input.value = item.url;
        form.requestSubmit();
      });
      actions.appendChild(rerun);
      li.appendChild(urlSpan);
      li.appendChild(actions);
      historyList.appendChild(li);
    }
  };
  renderHistory();
  clearHistoryBtn.addEventListener('click', () => { saveHistory([]); renderHistory(); });

  // Risk bar animation
  const animateRiskBar = (percentage, level) => {
    riskFill.style.width = '0%';
    riskFill.className = 'risk-fill';
    riskFill.offsetHeight;
    setTimeout(() => {
      riskFill.style.width = `${percentage}%`;
      riskFill.classList.add(level);
    }, 100);
  };

  const render = (data) => {
    result.hidden = false;
    resultUrl.textContent = `URL analizada: ${data.url}`;

    const nivel = data.nivel || data.clasificacion || 'seguro';
    const riesgo = data.riesgo || data.score || 0;

    riskLevel.textContent = nivel;
    riskLevel.className = `risk-level ${nivel}`;
    riskScore.textContent = `${riesgo}%`;
    animateRiskBar(riesgo, nivel);

    const hasVulnerabilities = Array.isArray(data.vulnerabilidades) && data.vulnerabilidades.length > 0;
    vulnerabilitiesSection.hidden = !hasVulnerabilities;
    if (hasVulnerabilities) {
      resultList.innerHTML = '';
      for (const v of data.vulnerabilidades) {
        const li = document.createElement('li');
        li.textContent = `${v.tipo}: ${v.detalle}`;
        resultList.appendChild(li);
      }
    }

    // Save history
    addHistory({ url: data.url, nivel, riesgo });
  };

  const analyze = async (urlValue) => {
    result.hidden = false;
    resultUrl.textContent = `Analizando: ${urlValue}`;
    riskLevel.textContent = 'Analizando...';
    riskScore.textContent = '0%';
    riskFill.style.width = '0%';
    riskFill.className = 'risk-fill';
    vulnerabilitiesSection.hidden = true;

    const res = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: urlValue })
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Error');
    render(data);
    return data;
  };

  // Submit
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const urlValue = input.value.trim();
    if (!urlValue) return;
    try { await analyze(urlValue); }
    catch (err) { render({ url: urlValue, vulnerabilidades: [{ tipo: 'Error', detalle: err.message }], riesgo: 50, nivel: 'sospechoso' }); }
  });

  // Share link (?u=)
  shareBtn.addEventListener('click', async () => {
    const u = input.value.trim(); if (!u) return;
    const url = new URL(location.href); url.searchParams.set('u', u);
    try { await navigator.clipboard.writeText(url.toString()); } catch {}
  });

  // Deep link support
  const params = new URLSearchParams(location.search);
  const prefill = params.get('u');
  if (prefill) { input.value = prefill; form.requestSubmit(); }

  // Shortcuts
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && (document.activeElement === input)) { form.requestSubmit(); }
    if (e.ctrlKey && e.key.toLowerCase() === 'k') { e.preventDefault(); input.focus(); input.select(); }
  });
})();


