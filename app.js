/**
 * app.js
 * ---------------------------------------------------------------------------
 * UI controller. Wires DOM events to LSAnalyzer / LSReport / LSUtils.
 * No network calls exist anywhere in this file, or anywhere in the project.
 * ---------------------------------------------------------------------------
 */

(() => {
  'use strict';

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  const els = {
    form: $('#analyzerForm'),
    input: $('#urlInput'),
    clearBtn: $('#clearInput'),
    exampleBtn: $('#exampleBtn'),
    dropzone: $('#dropzone'),
    dropzoneBrowse: $('#dropzoneBrowse'),
    fileInput: $('#fileInput'),
    results: $('#results'),
    singleResult: $('#singleResult'),
    batchPanel: $('#batchPanel'),
    batchList: $('#batchList'),
    batchCount: $('#batchCount'),
    scoreValue: $('#scoreValue'),
    gaugeFill: $('#gaugeFill'),
    riskPill: $('#riskPill'),
    analyzedUrlText: $('#analyzedUrlText'),
    statsGrid: $('#statsGrid'),
    findingsList: $('#findingsList'),
    findingsCount: $('#findingsCount'),
    toolOutput: $('#toolOutput'),
    toast: $('#toast'),
    navToggle: $('#navToggle'),
    mainNav: $('.main-nav'),
    compareA: $('#compareA'),
    compareB: $('#compareB'),
    compareBtn: $('#compareBtn'),
    compareResult: $('#compareResult')
  };

  let currentResult = null;

  const EXAMPLE_URLS = [
    'https://accounts-google-secure.com.verify-login.example.net/reset?utm_source=email&fbclid=abc123',
    'http://user:p4ssw0rd@203.0.113.5/wallet/confirm?ref=promo&next=http://evil.example.com',
    'https://xn--pypal-4ve.com/login?token=YWRtaW46cGFzc3dvcmQ%3D',
    'https://example.com/free-invoice.exe'
  ];

  // -------------------------------------------------------------------
  // Toast
  // -------------------------------------------------------------------
  let toastTimer;
  function showToast(msg) {
    els.toast.textContent = msg;
    els.toast.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { els.toast.hidden = true; }, 2200);
  }

  // -------------------------------------------------------------------
  // Rendering
  // -------------------------------------------------------------------
  function severityIcon(sev) {
    return { critical: '⛔', high: '⚠️', medium: '⚠️', low: 'ℹ️', info: 'ℹ️' }[sev] || 'ℹ️';
  }

  function renderScore(result) {
    els.scoreValue.textContent = result.valid ? result.score : '—';
    els.riskPill.textContent = result.valid ? result.riskLabel : 'Could not analyze';
    els.riskPill.dataset.tier = result.riskTier || '';
    els.analyzedUrlText.textContent = result.input;

    // Gauge: circumference of the arc path is ~157 (semi-circle r=50)
    const circumference = 157;
    const pct = result.valid ? result.score / 100 : 0;
    const offset = circumference - (circumference * pct);
    requestAnimationFrame(() => {
      els.gaugeFill.style.strokeDashoffset = String(offset);
    });

    const colorMap = { safe: 'var(--safe)', review: 'var(--review)', suspicious: 'var(--suspicious)', 'high-risk': 'var(--high-risk)' };
    els.gaugeFill.style.stroke = colorMap[result.riskTier] || 'var(--muted)';
  }

  function renderStats(stats) {
    els.statsGrid.innerHTML = '';
    const labels = {
      protocol: 'Protocol', domain: 'Domain', tld: 'Top Level Domain',
      urlLength: 'URL Length', paramCount: 'Parameter Count', subdomainCount: 'Subdomain Count',
      encodedChars: 'Encoded Characters', trackingParams: 'Tracking Parameters', entropy: 'Entropy Score'
    };
    Object.entries(stats).forEach(([key, value]) => {
      const dt = document.createElement('dt');
      dt.textContent = labels[key] || key;
      const dd = document.createElement('dd');
      dd.textContent = value;
      els.statsGrid.appendChild(dt);
      els.statsGrid.appendChild(dd);
    });
  }

  function renderFindings(findings) {
    els.findingsList.innerHTML = '';
    els.findingsCount.textContent = `${findings.length} finding${findings.length === 1 ? '' : 's'}`;

    if (findings.length === 0) {
      els.findingsList.innerHTML = '<p class="no-findings">No issues detected by local heuristics. Always stay cautious with unfamiliar links.</p>';
      return;
    }

    findings.forEach(f => {
      const div = document.createElement('div');
      div.className = 'finding';
      div.dataset.severity = f.severity;
      div.innerHTML = `
        <div class="finding-head">
          <span class="sev-badge" data-severity="${f.severity}">${f.severity}</span>
          <span class="finding-title">${severityIcon(f.severity)} ${LSUtils.escapeHTML(f.title)}</span>
          <span class="finding-cat">${LSUtils.escapeHTML(f.category)}</span>
        </div>
        <p><strong>Why:</strong> ${LSUtils.escapeHTML(f.explanation)}</p>
        <p><strong>Recommendation:</strong> ${LSUtils.escapeHTML(f.recommendation)}</p>
      `;
      els.findingsList.appendChild(div);
    });
  }

  function renderResult(result) {
    currentResult = result;
    els.results.hidden = false;
    els.batchPanel.hidden = true;
    els.singleResult.hidden = false;
    els.toolOutput.hidden = true;
    els.toolOutput.textContent = '';
    renderScore(result);
    renderStats(result.stats);
    renderFindings(result.findings);
    els.results.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  // -------------------------------------------------------------------
  // Analysis trigger
  // -------------------------------------------------------------------
  function runAnalysis(raw) {
    if (!raw || !raw.trim()) return;
    const result = LSAnalyzer.analyze(raw);
    renderResult(result);
  }

  els.form.addEventListener('submit', (e) => {
    e.preventDefault();
    runAnalysis(els.input.value);
  });

  els.input.addEventListener('input', () => {
    els.clearBtn.hidden = els.input.value.length === 0;
  });
  els.clearBtn.addEventListener('click', () => {
    els.input.value = '';
    els.clearBtn.hidden = true;
    els.input.focus();
  });

  els.exampleBtn.addEventListener('click', () => {
    const pick = EXAMPLE_URLS[Math.floor(Math.random() * EXAMPLE_URLS.length)];
    els.input.value = pick;
    els.clearBtn.hidden = false;
    runAnalysis(pick);
  });

  // -------------------------------------------------------------------
  // Tools panel
  // -------------------------------------------------------------------
  function showToolOutput(text) {
    els.toolOutput.hidden = false;
    els.toolOutput.textContent = text;
  }

  $$('.tool-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      if (!currentResult || !currentResult.valid) {
        showToast('Analyze a valid URL first.');
        return;
      }
      const tool = btn.dataset.tool;
      const urlObj = currentResult.urlObj;

      switch (tool) {
        case 'decode': {
          const { depth, decoded } = LSAnalyzer.decode(currentResult.input);
          showToolOutput(`Decoding depth: ${depth}\n\nDecoded URL:\n${decoded}`);
          break;
        }
        case 'normalize': {
          showToolOutput(LSAnalyzer.normalize(urlObj));
          break;
        }
        case 'clean': {
          showToolOutput(LSAnalyzer.removeTracking(urlObj));
          break;
        }
        case 'copy-clean': {
          const clean = LSAnalyzer.removeTracking(urlObj);
          const ok = await LSUtils.copyToClipboard(clean);
          showToast(ok ? 'Clean URL copied to clipboard.' : 'Copy failed — select and copy manually.');
          showToolOutput(clean);
          break;
        }
        case 'copy-report': {
          const text = LSReport.toPlainText(currentResult);
          const ok = await LSUtils.copyToClipboard(text);
          showToast(ok ? 'Report copied to clipboard.' : 'Copy failed — try exporting instead.');
          break;
        }
        case 'export-json': {
          LSUtils.downloadTextFile('linksentinel-report.json', LSReport.toJSON(currentResult), 'application/json');
          showToast('JSON report downloaded.');
          break;
        }
        case 'export-txt': {
          LSUtils.downloadTextFile('linksentinel-report.txt', LSReport.toPlainText(currentResult), 'text/plain');
          showToast('TXT report downloaded.');
          break;
        }
        case 'export-html': {
          LSUtils.downloadTextFile('linksentinel-report.html', LSReport.toHTML(currentResult), 'text/html');
          showToast('HTML report downloaded.');
          break;
        }
      }
    });
  });

  // -------------------------------------------------------------------
  // Compare mode
  // -------------------------------------------------------------------
  els.compareBtn.addEventListener('click', () => {
    const a = els.compareA.value.trim();
    const b = els.compareB.value.trim();
    if (!a || !b) {
      showToast('Enter both URLs to compare.');
      return;
    }
    const cmp = LSAnalyzer.compare(a, b);
    els.compareResult.hidden = false;

    let diffLineA = '', diffLineB = '';
    const maxLen = Math.max(cmp.hostA.length, cmp.hostB.length);
    for (let i = 0; i < maxLen; i++) {
      const ca = cmp.hostA[i] || '·';
      const cb = cmp.hostB[i] || '·';
      const isDiff = ca !== cb;
      diffLineA += isDiff ? `<span class="diff-char">${LSUtils.escapeHTML(ca)}</span>` : LSUtils.escapeHTML(ca);
      diffLineB += isDiff ? `<span class="diff-char">${LSUtils.escapeHTML(cb)}</span>` : LSUtils.escapeHTML(cb);
    }

    els.compareResult.innerHTML = `
      <p>Similarity: <span class="compare-sim">${cmp.similarity}%</span> ${cmp.identical ? '(identical hosts)' : ''}</p>
      <div class="compare-diff-line">${diffLineA}</div>
      <div class="compare-diff-line">${diffLineB}</div>
      <p class="muted small">Highlighted characters differ between the two hostnames.</p>
    `;
  });

  // -------------------------------------------------------------------
  // Drag & drop / file scanning
  // -------------------------------------------------------------------
  ['dragenter', 'dragover'].forEach(evt => {
    els.dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      els.dropzone.classList.add('dragover');
    });
  });
  ['dragleave', 'drop'].forEach(evt => {
    els.dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      els.dropzone.classList.remove('dragover');
    });
  });
  els.dropzone.addEventListener('drop', (e) => {
    const file = e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) handleFile(file);
  });
  els.dropzoneBrowse.addEventListener('click', () => els.fileInput.click());
  els.fileInput.addEventListener('change', () => {
    if (els.fileInput.files[0]) handleFile(els.fileInput.files[0]);
  });

  function handleFile(file) {
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result || '');
      const urls = LSUtils.extractURLs(text);
      if (urls.length === 0) {
        showToast('No URLs found in that file.');
        return;
      }
      runBatchAnalysis(urls);
    };
    reader.onerror = () => showToast('Could not read that file.');
    reader.readAsText(file);
  }

  function runBatchAnalysis(urls) {
    const results = urls.map(u => LSAnalyzer.analyze(u));
    els.results.hidden = false;
    els.singleResult.hidden = true;
    els.batchPanel.hidden = false;
    els.batchCount.textContent = `${results.length} URL${results.length === 1 ? '' : 's'} scanned`;
    els.batchList.innerHTML = '';

    results.forEach(r => {
      const item = document.createElement('div');
      item.className = 'batch-item';
      item.dataset.severity = r.riskTier;
      item.style.borderLeftColor = {
        safe: 'var(--safe)', review: 'var(--review)',
        suspicious: 'var(--suspicious)', 'high-risk': 'var(--high-risk)'
      }[r.riskTier] || 'var(--border)';
      item.innerHTML = `
        <span class="batch-url">${LSUtils.escapeHTML(r.input)}</span>
        <span class="batch-score">${r.valid ? r.score : '—'}/100</span>
      `;
      item.addEventListener('click', () => {
        els.batchPanel.hidden = true;
        els.singleResult.hidden = false;
        renderResult(r);
      });
      els.batchList.appendChild(item);
    });

    els.results.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  // -------------------------------------------------------------------
  // Mobile nav toggle
  // -------------------------------------------------------------------
  els.navToggle.addEventListener('click', () => {
    const expanded = els.navToggle.getAttribute('aria-expanded') === 'true';
    els.navToggle.setAttribute('aria-expanded', String(!expanded));
    els.mainNav.style.display = expanded ? 'none' : 'flex';
  });

})();
