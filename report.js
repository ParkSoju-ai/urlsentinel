/**
 * report.js
 * ---------------------------------------------------------------------------
 * Turns an analysis result (from analyzer.js) into exportable report formats:
 * plain text, JSON, and a self-contained HTML document. Also builds the
 * plain-text "Copy Report" clipboard payload.
 * ---------------------------------------------------------------------------
 */

const LSReport = (() => {

  function toPlainText(result) {
    const lines = [];
    lines.push('LINKSENTINEL SECURITY REPORT');
    lines.push('='.repeat(60));
    lines.push(`Generated: ${result.timestamp}`);
    lines.push(`Analyzed URL: ${result.input}`);
    lines.push(`Security Score: ${result.score}/100 (${result.riskLabel})`);
    lines.push('');
    lines.push('STATISTICS');
    lines.push('-'.repeat(60));
    Object.entries(result.stats).forEach(([k, v]) => {
      lines.push(`${k.padEnd(18)}: ${v}`);
    });
    lines.push('');
    lines.push(`FINDINGS (${result.findings.length})`);
    lines.push('-'.repeat(60));
    if (result.findings.length === 0) {
      lines.push('No issues detected by local heuristics.');
    }
    result.findings.forEach((f, i) => {
      lines.push(`${i + 1}. [${f.severity.toUpperCase()}] ${f.title} (${f.category})`);
      lines.push(`   Why: ${f.explanation}`);
      lines.push(`   Recommendation: ${f.recommendation}`);
      lines.push('');
    });
    lines.push('-'.repeat(60));
    lines.push('Generated locally by LinkSentinel — no data left your browser.');
    return lines.join('\n');
  }

  function toJSON(result) {
    const payload = {
      tool: 'LinkSentinel',
      version: '1.0.0',
      generatedAt: result.timestamp,
      input: result.input,
      valid: result.valid,
      score: result.score,
      riskLabel: result.riskLabel,
      stats: result.stats,
      findings: result.findings.map(f => ({
        id: f.id,
        severity: f.severity,
        category: f.category,
        title: f.title,
        explanation: f.explanation,
        recommendation: f.recommendation
      }))
    };
    return JSON.stringify(payload, null, 2);
  }

  function toHTML(result) {
    const esc = LSUtils.escapeHTML;
    const findingsHTML = result.findings.length
      ? result.findings.map(f => `
        <div class="f f-${esc(f.severity)}">
          <div class="f-head"><span class="badge">${esc(f.severity.toUpperCase())}</span> ${esc(f.title)} <span class="cat">${esc(f.category)}</span></div>
          <p><strong>Why:</strong> ${esc(f.explanation)}</p>
          <p><strong>Recommendation:</strong> ${esc(f.recommendation)}</p>
        </div>`).join('\n')
      : '<p>No issues detected by local heuristics.</p>';

    const statsHTML = Object.entries(result.stats)
      .map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(String(v))}</td></tr>`)
      .join('\n');

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>LinkSentinel Report</title>
<style>
  body { font-family: -apple-system, Segoe UI, Roboto, sans-serif; background:#0b0e14; color:#e6e9ef; padding:2rem; max-width:800px; margin:auto; }
  h1 { color:#4fd1c5; }
  .score { font-size:2.5rem; font-weight:700; }
  table { width:100%; border-collapse:collapse; margin:1rem 0; }
  td { padding:6px 10px; border-bottom:1px solid #232838; }
  .f { border:1px solid #232838; border-radius:8px; padding:12px 16px; margin:10px 0; background:#111522; }
  .f-critical { border-left:4px solid #ff5470; }
  .f-high { border-left:4px solid #ff8a4c; }
  .f-medium { border-left:4px solid #ffd166; }
  .f-low { border-left:4px solid #4fd1c5; }
  .f-info { border-left:4px solid #6b7280; }
  .badge { font-size:0.7rem; font-weight:700; padding:2px 8px; border-radius:4px; background:#232838; margin-right:6px; }
  .cat { float:right; font-size:0.75rem; color:#8b93a7; }
  footer { margin-top:2rem; font-size:0.8rem; color:#6b7280; }
</style>
</head>
<body>
  <h1>LinkSentinel Security Report</h1>
  <p>Generated: ${esc(result.timestamp)}</p>
  <p>Analyzed URL: <code>${esc(result.input)}</code></p>
  <p class="score">${esc(String(result.score))}/100 — ${esc(result.riskLabel)}</p>
  <h2>Statistics</h2>
  <table>${statsHTML}</table>
  <h2>Findings (${result.findings.length})</h2>
  ${findingsHTML}
  <footer>Generated entirely offline by LinkSentinel. No data left your browser.</footer>
</body>
</html>`;
  }

  return { toPlainText, toJSON, toHTML };
})();
