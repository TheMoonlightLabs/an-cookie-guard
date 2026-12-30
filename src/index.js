const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS
    }
  });
}

function gradeFromScore(score) {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 45) return 'D';
  return 'F';
}

function parseCookieLine(line) {
  const cleaned = line.trim().replace(/^set-cookie:\s*/i, '');
  if (!cleaned) return null;

  const parts = cleaned.split(';').map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0) return null;

  const firstEq = parts[0].indexOf('=');
  const name = firstEq >= 0 ? parts[0].slice(0, firstEq).trim() : parts[0].trim();
  const value = firstEq >= 0 ? parts[0].slice(firstEq + 1).trim() : '';

  const attrs = {
    secure: false,
    httpOnly: false,
    partitioned: false,
    sameSite: null,
    path: null,
    domain: null,
    maxAge: null,
    expires: null,
    priority: null,
    unknown: []
  };

  for (let i = 1; i < parts.length; i++) {
    const seg = parts[i];
    const eq = seg.indexOf('=');
    const k = (eq >= 0 ? seg.slice(0, eq) : seg).trim().toLowerCase();
    const v = eq >= 0 ? seg.slice(eq + 1).trim() : '';

    if (k === 'secure') attrs.secure = true;
    else if (k === 'httponly') attrs.httpOnly = true;
    else if (k === 'partitioned') attrs.partitioned = true;
    else if (k === 'samesite') attrs.sameSite = v || '';
    else if (k === 'path') attrs.path = v;
    else if (k === 'domain') attrs.domain = v;
    else if (k === 'max-age') attrs.maxAge = v;
    else if (k === 'expires') attrs.expires = v;
    else if (k === 'priority') attrs.priority = v;
    else attrs.unknown.push(seg);
  }

  const byteLength = new TextEncoder().encode(cleaned).length;
  return { raw: cleaned, name, value, byteLength, attrs };
}

function auditCookie(parsed) {
  const findings = [];
  let score = 100;

  const add = (severity, code, message, fix) => {
    const penalties = { critical: 35, high: 22, medium: 12, low: 5, info: 0 };
    score = Math.max(0, score - (penalties[severity] || 0));
    findings.push({ severity, code, message, fix });
  };

  const { name, value, byteLength, attrs } = parsed;
  const isSensitiveName = /(sess|sid|auth|token|jwt|csrf|xsrf|key|secret|id)/i.test(name);
  const looksLikeJwt = /^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(value);

  if (!name) {
    add('critical', 'EMPTY_NAME', 'Cookie name is empty.', 'Provide a valid RFC 6265 token name.');
  }

  if (byteLength > 4096) {
    add('high', 'SIZE_LIMIT', `Cookie header is ${byteLength} bytes (exceeds 4096-byte RFC 6265bis limit).`, 'Reduce payload size or store state server-side.');
  }

  if (!attrs.secure) {
    add('high', 'MISSING_SECURE', 'Missing Secure attribute; cookie may be transmitted over plaintext HTTP.', 'Add the Secure attribute.');
  }

  if (!attrs.httpOnly) {
    if (isSensitiveName || looksLikeJwt) {
      add('high', 'MISSING_HTTPONLY_SENSITIVE', 'Sensitive or JWT-like cookie is missing HttpOnly, exposing it to XSS via document.cookie.', 'Add HttpOnly to block client-side script access.');
    } else {
      add('medium', 'MISSING_HTTPONLY', 'Missing HttpOnly attribute; accessible via JavaScript.', 'Add HttpOnly unless client-side JS explicitly requires reading this cookie.');
    }
  }

  const ss = attrs.sameSite ? attrs.sameSite.toLowerCase() : null;
  if (!ss) {
    add('medium', 'MISSING_SAMESITE', 'SameSite attribute is omitted; browsers default to Lax, which varies across legacy clients.', 'Explicitly set SameSite=Lax or SameSite=Strict.');
  } else if (!['strict', 'lax', 'none'].includes(ss)) {
    add('high', 'INVALID_SAMESITE', `Invalid SameSite value "${attrs.sameSite}".`, 'Use Strict, Lax, or None.');
  } else if (ss === 'none' && !attrs.secure) {
    add('critical', 'SAMESITE_NONE_INSECURE', 'SameSite=None requires the Secure attribute; modern browsers will reject this cookie.', 'Add Secure alongside SameSite=None.');
  } else if (ss === 'none') {
    add('info', 'SAMESITE_NONE', 'SameSite=None permits cross-site requests; ensure CSRF protections are enforced.', 'Use SameSite=Lax or Strict if cross-site delivery is unnecessary.');
  }

  if (attrs.partitioned && !attrs.secure) {
    add('critical', 'PARTITIONED_INSECURE', 'CHIPS Partitioned attribute requires Secure; browsers will reject this cookie.', 'Add the Secure attribute.');
  }

  if (name.startsWith('__Host-')) {
    if (!attrs.secure) {
      add('critical', 'HOST_PREFIX_SECURE', '__Host- prefix requires the Secure attribute.', 'Add Secure.');
    }
    if (attrs.domain) {
      add('critical', 'HOST_PREFIX_DOMAIN', '__Host- prefix forbids the Domain attribute.', 'Remove Domain=... so the cookie is host-only.');
    }
    if (attrs.path !== '/') {
      add('critical', 'HOST_PREFIX_PATH', '__Host- prefix requires Path=/.', 'Set Path=/.');
    }
  } else if (name.startsWith('__Secure-')) {
    if (!attrs.secure) {
      add('critical', 'SECURE_PREFIX_SECURE', '__Secure- prefix requires the Secure attribute.', 'Add Secure.');
    }
  } else if (isSensitiveName && !attrs.domain && attrs.path === '/' && attrs.secure) {
    add('info', 'CONSIDER_HOST_PREFIX', 'Eligible for __Host- prefix to lock cookie to exact origin and prevent subdomain fixation.', `Rename cookie to __Host-${name}.`);
  }

  if (attrs.domain) {
    add('low', 'BROAD_DOMAIN', `Domain=${attrs.domain} exposes cookie to all subdomains.`, 'Omit Domain to restrict cookie to the exact issuing host.');
  }

  if (attrs.maxAge !== null) {
    const ma = Number(attrs.maxAge);
    if (!Number.isFinite(ma)) {
      add('medium', 'INVALID_MAX_AGE', `Max-Age="${attrs.maxAge}" is not a valid integer.`, 'Use an integer number of seconds.');
    } else if (ma > 31536000) {
      add('low', 'LONG_MAX_AGE', `Max-Age (${ma}s) exceeds 1 year; browsers cap retention at 400 days.`, 'Use a shorter lifetime (e.g. 3600-604800s for sessions).');
    }
  }

  if (attrs.unknown.length > 0) {
    add('low', 'UNKNOWN_ATTRS', `Unrecognized attribute(s): ${attrs.unknown.join(', ')}.`, 'Verify attribute spelling against RFC 6265bis.');
  }

  if (findings.length === 0) {
    add('info', 'COMPLIANT', 'No security issues detected.', 'Cookie follows modern OWASP and RFC 6265bis guidance.');
  }

  // Build hardened recommendation
  const recParts = [`${name || 'cookie'}=${value}`];
  recParts.push(`Path=${name.startsWith('__Host-') ? '/' : (attrs.path || '/')}`);
  if (attrs.domain && !name.startsWith('__Host-')) {
    recParts.push(`Domain=${attrs.domain}`);
  }
  if (attrs.maxAge !== null && Number.isFinite(Number(attrs.maxAge))) { recParts.push(`Max-Age=${Math.min(Number(attrs.maxAge), 31536000)}`); }
  else if (attrs.expires) { recParts.push(`Expires=${attrs.expires}`); }
  recParts.push('Secure');
  if (attrs.httpOnly || isSensitiveName || looksLikeJwt) recParts.push('HttpOnly');
  const recSs = ss === 'strict' ? 'Strict' : (ss === 'none' ? 'None' : 'Lax');
  recParts.push(`SameSite=${recSs}`);
  if (attrs.partitioned) recParts.push('Partitioned');

  return {
    name,
    valuePreview: value.length > 48 ? value.slice(0, 48) + '...' : value,
    byteLength,
    looksLikeJwt,
    attrs,
    score,
    grade: gradeFromScore(score),
    findings,
    recommended: `Set-Cookie: ${recParts.join('; ')}`
  };
}

function renderHtml() {
  return `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Cookie Guard — HTTP Set-Cookie Security Analyzer</title>
  <style>
    :root {
      --bg: #0b0f17;
      --surface: #121826;
      --surface-2: #1a2234;
      --border: #263147;
      --text: #e6edf7;
      --muted: #93a4bd;
      --accent: #38bdf8;
      --accent-hover: #0ea5e9;
      --crit: #f43f5e;
      --high: #fb923c;
      --med: #facc15;
      --low: #60a5fa;
      --ok: #34d399;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    }
    [data-theme="light"] {
      --bg: #f4f7fb;
      --surface: #ffffff;
      --surface-2: #eef2f7;
      --border: #d5dfec;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0284c7;
      --accent-hover: #0369a1;
      --crit: #e11d48;
      --high: #ea580c;
      --med: #ca8a04;
      --low: #2563eb;
      --ok: #059669;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      max-width: 100%;
      overflow-x: hidden;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.5;
    }
    .wrap {
      max-width: 980px;
      margin: 0 auto;
      padding: 20px 16px 48px;
    }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 20px;
      flex-wrap: wrap;
    }
    .brand h1 {
      margin: 0;
      font-size: 1.45rem;
      letter-spacing: -0.02em;
    }
    .brand p {
      margin: 2px 0 0;
      font-size: 0.9rem;
      color: var(--muted);
    }
    .btn {
      appearance: none;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      padding: 8px 14px;
      border-radius: 8px;
      font-size: 0.875rem;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.15s, border-color 0.15s;
    }
    .btn:hover { border-color: var(--accent); }
    .btn-primary {
      background: var(--accent);
      color: #04131c;
      border-color: var(--accent);
    }
    .btn-primary:hover { background: var(--accent-hover); border-color: var(--accent-hover); }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      margin-bottom: 16px;
    }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 12px;
      align-items: center;
    }
    .toolbar-label {
      font-size: 0.8rem;
      color: var(--muted);
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    textarea {
      width: 100%;
      min-height: 112px;
      padding: 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      font-family: var(--mono);
      font-size: 0.84rem;
      resize: vertical;
    }
    .actions {
      display: flex;
      gap: 10px;
      margin-top: 12px;
      flex-wrap: wrap;
      align-items: center;
    }
    .summary-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 12px;
      margin-bottom: 16px;
    }
    .stat {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px;
    }
    .stat-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; }
    .stat-val { font-size: 1.5rem; font-weight: 700; margin-top: 2px; }
    .cookie-head {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 10px;
      flex-wrap: wrap;
      margin-bottom: 10px;
    }
    .cookie-name {
      font-family: var(--mono);
      font-weight: 700;
      font-size: 1rem;
      word-break: break-all;
    }
    .grade {
      padding: 4px 10px;
      border-radius: 999px;
      font-weight: 700;
      font-size: 0.85rem;
      background: var(--surface-2);
      border: 1px solid var(--border);
    }
    .pills {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-bottom: 12px;
    }
    .pill {
      font-family: var(--mono);
      font-size: 0.75rem;
      padding: 3px 8px;
      border-radius: 6px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--muted);
    }
    .pill.on { color: var(--ok); border-color: var(--ok); }
    .finding {
      border-left: 3px solid var(--border);
      padding: 8px 10px;
      margin-bottom: 8px;
      background: var(--bg);
      border-radius: 0 6px 6px 0;
      font-size: 0.86rem;
    }
    .finding.critical { border-left-color: var(--crit); }
    .finding.high { border-left-color: var(--high); }
    .finding.medium { border-left-color: var(--med); }
    .finding.low { border-left-color: var(--low); }
    .finding.info { border-left-color: var(--ok); }
    .sev {
      font-weight: 700;
      text-transform: uppercase;
      font-size: 0.72rem;
      margin-right: 6px;
    }
    .sev.critical { color: var(--crit); }
    .sev.high { color: var(--high); }
    .sev.medium { color: var(--med); }
    .sev.low { color: var(--low); }
    .sev.info { color: var(--ok); }
    .fix { color: var(--muted); font-size: 0.82rem; margin-top: 3px; }
    .rec-box {
      margin-top: 12px;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px;
    }
    .rec-label {
      font-size: 0.75rem;
      color: var(--muted);
      text-transform: uppercase;
      margin-bottom: 4px;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .rec-code {
      font-family: var(--mono);
      font-size: 0.8rem;
      word-break: break-all;
      color: var(--ok);
    }
    .err { color: var(--crit); font-size: 0.9rem; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>Cookie Guard</h1>
        <p>HTTP Set-Cookie OWASP, Prefix, SameSite &amp; CHIPS Analyzer</p>
      </div>
      <button id="themeBtn" class="btn" type="button">Toggle Theme</button>
    </header>

    <section class="card">
      <div class="toolbar">
        <span class="toolbar-label">Presets:</span>
        <button class="btn" type="button" data-preset="weak">Weak Session</button>
        <button class="btn" type="button" data-preset="host">__Host- Hardened</button>
        <button class="btn" type="button" data-preset="multi">Multi-Header + JWT</button>
      </div>
      <textarea id="rawInput" aria-label="Set-Cookie headers" placeholder="Paste one or more Set-Cookie headers (one per line)..."></textarea>
      <div class="actions">
        <button id="auditBtn" class="btn btn-primary" type="button">Audit Cookies</button>
        <button id="clearBtn" class="btn" type="button">Clear</button>
        <span id="statusMsg" class="toolbar-label"></span>
      </div>
    </section>

    <section id="results"></section>
  </div>

  <script>
    const PRESETS = {
      weak: 'Set-Cookie: session_id=9f8e7d6c5b4a; Path=/; Domain=.example.com; SameSite=None',
      host: 'Set-Cookie: __Host-sid=4f9a8c2e1b7d; Path=/; Max-Age=3600; Secure; HttpOnly; SameSite=Strict',
      multi: [
        'Set-Cookie: __Host-auth=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U; Path=/; Domain=api.example.com; SameSite=Lax',
        'Set-Cookie: prefs=dark; Path=/; Max-Age=63072000; Partitioned',
        'Set-Cookie: __Secure-csrf=abc123xyz; Path=/; Secure; HttpOnly; SameSite=Strict'
      ].join('\n')
    };

    const rawInput = document.getElementById('rawInput');
    const resultsEl = document.getElementById('results');
    const statusMsg = document.getElementById('statusMsg');
    const themeBtn = document.getElementById('themeBtn');

    function esc(s) {
      return String(s).replace(/[&<>"']/g, (c) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
      }[c]));
    }

    themeBtn.addEventListener('click', () => {
      const html = document.documentElement;
      const next = html.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      html.setAttribute('data-theme', next);
    });

    document.querySelectorAll('[data-preset]').forEach((btn) => {
      btn.addEventListener('click', () => {
        rawInput.value = PRESETS[btn.getAttribute('data-preset')] || '';
        runAudit();
      });
    });

    document.getElementById('clearBtn').addEventListener('click', () => {
      rawInput.value = '';
      resultsEl.innerHTML = '';
      statusMsg.textContent = '';
    });

    document.getElementById('auditBtn').addEventListener('click', runAudit);

    async function runAudit() {
      const raw = rawInput.value.trim();
      if (!raw) {
        resultsEl.innerHTML = '<div class="card err">Enter at least one Set-Cookie header to audit.</div>';
        return;
      }
      statusMsg.textContent = 'Auditing...';
      try {
        const res = await fetch('/api/audit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ raw })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Audit failed');
        statusMsg.textContent = 'Analyzed ' + data.summary.total + ' cookie(s)';
        renderResults(data);
      } catch (err) {
        statusMsg.textContent = '';
        resultsEl.innerHTML = '<div class="card err">' + esc(err.message) + '</div>';
      }
    }

    function renderResults(data) {
      const s = data.summary;
      let html = '<div class="summary-grid">'
        + '<div class="stat"><div class="stat-label">Overall Grade</div><div class="stat-val">' + esc(s.overallGrade) + ' (' + s.averageScore + ')</div></div>'
        + '<div class="stat"><div class="stat-label">Cookies</div><div class="stat-val">' + s.total + '</div></div>'
        + '<div class="stat"><div class="stat-label">Critical / High</div><div class="stat-val">' + (s.counts.critical + s.counts.high) + '</div></div>'
        + '<div class="stat"><div class="stat-label">Medium / Low</div><div class="stat-val">' + (s.counts.medium + s.counts.low) + '</div></div>'
        + '</div>';

      data.cookies.forEach((c) => {
        const a = c.attrs;
        const pills = [
          '<span class="pill ' + (a.secure ? 'on' : '') + '">Secure: ' + (a.secure ? 'Yes' : 'No') + '</span>',
          '<span class="pill ' + (a.httpOnly ? 'on' : '') + '">HttpOnly: ' + (a.httpOnly ? 'Yes' : 'No') + '</span>',
          '<span class="pill ' + (a.sameSite ? 'on' : '') + '">SameSite: ' + esc(a.sameSite || 'Omitted') + '</span>',
          '<span class="pill">Path: ' + esc(a.path || 'Default') + '</span>',
          '<span class="pill">Size: ' + c.byteLength + 'B</span>'
        ];
        if (a.domain) pills.push('<span class="pill">Domain: ' + esc(a.domain) + '</span>');
        if (a.partitioned) pills.push('<span class="pill on">Partitioned (CHIPS)</span>');
        if (c.looksLikeJwt) pills.push('<span class="pill">JWT Detected</span>');

        const findingsHtml = c.findings.map((f) =>
          '<div class="finding ' + esc(f.severity) + '">'
          + '<span class="sev ' + esc(f.severity) + '">' + esc(f.severity) + '</span>'
          + '<span>' + esc(f.message) + '</span>'
          + '<div class="fix">Fix: ' + esc(f.fix) + '</div>'
          + '</div>'
        ).join('');

        html += '<div class="card">'
          + '<div class="cookie-head">'
          + '<div class="cookie-name">' + esc(c.name || '(unnamed)') + '</div>'
          + '<div class="grade">Grade ' + esc(c.grade) + ' &middot; ' + c.score + '/100</div>'
          + '</div>'
          + '<div class="pills">' + pills.join('') + '</div>'
          + findingsHtml
          + '<div class="rec-box"><div class="rec-label"><span>Hardened Recommendation</span></div>'
          + '<div class="rec-code">' + esc(c.recommended) + '</div></div>'
          + '</div>';
      });

      resultsEl.innerHTML = html;
    }

    rawInput.value = PRESETS.multi;
    runAudit();
  </script>
</body>
</html>`;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true }, 200);
    }

    if (request.method === 'POST' && url.pathname === '/api/audit') {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: 'Invalid JSON payload.' }, 400);
      }
      const raw = typeof body?.raw === 'string' ? body.raw : '';
      const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      if (lines.length === 0) {
        return jsonResponse({ error: 'Provide at least one Set-Cookie header line.' }, 400);
      }
      if (lines.length > 50) {
        return jsonResponse({ error: 'Maximum 50 Set-Cookie headers per request.' }, 400);
      }

      const cookies = lines.map(parseCookieLine).filter(Boolean).map(auditCookie);
      const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
      let totalScore = 0;
      for (const c of cookies) {
        totalScore += c.score;
        for (const f of c.findings) {
          if (counts[f.severity] !== undefined) counts[f.severity]++;
        }
      }
      const averageScore = cookies.length ? Math.round(totalScore / cookies.length) : 0;
      return jsonResponse({
        summary: {
          total: cookies.length,
          averageScore,
          overallGrade: gradeFromScore(averageScore),
          counts
        },
        cookies
      });
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(renderHtml(), {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          ...SECURITY_HEADERS
        }
      });
    }

    return jsonResponse({ error: 'Not Found' }, 404);
  }
};