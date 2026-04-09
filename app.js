// =============================================
//  INTEGRISCAN — CNS Anti-Tampering Tool
//  app.js — Core Logic
// =============================================

// ── Clock ──────────────────────────────────
function updateClock() {
  const now = new Date();
  const t = now.toTimeString().split(' ')[0];
  document.getElementById('headerTime').textContent = t;
}
setInterval(updateClock, 1000);
updateClock();

// ── Tab Switching ──────────────────────────
document.querySelectorAll('.tab').forEach(btn => {
  btn.addEventListener('click', () => {
    const tab = btn.dataset.tab;
    document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('tab-' + tab).classList.add('active');
    log('info', 'UI', `Switched to ${tab.toUpperCase()} mode`);
  });
});

// ── Algo Button Toggle ─────────────────────
document.querySelectorAll('.algo-btns').forEach(group => {
  group.querySelectorAll('.algo-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      group.querySelectorAll('.algo-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
    });
  });
});

// ── Logging ────────────────────────────────
function getTime() {
  return new Date().toTimeString().split(' ')[0];
}
function log(type, tag, msg) {
  const body = document.getElementById('terminalBody');
  const line = document.createElement('div');
  line.className = 'log-line';
  line.innerHTML = `<span class="log-time">${getTime()}</span><span class="log-type ${type}">${tag}</span><span class="log-msg">${msg}</span>`;
  body.appendChild(line);
  body.scrollTop = body.scrollHeight;
}
function clearLog() {
  document.getElementById('terminalBody').innerHTML = '';
  log('info', 'SYS', 'Log cleared.');
}

// ── SHA Hashing ────────────────────────────
async function computeHash(text, algo) {
  if (algo === 'MD5*') return simpleMD5(text);
  const algMap = { 'SHA-256': 'SHA-256', 'SHA-1': 'SHA-1', 'SHA-512': 'SHA-512' };
  const subtle = window.crypto.subtle;
  const encoded = new TextEncoder().encode(text);
  const buf = await subtle.digest(algMap[algo], encoded);
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

// Simple MD5 (demo only, not cryptographically secure)
function simpleMD5(str) {
  function safeAdd(x, y) {
    var lsw = (x & 0xFFFF) + (y & 0xFFFF);
    return (((x >> 16) + (y >> 16) + (lsw >> 16)) << 16) | (lsw & 0xFFFF);
  }
  function bitRotateLeft(num, cnt) { return (num << cnt) | (num >>> (32 - cnt)); }
  function md5cmn(q, a, b, x, s, t) { return safeAdd(bitRotateLeft(safeAdd(safeAdd(a, q), safeAdd(x, t)), s), b); }
  function md5ff(a, b, c, d, x, s, t) { return md5cmn((b & c) | (~b & d), a, b, x, s, t); }
  function md5gg(a, b, c, d, x, s, t) { return md5cmn((b & d) | (c & ~d), a, b, x, s, t); }
  function md5hh(a, b, c, d, x, s, t) { return md5cmn(b ^ c ^ d, a, b, x, s, t); }
  function md5ii(a, b, c, d, x, s, t) { return md5cmn(c ^ (b | ~d), a, b, x, s, t); }
  var m = unescape(encodeURIComponent(str));
  var i; var l = m.length; var words = [];
  for (i = 0; i < l + 8; i += 4) {
    words.push((m.charCodeAt(i) & 0xff) | ((m.charCodeAt(i + 1) & 0xff) << 8) | ((m.charCodeAt(i + 2) & 0xff) << 16) | ((m.charCodeAt(i + 3) & 0xff) << 24));
  }
  words[l >> 2] |= 0x80 << ((l % 4) << 3);
  words[(((l + 8) >> 6) + 1) * 16 + 14] = l * 8;
  var a = 1732584193, b = -271733879, c = -1732584194, d = 271733878;
  for (i = 0; i < words.length; i += 16) {
    var olda = a, oldb = b, oldc = c, oldd = d;
    a = md5ff(a, b, c, d, words[i], 7, -680876936); d = md5ff(d, a, b, c, words[i + 1], 12, -389564586); c = md5ff(c, d, a, b, words[i + 2], 17, 606105819); b = md5ff(b, c, d, a, words[i + 3], 22, -1044525330);
    a = md5ff(a, b, c, d, words[i + 4], 7, -176418897); d = md5ff(d, a, b, c, words[i + 5], 12, 1200080426); c = md5ff(c, d, a, b, words[i + 6], 17, -1473231341); b = md5ff(b, c, d, a, words[i + 7], 22, -45705983);
    a = md5ff(a, b, c, d, words[i + 8], 7, 1770035416); d = md5ff(d, a, b, c, words[i + 9], 12, -1958414417); c = md5ff(c, d, a, b, words[i + 10], 17, -42063); b = md5ff(b, c, d, a, words[i + 11], 22, -1990404162);
    a = md5ff(a, b, c, d, words[i + 12], 7, 1804603682); d = md5ff(d, a, b, c, words[i + 13], 12, -40341101); c = md5ff(c, d, a, b, words[i + 14], 17, -1502002290); b = md5ff(b, c, d, a, words[i + 15], 22, 1236535329);
    a = md5gg(a, b, c, d, words[i + 1], 5, -165796510); d = md5gg(d, a, b, c, words[i + 6], 9, -1069501632); c = md5gg(c, d, a, b, words[i + 11], 14, 643717713); b = md5gg(b, c, d, a, words[i], 20, -373897302);
    a = md5gg(a, b, c, d, words[i + 5], 5, -701558691); d = md5gg(d, a, b, c, words[i + 10], 9, 38016083); c = md5gg(c, d, a, b, words[i + 15], 14, -660478335); b = md5gg(b, c, d, a, words[i + 4], 20, -405537848);
    a = md5gg(a, b, c, d, words[i + 9], 5, 568446438); d = md5gg(d, a, b, c, words[i + 14], 9, -1019803690); c = md5gg(c, d, a, b, words[i + 3], 14, -187363961); b = md5gg(b, c, d, a, words[i + 8], 20, 1163531501);
    a = md5gg(a, b, c, d, words[i + 13], 5, -1444681467); d = md5gg(d, a, b, c, words[i + 2], 9, -51403784); c = md5gg(c, d, a, b, words[i + 7], 14, 1735328473); b = md5gg(b, c, d, a, words[i + 12], 20, -1926607734);
    a = md5hh(a, b, c, d, words[i + 5], 4, -378558); d = md5hh(d, a, b, c, words[i + 8], 11, -2022574463); c = md5hh(c, d, a, b, words[i + 11], 16, 1839030562); b = md5hh(b, c, d, a, words[i + 14], 23, -35309556);
    a = md5hh(a, b, c, d, words[i + 1], 4, -1530992060); d = md5hh(d, a, b, c, words[i + 4], 11, 1272893353); c = md5hh(c, d, a, b, words[i + 7], 16, -155497632); b = md5hh(b, c, d, a, words[i + 10], 23, -1094730640);
    a = md5hh(a, b, c, d, words[i + 13], 4, 681279174); d = md5hh(d, a, b, c, words[i], 11, -358537222); c = md5hh(c, d, a, b, words[i + 3], 16, -722521979); b = md5hh(b, c, d, a, words[i + 6], 23, 76029189);
    a = md5hh(a, b, c, d, words[i + 9], 4, -640364487); d = md5hh(d, a, b, c, words[i + 12], 11, -421815835); c = md5hh(c, d, a, b, words[i + 15], 16, 530742520); b = md5hh(b, c, d, a, words[i + 2], 23, -995338651);
    a = md5ii(a, b, c, d, words[i], 6, -198630844); d = md5ii(d, a, b, c, words[i + 7], 10, 1126891415); c = md5ii(c, d, a, b, words[i + 14], 15, -1416354905); b = md5ii(b, c, d, a, words[i + 5], 21, -57434055);
    a = md5ii(a, b, c, d, words[i + 12], 6, 1700485571); d = md5ii(d, a, b, c, words[i + 3], 10, -1894986606); c = md5ii(c, d, a, b, words[i + 10], 15, -1051523); b = md5ii(b, c, d, a, words[i + 1], 21, -2054922799);
    a = md5ii(a, b, c, d, words[i + 8], 6, 1873313359); d = md5ii(d, a, b, c, words[i + 15], 10, -30611744); c = md5ii(c, d, a, b, words[i + 6], 15, -1560198380); b = md5ii(b, c, d, a, words[i + 13], 21, 1309151649);
    a = md5ii(a, b, c, d, words[i + 4], 6, -145523070); d = md5ii(d, a, b, c, words[i + 11], 10, -1120210379); c = md5ii(c, d, a, b, words[i + 2], 15, 718787259); b = md5ii(b, c, d, a, words[i + 9], 21, -343485551);
    a = safeAdd(a, olda); b = safeAdd(b, oldb); c = safeAdd(c, oldc); d = safeAdd(d, oldd);
  }
  return [a, b, c, d].map(n => ('0000000' + (n < 0 ? (n + 0x100000000) : n).toString(16)).slice(-8)).join('');
}

// ── URL Analysis Helpers ───────────────────
function analyzeURL(rawUrl) {
  const results = [];
  let fullUrl = rawUrl.trim();
  if (!fullUrl.startsWith('http')) fullUrl = 'https://' + fullUrl;

  let parsed;
  try { parsed = new URL(fullUrl); } catch (e) {
    results.push({ type: 'fail', name: 'URL Parse', detail: 'Invalid URL format', value: rawUrl });
    return results;
  }

  // Protocol check
  if (parsed.protocol === 'https:') {
    results.push({ type: 'pass', name: 'Protocol Security', detail: 'HTTPS protocol detected — encrypted transport', value: parsed.protocol });
  } else {
    results.push({ type: 'fail', name: 'Protocol Security', detail: 'HTTP detected — plaintext, insecure transport', value: parsed.protocol });
  }

  // Hostname checks
  const host = parsed.hostname;
  const ipv4 = /^\d{1,3}(\.\d{1,3}){3}$/;
  if (ipv4.test(host)) {
    results.push({ type: 'warn', name: 'Hostname Type', detail: 'Raw IP address — direct IP access may bypass DNS security', value: host });
  } else {
    results.push({ type: 'pass', name: 'Hostname Type', detail: 'Named domain detected', value: host });
  }

  // TLD check
  const suspiciousTLDs = ['.xyz', '.tk', '.ml', '.cf', '.gq', '.pw', '.top'];
  const tld = host.substring(host.lastIndexOf('.'));
  if (suspiciousTLDs.includes(tld)) {
    results.push({ type: 'warn', name: 'TLD Risk Assessment', detail: `TLD "${tld}" is commonly associated with free/suspicious domains`, value: tld });
  } else {
    results.push({ type: 'pass', name: 'TLD Risk Assessment', detail: 'TLD appears in standard domain registry', value: tld });
  }

  // Homograph / punycode
  if (host.includes('xn--')) {
    results.push({ type: 'warn', name: 'Punycode / Homograph', detail: 'Internationalized domain name detected — possible homograph attack', value: host });
  } else {
    results.push({ type: 'pass', name: 'Homograph Attack Check', detail: 'No punycode encoding detected', value: 'CLEAN' });
  }

  // Path analysis
  const suspiciousKeywords = ['login', 'signin', 'password', 'account', 'verify', 'update', 'secure', 'banking', 'paypal', 'apple', 'google'];
  const pathLower = (parsed.pathname + parsed.search).toLowerCase();
  const found = suspiciousKeywords.filter(k => pathLower.includes(k));
  if (found.length > 0) {
    results.push({ type: 'warn', name: 'Path Keyword Analysis', detail: `Suspicious keywords in path: ${found.join(', ')}`, value: parsed.pathname });
  } else {
    results.push({ type: 'pass', name: 'Path Keyword Analysis', detail: 'No high-risk keywords detected in URL path', value: parsed.pathname || '/' });
  }

  // Query parameter analysis
  if (parsed.search) {
    const params = [...parsed.searchParams.entries()];
    const hasRedirect = params.some(([k]) => ['redirect', 'url', 'next', 'return', 'goto', 'link'].includes(k.toLowerCase()));
    if (hasRedirect) {
      results.push({ type: 'warn', name: 'Open Redirect Parameter', detail: 'URL contains redirect-like parameter — possible open redirect vulnerability', value: params.map(([k,v]) => `${k}=${v}`).join('&') });
    } else {
      results.push({ type: 'pass', name: 'Query Parameter Check', detail: `${params.length} parameter(s) — no open redirect indicators`, value: `${params.length} params` });
    }
  } else {
    results.push({ type: 'info', name: 'Query Parameters', detail: 'No query string parameters present', value: 'NONE' });
  }

  // Fragment
  if (parsed.hash) {
    results.push({ type: 'info', name: 'Fragment Identifier', detail: 'Fragment detected — client-side routing, not sent to server', value: parsed.hash });
  }

  // URL length
  if (fullUrl.length > 200) {
    results.push({ type: 'warn', name: 'URL Length', detail: `Excessive length (${fullUrl.length} chars) — may hide malicious payload`, value: `${fullUrl.length} characters` });
  } else {
    results.push({ type: 'pass', name: 'URL Length', detail: `URL length is normal (${fullUrl.length} chars)`, value: `${fullUrl.length} chars` });
  }

  // Subdomain analysis
  const parts = host.split('.');
  if (parts.length > 3) {
    results.push({ type: 'warn', name: 'Subdomain Depth', detail: `Deep subdomain nesting (${parts.length - 2} levels) — may indicate subdomain spoofing`, value: host });
  } else {
    results.push({ type: 'pass', name: 'Subdomain Depth', detail: 'Normal subdomain structure', value: host });
  }

  // Double slash / URL encoding
  if (fullUrl.includes('%2F') || fullUrl.includes('%2f') || fullUrl.includes('//') && fullUrl.indexOf('//') !== fullUrl.indexOf('://')) {
    results.push({ type: 'warn', name: 'URL Encoding Check', detail: 'Double slash or encoded slash detected — possible path traversal', value: 'FLAGGED' });
  } else {
    results.push({ type: 'pass', name: 'URL Encoding Check', detail: 'No suspicious path encoding patterns', value: 'CLEAN' });
  }

  return results;
}

// ── Hash Verification ──────────────────────
async function verifyHash(mode) {
  const results = [];
  const algo = document.querySelector('#tab-hash .algo-btn.active')?.dataset.algo || 'SHA-256';

  const hash1 = document.getElementById('hash1').value.trim();
  const hash2 = document.getElementById('hash2').value.trim();
  const rawText = document.getElementById('hashText').value.trim();

  if (rawText) {
    log('hash', 'HASH', `Computing ${algo} for input text...`);
    const computed = await computeHash(rawText, algo);
    results.push({ type: 'info', name: 'Computed Hash', detail: `Algorithm: ${algo} | Input length: ${rawText.length} chars`, value: computed });

    if (hash1) {
      if (hash1.toLowerCase() === computed.toLowerCase()) {
        results.push({ type: 'pass', name: 'Hash Match — Original', detail: 'Computed hash matches provided original hash', value: '✔ MATCH' });
      } else {
        results.push({ type: 'fail', name: 'Hash Mismatch — TAMPERED', detail: 'Computed hash does NOT match — data may have been altered', value: '✘ MISMATCH' });
      }
    }
    showHash(computed, algo);
  }

  if (hash1 && hash2 && !rawText) {
    const match = hash1.toLowerCase() === hash2.toLowerCase();
    if (match) {
      results.push({ type: 'pass', name: 'Direct Hash Comparison', detail: 'Both hashes are identical — data integrity confirmed', value: '✔ IDENTICAL' });
    } else {
      results.push({ type: 'fail', name: 'Direct Hash Comparison', detail: 'Hashes differ — content has been modified or corrupted', value: '✘ DIFFERENT' });
      // Show diff
      results.push({ type: 'info', name: 'Hash 1', detail: 'Original', value: hash1 });
      results.push({ type: 'info', name: 'Hash 2', detail: 'Comparison', value: hash2 });
      // Find first differing position
      let firstDiff = -1;
      for (let i = 0; i < Math.max(hash1.length, hash2.length); i++) {
        if (hash1[i] !== hash2[i]) { firstDiff = i; break; }
      }
      if (firstDiff >= 0) {
        results.push({ type: 'warn', name: 'First Divergence', detail: `Hashes diverge at position ${firstDiff}`, value: `pos:${firstDiff}` });
      }
    }
  }

  if (!hash1 && !hash2 && !rawText) {
    results.push({ type: 'warn', name: 'No Input', detail: 'Please enter hashes or text to verify', value: '' });
  }

  return results;
}

// ── Text Diff ──────────────────────────────
function computeTextDiff(orig, curr) {
  const origLines = orig.split('\n');
  const currLines = curr.split('\n');
  const diff = [];
  const maxLen = Math.max(origLines.length, currLines.length);
  for (let i = 0; i < maxLen; i++) {
    if (i >= origLines.length) diff.push({ type: 'add', line: currLines[i] });
    else if (i >= currLines.length) diff.push({ type: 'del', line: origLines[i] });
    else if (origLines[i] !== currLines[i]) {
      diff.push({ type: 'del', line: origLines[i] });
      diff.push({ type: 'add', line: currLines[i] });
    } else {
      diff.push({ type: 'eq', line: origLines[i] });
    }
  }
  return diff;
}

async function analyzeTextIntegrity() {
  const orig = document.getElementById('textOriginal').value;
  const curr = document.getElementById('textCurrent').value;
  const algo = 'SHA-256';
  const results = [];

  if (!orig || !curr) {
    results.push({ type: 'warn', name: 'Insufficient Input', detail: 'Please provide both original and current data', value: '' });
    return { results, diff: null };
  }

  const hashOrig = await computeHash(orig, algo);
  const hashCurr = await computeHash(curr, algo);
  const identical = hashOrig === hashCurr;

  results.push({ type: 'info', name: 'Original Hash (SHA-256)', detail: 'Baseline hash of original data', value: hashOrig });
  results.push({ type: 'info', name: 'Current Hash (SHA-256)', detail: 'Hash of potentially modified data', value: hashCurr });

  if (identical) {
    results.push({ type: 'pass', name: 'Integrity Verified', detail: 'Hash signatures match — data has NOT been tampered', value: '✔ INTACT' });
  } else {
    results.push({ type: 'fail', name: 'TAMPERING DETECTED', detail: 'Hash signatures differ — data has been modified!', value: '✘ COMPROMISED' });

    // Stats
    const origLen = orig.length, currLen = curr.length;
    results.push({ type: 'warn', name: 'Size Delta', detail: `Original: ${origLen} chars → Current: ${currLen} chars (Δ ${currLen - origLen > 0 ? '+' : ''}${currLen - origLen})`, value: `${Math.abs(currLen - origLen)} chars ${currLen > origLen ? 'added' : 'removed'}` });

    const origWords = orig.split(/\s+/).length;
    const currWords = curr.split(/\s+/).length;
    results.push({ type: 'warn', name: 'Word Count Delta', detail: `Words changed from ${origWords} to ${currWords}`, value: `Δ ${currWords - origWords}` });

    const origLines = orig.split('\n').length;
    const currLines = curr.split('\n').length;
    results.push({ type: 'info', name: 'Line Count', detail: `Line count: ${origLines} → ${currLines}`, value: `${currLines - origLines >= 0 ? '+' : ''}${currLines - origLines} lines` });
  }

  const diff = computeTextDiff(orig, curr);
  return { results, diff: identical ? null : diff };
}

// ── Render Checks ──────────────────────────
function renderChecks(results, diffData) {
  const container = document.getElementById('checksContainer');
  container.innerHTML = '';
  let passed = 0, failed = 0;

  results.forEach((r, i) => {
    const item = document.createElement('div');
    item.className = `check-item ${r.type}`;
    item.style.animationDelay = `${i * 60}ms`;

    const icons = { pass: '✔', fail: '✘', warn: '⚠', info: '◉' };
    item.innerHTML = `
      <div class="check-status">${icons[r.type] || '◉'}</div>
      <div class="check-body">
        <div class="check-name">${r.name}</div>
        <div class="check-detail">${r.detail}</div>
        ${r.value ? `<div class="check-value">${r.value}</div>` : ''}
      </div>`;
    container.appendChild(item);

    if (r.type === 'pass') passed++;
    if (r.type === 'fail') failed++;
  });

  // Diff block
  if (diffData && diffData.length) {
    const changes = diffData.filter(d => d.type !== 'eq');
    if (changes.length > 0) {
      const diffItem = document.createElement('div');
      diffItem.className = 'check-item info';
      diffItem.style.animationDelay = `${results.length * 60}ms`;
      diffItem.innerHTML = `
        <div class="check-status" style="color:var(--cyan)">≠</div>
        <div class="check-body">
          <div class="check-name">Line-by-Line Diff (${changes.length} changes)</div>
          <div class="diff-block">${diffData.slice(0, 30).map(d => `<span class="diff-${d.type === 'add' ? 'add' : d.type === 'del' ? 'del' : 'eq'}">${d.type === 'add' ? '+ ' : d.type === 'del' ? '- ' : '  '}${escHtml(d.line)}</span>`).join('')}</div>
        </div>`;
      container.appendChild(diffItem);
    }
  }

  return { passed, failed };
}

function escHtml(str) {
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// ── Verdict ────────────────────────────────
function setVerdict(passed, failed, total, timeMs) {
  const banner = document.getElementById('verdictBanner');
  const icon = document.getElementById('verdictIcon');
  const title = document.getElementById('verdictTitle');
  const sub = document.getElementById('verdictSub');
  const score = document.getElementById('verdictScore');
  const badge = document.getElementById('liveBadge');

  banner.className = 'verdict-banner';
  const pct = total > 0 ? Math.round((passed / total) * 100) : 0;

  if (failed === 0 && total > 0) {
    banner.classList.add('pass');
    icon.textContent = '✔';
    title.textContent = 'INTEGRITY CONFIRMED';
    sub.textContent = 'All checks passed — no tampering or anomalies detected';
    score.textContent = '100%';
    badge.className = 'live-badge done-pass'; badge.textContent = 'CLEAN';
  } else if (failed > 0 && passed === 0) {
    banner.classList.add('fail');
    icon.textContent = '✘';
    title.textContent = 'INTEGRITY COMPROMISED';
    sub.textContent = 'Critical failures detected — potential tampering or attack';
    score.textContent = pct + '%';
    badge.className = 'live-badge done-fail'; badge.textContent = 'THREAT';
  } else if (failed > 0) {
    banner.classList.add('warn');
    icon.textContent = '⚠';
    title.textContent = 'ANOMALIES DETECTED';
    sub.textContent = `${failed} check(s) failed — review flagged items carefully`;
    score.textContent = pct + '%';
    badge.className = 'live-badge done-fail'; badge.textContent = 'WARNING';
  }

  document.getElementById('statChecks').textContent = total;
  document.getElementById('statPassed').textContent = passed;
  document.getElementById('statFailed').textContent = failed;
  document.getElementById('statTime').textContent = timeMs + 'ms';
}

// ── Show Hash Output ───────────────────────
function showHash(hash, algo) {
  const out = document.getElementById('hashOutput');
  out.style.display = 'block';
  document.getElementById('hashAlgoLabel').textContent = algo;
  document.getElementById('hashValue').textContent = hash;
  setTimeout(() => { document.getElementById('hashFill').style.width = '100%'; }, 100);
}
window._currentHash = '';
function showHash(hash, algo) {
  window._currentHash = hash;
  const out = document.getElementById('hashOutput');
  out.style.display = 'block';
  document.getElementById('hashAlgoLabel').textContent = algo;
  document.getElementById('hashValue').textContent = hash;
  document.getElementById('hashFill').style.width = '0%';
  setTimeout(() => { document.getElementById('hashFill').style.width = '100%'; }, 50);
}
function copyHash() {
  navigator.clipboard.writeText(window._currentHash).then(() => {
    const btn = document.querySelector('.copy-btn');
    btn.textContent = 'COPIED!';
    btn.style.borderColor = 'var(--green)';
    btn.style.color = 'var(--green)';
    setTimeout(() => { btn.textContent = 'COPY'; btn.style.borderColor = ''; btn.style.color = ''; }, 1500);
  });
}

// ── Main Scan Entry ────────────────────────
async function startScan(mode) {
  const t0 = performance.now();
  const badge = document.getElementById('liveBadge');
  badge.className = 'live-badge scanning'; badge.textContent = 'SCANNING';

  document.getElementById('hashOutput').style.display = 'none';
  document.getElementById('hashFill').style.width = '0%';
  document.getElementById('checksContainer').innerHTML = `
    <div class="empty-state"><div class="scan-spinner"></div><div class="empty-text" style="margin-top:16px">ANALYZING...</div></div>`;

  log('info', 'SYS', `Scan initiated — mode: ${mode.toUpperCase()}`);

  // Simulate realistic async delay
  await delay(400 + Math.random() * 400);

  let results = [], diffData = null;

  if (mode === 'url') {
    const raw = document.getElementById('urlInput').value.trim();
    if (!raw) {
      log('err', 'ERR', 'No URL provided'); badge.className = 'live-badge'; badge.textContent = 'IDLE'; return;
    }
    const fullUrl = raw.startsWith('http') ? raw : 'https://' + raw;
    log('info', 'NET', `Resolving: ${fullUrl}`);
    await delay(200);
    results = analyzeURL(raw);

    // Hash the URL itself
    const algo = document.querySelector('#tab-url .algo-btn.active')?.dataset.algo || 'SHA-256';
    const urlHash = await computeHash(fullUrl, algo);
    log('hash', 'HASH', `URL fingerprint (${algo}): ${urlHash.substring(0, 32)}...`);
    showHash(urlHash, algo);

    const expectedHash = document.getElementById('urlExpected').value.trim();
    if (expectedHash) {
      if (expectedHash.toLowerCase() === urlHash.toLowerCase()) {
        results.push({ type: 'pass', name: 'Checksum Verification', detail: 'URL hash matches expected checksum', value: '✔ VERIFIED' });
        log('ok', 'HASH', 'Checksum match — URL integrity confirmed');
      } else {
        results.push({ type: 'fail', name: 'Checksum Mismatch', detail: 'URL hash does NOT match provided checksum — URL may be tampered', value: '✘ FAILED' });
        log('err', 'HASH', 'Checksum mismatch — TAMPERING DETECTED');
      }
    }
    log('ok', 'NET', `Analysis complete: ${results.length} checks performed`);

  } else if (mode === 'hash') {
    log('info', 'HASH', 'Starting hash verification...');
    results = await verifyHash();
    log('ok', 'HASH', `Hash analysis complete: ${results.length} checks`);

  } else if (mode === 'text') {
    log('info', 'DATA', 'Computing text integrity checksums...');
    const r = await analyzeTextIntegrity();
    results = r.results;
    diffData = r.diff;
    if (diffData) log('err', 'DATA', 'Content divergence detected — data integrity FAILED');
    else log('ok', 'DATA', 'Content hashes match — integrity verified');
  }

  const elapsed = Math.round(performance.now() - t0);
  const { passed, failed } = renderChecks(results, diffData);
  const total = results.filter(r => r.type === 'pass' || r.type === 'fail').length;
  setVerdict(passed, failed, total, elapsed);

  log(failed > 0 ? 'warn' : 'ok', 'SYS', `Scan complete in ${elapsed}ms — ${passed} passed, ${failed} failed`);
}

function delay(ms) { return new Promise(res => setTimeout(res, ms)); }

// ── Init log ───────────────────────────────
setTimeout(() => log('ok', 'SYS', 'Ready. Enter a URL, hash, or data payload to begin analysis.'), 500);
