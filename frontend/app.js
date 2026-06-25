const API = 'https://soc-helper-6ltw.onrender.com';

function showTab(name, btn) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
  document.getElementById(name).classList.add('active');
  btn.classList.add('active');
}

async function analyzeAlert() {
  const alert = document.getElementById('alertInput').value.trim();
  if (!alert) return;
  const resultEl = document.getElementById('alertResult');
  resultEl.classList.remove('hidden');
  resultEl.innerHTML = '<p style="color:#8b949e">Analyzing...</p>';
  try {
    const res = await fetch(`${API}/analyze-alert`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ alert })
    });
    const data = await res.json();
    const colorClass = `severity-${data.severity.toLowerCase()}`;
    const tags = data.tags.map(t => `<span class="tag">${t}</span>`).join('');
    resultEl.innerHTML = `
      <p>Severity: <span class="${colorClass}">${data.severity}</span></p>
      <p>Tags: ${tags}</p>
      <p>Suggestion: ${data.suggestion}</p>
    `;
  } catch (e) {
    resultEl.innerHTML = '<p style="color:#ff7b72">Error connecting to backend. Is it running?</p>';
  }
}

async function analyzeLog() {
  const log = document.getElementById('logInput').value.trim();
  if (!log) return;
  const resultEl = document.getElementById('logResult');
  resultEl.classList.remove('hidden');
  resultEl.innerHTML = '<p style="color:#8b949e">Analyzing...</p>';
  try {
    const res = await fetch(`${API}/analyze-log`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ log })
    });
    const data = await res.json();
    const findings = data.findings.map(f => `<p>${f}</p>`).join('');
    const ips = data.ips_found.length
      ? `<p style="margin-top:10px">IPs found: ${data.ips_found.map(ip => `<span class="tag">${ip}</span>`).join(' ')}</p>`
      : '';
    resultEl.innerHTML = findings + ips;
  } catch (e) {
    resultEl.innerHTML = '<p style="color:#ff7b72">Error connecting to backend. Is it running?</p>';
  }
}

async function lookupIP() {
  const ip = document.getElementById('ipInput').value.trim();
  if (!ip) return;
  const resultEl = document.getElementById('ipResult');
  resultEl.classList.remove('hidden');
  resultEl.innerHTML = '<p style="color:#8b949e">Looking up...</p>';
  try {
    const res = await fetch(`${API}/ip-lookup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip })
    });
    const data = await res.json();
    resultEl.innerHTML = `
      <p>🌍 Country: <strong>${data.country}</strong></p>
      <p>🏙️ City: <strong>${data.city}</strong></p>
      <p>📡 ISP: <strong>${data.isp}</strong></p>
      <p>🏢 Org: <strong>${data.org}</strong></p>
    `;
  } catch (e) {
    resultEl.innerHTML = '<p style="color:#ff7b72">Error connecting to backend. Is it running?</p>';
  }
}

async function generateHash() {
  const text = document.getElementById('hashInput').value.trim();
  if (!text) return;
  const resultEl = document.getElementById('hashResult');
  resultEl.classList.remove('hidden');
  resultEl.innerHTML = '<p style="color:#8b949e">Generating...</p>';
  try {
    const res = await fetch(`${API}/generate-hash`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text })
    });
    const data = await res.json();
    resultEl.innerHTML = `
      <p>MD5: <span class="tag">${data.md5}</span></p>
      <p>SHA1: <span class="tag">${data.sha1}</span></p>
      <p>SHA256: <span class="tag">${data.sha256}</span></p>
    `;
  } catch (e) {
    resultEl.innerHTML = '<p style="color:#ff7b72">Error connecting to backend. Is it running?</p>';
  }
}

async function loadReference() {
  const resultEl = document.getElementById('referenceResult');
  resultEl.classList.remove('hidden');
  resultEl.innerHTML = '<p style="color:#8b949e">Loading...</p>';
  try {
    const res = await fetch(`${API}/quick-reference`);
    const data = await res.json();
    const ports = Object.entries(data.common_ports)
      .map(([port, name]) => `<div class="port-card"><span class="port-number">${port}</span> — ${name}</div>`)
      .join('');
    const attacks = data.common_attacks.map(a => `<span class="tag">${a}</span>`).join(' ');
    const severity = Object.entries(data.severity_levels)
      .map(([level, desc]) => `<p><span class="severity-${level.toLowerCase()}">${level}</span> — ${desc}</p>`)
      .join('');
    resultEl.innerHTML = `
      <p class="section-title">Common Ports</p>
      <div class="port-grid">${ports}</div>
      <p class="section-title">Severity Levels</p>
      ${severity}
      <p class="section-title">Common Attacks</p>
      <p>${attacks}</p>
    `;
  } catch (e) {
    resultEl.innerHTML = '<p style="color:#ff7b72">Error connecting to backend. Is it running?</p>';
  }
}

function addShiftLog() {
  const input = document.getElementById('shiftInput');
  const note = input.value.trim();
  if (!note) return;
  const now = new Date().toLocaleTimeString();
  const entry = document.createElement('div');
  entry.className = 'shift-entry';
  entry.innerHTML = `<span>${note}</span><span class="shift-time">${now}</span>`;
  document.getElementById('shiftLogs').prepend(entry);
  input.value = '';
}