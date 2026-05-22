/* ════════════════════════════════════════════════════════
   NVD ANALYST AI — Gemini 2.5 Flash 
    Usamos el 2.5 por que Los OTROS MODELOS NO JALAN DAMN. 
   ════════════════════════════════════════════════════════ */

const GEMINI_API_KEY = ''; // ← Pega aquí tu API key de Gemini
// Puedes siempre obtenr una API key gratis en Google AI Studio, es muy Generoso el plan gartuito
// el unico punto en contra es: que en horas pico, se satura y no te deja usar la API, pero si tienes paciencia, puedes usarlo sin problemas

/* ── State ── */
let chatOpen   = false;
let chatBusy   = false;
let chatHistory = []; // [{role:'user'|'model', parts:[{text}]}]

/* ── DOM refs ── */
const fab         = document.getElementById('chat-fab');
const panel       = document.getElementById('chat-panel');
const closeBtn    = document.getElementById('chat-close');
const messagesEl  = document.getElementById('chat-messages');
const inputEl     = document.getElementById('chat-input');
const sendBtn     = document.getElementById('chat-send');
const errorEl     = document.getElementById('chat-error');
const quickEl     = document.getElementById('quick-prompts');
const fabBadge    = document.getElementById('fab-badge');

/* ── Toggle panel ── */
fab.addEventListener('click', () => toggleChat(true));
closeBtn.addEventListener('click', () => toggleChat(false));

function toggleChat(open) {
  chatOpen = open;
  panel.classList.toggle('open', open);
  if (open) {
    fabBadge.style.display = 'none';
    inputEl.focus();
    scrollToBottom();
  }
}

/* ── Quick prompts ── */
quickEl.querySelectorAll('.quick-chip').forEach(chip => {
  chip.addEventListener('click', () => {
    sendMessage(chip.dataset.prompt);
  });
});

/* ── Show quick prompts when data is loaded ── */
const origInitDashboard = window.initDashboard;
// Hook into initDashboard to show quick prompts
document.addEventListener('dashboardReady', () => {
  quickEl.style.display = 'flex';
  if (!chatOpen) {
    fabBadge.style.display = 'flex';
  }
});

/* ── Input auto-resize ── */
inputEl.addEventListener('input', () => {
  inputEl.style.height = 'auto';
  inputEl.style.height = Math.min(inputEl.scrollHeight, 120) + 'px';
});

/* ── Send on Enter (Shift+Enter = newline) ── */
inputEl.addEventListener('keydown', e => {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    if (!chatBusy) triggerSend();
  }
});
sendBtn.addEventListener('click', () => { if (!chatBusy) triggerSend(); });

function triggerSend() {
  const text = inputEl.value.trim();
  if (!text) return;
  inputEl.value = '';
  inputEl.style.height = 'auto';
  sendMessage(text);
}

/* ── Build context snapshot from current DATA ── */
function buildDataContext() {
  if (!window.DATA) return 'No hay datos cargados en el dashboard actualmente.';

  const d    = window.DATA;
  const s    = d.summary || {};
  const p    = d.probabilities || {};
  const meta = d.metadata || {};

  const topCWE     = (d.top_cwe || []).slice(0, 5).map(c => `${c.name}(${c.count})`).join(', ');
  const topVendors = (d.top_vendors || []).slice(0, 5).map(v => `${v.name}(${v.count})`).join(', ');
  const sevCounts  = JSON.stringify(s.severity_counts || {});
  const dist       = d.distributions || {};
  const av = dist.attack_vector
    ? Object.entries(dist.attack_vector).map(([k,v]) => `${k}:${v.pct?.toFixed(1)}%`).join(', ')
    : 'N/A';

  // Independencia
  const ind   = p.independence || {};
  const indep = ind.are_approximately_independent === true
    ? 'Aproximadamente independientes'
    : ind.are_approximately_independent === false
      ? 'DEPENDIENTES'
      : 'No calculado';

  // Bayes
  const bayes = p.bayes_sev_given_net || {};
  const bayesStr = Object.entries(bayes).map(([s, b]) =>
    `${s}: prior=${(b.prior*100).toFixed(1)}% likelihood=${(b.likelihood*100).toFixed(1)}% posterior=${(b.posterior*100).toFixed(1)}%`
  ).join(' | ');

  // Cuartiles
  const q  = p.score_quartiles || {};
  const qStr = `Q1=${q.Q1} Q2=${q.Q2}(mediana) Q3=${q.Q3} IQR=${q.IQR}`;

  // Combinatorio
  const combo   = p.combinatorial || {};
  const comboStr = combo.n_total
    ? `C(${combo.n_total},2)=${(combo.C_n_2||0).toLocaleString()} pares | P(par doble-CRIT)=${(combo.p_pair_both_critical*100).toFixed(4)}% | P(≥1 CRIT en muestra-3)=${(combo.p_at_least_1_crit_in_3*100).toFixed(1)}%`
    : 'No calculado';

  return `
=== DATOS DEL DASHBOARD NVD — ANÁLISIS PROBABILÍSTICO COMPLETO ===
Fuente: ${meta.source || 'NVD'}
Generado: ${meta.generated_at || 'N/A'}

RESUMEN:
- Total CVEs: ${s.total || 0}
- Con CVSS3: ${s.with_cvss3 || 0}
- Score promedio E[X]: ${s.score_mean?.toFixed(2) || p.expected_cvss?.toFixed(2) || 'N/A'}
- Desviación estándar σ: ${s.score_std?.toFixed(2) || p.score_std?.toFixed(2) || 'N/A'}
- Varianza Var[X]: ${p.score_variance?.toFixed(3) || 'N/A'}
- Score mín/máx: ${s.score_min} / ${s.score_max}
- Conteo por severidad: ${sevCounts}

① AXIOMAS DE PROBABILIDAD:
- ΣP(severidades) = ${p.axiom2_sum || 'N/A'} (debe ser ≈1.0)
- P(CRITICAL ∪ HIGH) = ${p.p_crit_or_high ? (p.p_crit_or_high*100).toFixed(1)+'%' : 'N/A'} [Axioma Aditividad]

② INDEPENDENCIA DE EVENTOS (A=AV:Network, B=AC:Low):
- P(A) = ${((ind.p_A||p.p_network_exploitable||0)*100).toFixed(1)}%
- P(B) = ${((ind.p_B||p.p_low_complexity||0)*100).toFixed(1)}%
- P(A∩B) observado = ${ind.p_A_and_B_observed ? (ind.p_A_and_B_observed*100).toFixed(1)+'%' : 'N/A'}
- P(A)·P(B) teórico = ${ind.p_A_and_B_independent ? (ind.p_A_and_B_independent*100).toFixed(1)+'%' : 'N/A'}
- Veredicto: ${indep}

③ PROBABILIDADES MARGINALES Y CONDICIONALES:
- P(Red explotable): ${((p.p_network_exploitable || 0) * 100).toFixed(1)}%
- P(Baja complejidad): ${((p.p_low_complexity || 0) * 100).toFixed(1)}%
- P(Impacto CIA alto): ${((p.p_high_cia_impact || 0) * 100).toFixed(1)}%

④ TEOREMA DE BAYES — P(Severidad | AV:Network):
${bayesStr || 'No calculado'}

⑤ VARIABLES ALEATORIAS — Cuartiles/Percentiles:
${qStr}
- p10=${p.score_percentiles?.p10} p90=${p.score_percentiles?.p90} p99=${p.score_percentiles?.p99}

⑥ ANÁLISIS COMBINATORIO:
${comboStr}

VECTORES DE ATAQUE: ${av}
TOP CWEs: ${topCWE}
TOP VENDORS: ${topVendors}
===================================================================`.trim();
}

/* ── Build system prompt ── */
function buildSystemPrompt() {
  return `Eres un experto en ciberseguridad y probabilidad estadística, especializado en análisis de vulnerabilidades CVE y métricas CVSS v3. Respondes en español de manera clara, concisa y técnicamente precisa.

Tu rol:
- Analizar datos de vulnerabilidades CVE y métricas CVSS v3 con rigor probabilístico
- Explicar e interpretar los conceptos matemáticos aplicados: axiomas de probabilidad, independencia de eventos, probabilidad condicional, Teorema de Bayes, variables aleatorias (E[X], Var[X], cuartiles, percentiles, deciles), y análisis combinatorio C(n,r)
- Interpretar distribuciones hipergeométricas aplicadas a muestras de CVEs
- Dar recomendaciones de mitigación basadas en los datos y probabilidades calculadas
- Responder preguntas sobre CWEs, vectores de ataque, vendors afectados, independencia de eventos y análisis bayesiano

Cuando tengas datos del dashboard, úsalos para dar respuestas contextuales con los valores exactos. Sé directo y evita respuestas genéricas. Usa el formato markdown básico (negritas, listas). Respuestas concisas: máximo 3-4 párrafos salvo que se pida más detalle.

${buildDataContext()}`;
}

/* ── Append message bubble ── */
function appendMessage(role, text) {
  const div = document.createElement('div');
  div.className = `chat-msg ${role}`;

  const bubble = document.createElement('div');
  bubble.className = 'chat-bubble';
  // Basic markdown: **bold**, *italic*, bullet lists
  bubble.innerHTML = formatMd(text);

  const meta = document.createElement('span');
  meta.className = 'chat-msg-meta';
  meta.textContent = role === 'user' ? 'Tú' : 'NVD Analyst AI';

  div.appendChild(bubble);
  div.appendChild(meta);
  messagesEl.appendChild(div);
  scrollToBottom();
  return div;
}

/* ── Lightweight markdown renderer ── */
function formatMd(text) {
  return text
    .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
    .replace(/\*\*(.+?)\*\*/g,'<strong>$1</strong>')
    .replace(/\*(.+?)\*/g,'<em>$1</em>')
    .replace(/`(.+?)`/g,'<code style="font-family:var(--font-mono);font-size:12px;background:var(--cds-layer-03);padding:1px 4px">$1</code>')
    .replace(/^[-•]\s(.+)$/gm,'<li>$1</li>')
    .replace(/(<li>.*<\/li>)/s, '<ul style="margin:.4em 0 .4em 1.2em;display:flex;flex-direction:column;gap:2px">$1</ul>')
    .replace(/\n/g,'<br>');
}

/* ── Typing indicator ── */
function showTyping() {
  const div = document.createElement('div');
  div.className = 'chat-typing';
  div.id = 'chat-typing';
  div.innerHTML = `
    <div class="typing-bubble">
      <div class="typing-dot"></div>
      <div class="typing-dot"></div>
      <div class="typing-dot"></div>
    </div>`;
  messagesEl.appendChild(div);
  scrollToBottom();
}
function hideTyping() {
  document.getElementById('chat-typing')?.remove();
}

/* ── Scroll to bottom ── */
function scrollToBottom() {
  setTimeout(() => { messagesEl.scrollTop = messagesEl.scrollHeight; }, 30);
}

/* ── Show / hide error ── */
function showError(msg) {
  errorEl.textContent = msg;
  errorEl.classList.add('visible');
}
function hideError() {
  errorEl.classList.remove('visible');
}

/* ── Core: send message to Gemini ── */
async function sendMessage(userText) {
  if (chatBusy || !userText.trim()) return;
  hideError();

  // Add to history & DOM
  chatHistory.push({ role: 'user', parts: [{ text: userText }] });
  appendMessage('user', userText);

  chatBusy = true;
  sendBtn.disabled = true;
  showTyping();

  try {
    const systemPrompt = buildSystemPrompt();

    // Build contents array: system instruction + conversation history
    const contents = [
      { role: 'user', parts: [{ text: systemPrompt + '\n\n(Instrucción del sistema — responde al usuario a continuación)' }] },
      { role: 'model', parts: [{ text: 'Entendido. Estoy listo para analizar los datos de vulnerabilidades y responder tus preguntas.' }] },
      ...chatHistory
    ];

    const res = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${GEMINI_API_KEY}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents,
          generationConfig: {
            temperature: 0.7,
            maxOutputTokens: 800,
            topP: 0.9
          },
          safetySettings: [
            { category: 'HARM_CATEGORY_HARASSMENT',        threshold: 'BLOCK_ONLY_HIGH' },
            { category: 'HARM_CATEGORY_HATE_SPEECH',       threshold: 'BLOCK_ONLY_HIGH' },
            { category: 'HARM_CATEGORY_DANGEROUS_CONTENT', threshold: 'BLOCK_ONLY_HIGH' }
          ]
        })
      }
    );

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      const msg = err?.error?.message || `HTTP ${res.status}`;
      throw new Error(msg);
    }

    const data = await res.json();
    const reply = data?.candidates?.[0]?.content?.parts?.[0]?.text;

    if (!reply) throw new Error('Respuesta vacía del modelo');

    chatHistory.push({ role: 'model', parts: [{ text: reply }] });
    hideTyping();
    appendMessage('ai', reply);

    // Notify if panel closed
    if (!chatOpen) {
      fabBadge.style.display = 'flex';
    }

  } catch (err) {
    hideTyping();
    let errMsg = err.message || 'Error desconocido';
    if (errMsg.includes('API_KEY') || errMsg.includes('400')) {
      errMsg = 'API key inválida. Revisa GEMINI_API_KEY en el código.';
    } else if (errMsg.includes('quota') || errMsg.includes('429')) {
      errMsg = 'Cuota agotada. Espera un momento e intenta de nuevo.';
    } else if (errMsg.includes('fetch') || errMsg.includes('network')) {
      errMsg = 'Error de red. Verifica tu conexión.';
    }
    showError('⚠ ' + errMsg);
    // Remove last user message from history on error
    chatHistory.pop();
  } finally {
    chatBusy = false;
    sendBtn.disabled = false;
    inputEl.focus();
  }
}

/* ── Hook into initDashboard to surface quick prompts ── */
(function patchInitDashboard() {
  const _orig = window.initDashboard;
  if (typeof _orig === 'function') {
    window.initDashboard = function(data) {
      _orig(data);
      quickEl.style.display = 'flex';
      if (!chatOpen) fabBadge.style.display = 'flex';
    };
  } else {
    // initDashboard defined later in the script; observe DATA
    Object.defineProperty(window, 'initDashboard', {
      configurable: true,
      set(fn) {
        Object.defineProperty(window, 'initDashboard', { value: fn, writable: true, configurable: true });
      }
    });
  }
  // Also watch DATA directly
  const dataObserver = setInterval(() => {
    if (window.DATA) {
      quickEl.style.display = 'flex';
      if (!chatOpen) fabBadge.style.display = 'flex';
      clearInterval(dataObserver);
    }
  }, 500);
})();
