# NVD Dashboard — Análisis Probabilístico de Vulnerabilidades

**CUGDL · Lic. Ciberseguridad · Segundo semestre**  
**Probabilidad y Estadística — Dr. Edgar Cossio · Proyecto 1 · Equipo 4**

| Integrante | Rol | GitHub |
|---|---|---|
| Arturo Sandoval Alvarez | Fullstack dev, Team leader | @Studentbuisnessman |
| Johan Arellano Gallardo | Data Analyst & Backend | @Arellano864 |
| Jose Angel Mendez Serrano | Security & AI Integration | @Hardconimus |

---

## Tabla de contenidos

1. [Descripción general](#1-descripción-general)
2. [Estructura de archivos](#2-estructura-de-archivos)
3. [Cómo ejecutar el proyecto](#3-cómo-ejecutar-el-proyecto)
4. [nvd_fetcher.py — Extracción y procesamiento de datos](#4-nvd_fetcherpy--extracción-y-procesamiento-de-datos)
5. [Fórmulas matemáticas y su equivalente en código](#5-fórmulas-matemáticas-y-su-equivalente-en-código)
6. [dashboard.js — Lógica del dashboard y visualizaciones](#6-dashboardjs--lógica-del-dashboard-y-visualizaciones)
7. [dashboard.html — Estructura HTML](#7-dashboardhtml--estructura-html)
8. [chatbot.js — Asistente IA (Gemini 2.5 Flash)](#8-chatbotjs--asistente-ia-gemini-25-flash)
9. [sidebar.js — Panel lateral de navegación](#9-sidebarjs--panel-lateral-de-navegación)
10. [Variables globales y estado](#10-variables-globales-y-estado)
11. [Stack tecnológico](#11-stack-tecnológico)
12. [Jerarquía z-index](#12-jerarquía-z-index)

---

## 1. Descripción general

El proyecto descarga vulnerabilidades CVE de la **National Vulnerability Database (NVD)** de NIST mediante su API REST v2.0, las procesa con análisis probabilístico completo en Python, y exporta un archivo `nvd_data.json` que el dashboard HTML consume para visualizar los resultados.

**Flujo general:**

```
nvd_fetcher.py  →  nvd_data.json  →  dashboard.html (dashboard.js + chatbot.js)
  (Python)           (JSON)              (Navegador)
```

---

## 2. Estructura de archivos

```
ANALISIS-NVD-PYE/
├── README.md                          ← Este archivo
├── SESSION_CONTEXT.md                 ← Notas de sesiones de desarrollo
└── Analisis-NVD-PYE/
    ├── nvd_fetcher.py                 ← Script Python: descarga NVD + cálculos probabilísticos
    ├── dashboard.html       (~683 líneas) ← Estructura HTML del dashboard
    ├── dashboard.css       (~1282 líneas) ← Estilos IBM Carbon g100
    ├── dashboard.js        (~1260 líneas) ← Lógica principal + Chart.js
    ├── chatbot.js           (~356 líneas) ← Integración Gemini 2.5 Flash
    ├── sidebar.js            (~47 líneas) ← Lógica del sidebar colapsable
    └── nvd_data.json                  ← Generado por nvd_fetcher.py (no en repo)
```

> `nvd_data.json` es generado localmente y **no se versiona** en el repositorio.

---

## 3. Cómo ejecutar el proyecto

### Paso 1 — Generar los datos

```bash
# Uso básico (últimos 120 días, hasta 20,000 CVEs)
python nvd_fetcher.py

# Ejemplos de "Flags" disponibles para personalizar la muestra.
python nvd_fetcher.py --days 90              # Últimos 90 días
python nvd_fetcher.py --keyword "apache"     # Filtrar por keyword
python nvd_fetcher.py --severity CRITICAL    # Solo severidad CRITICAL
python nvd_fetcher.py --max 10000            # Máximo de CVEs a descargar
python nvd_fetcher.py --api-key TU_KEY       # API key de NVD (ya integrada en el código)
python nvd_fetcher.py --output mi_output.json
```

El script genera `nvd_data.json` en el directorio donde se ejecuta.

### Paso 2 — Levantar el dashboard  de una con python (Para no arrastrarlo)

```bash
# Desde la carpeta Analisis-NVD-PYE/
python -m http.server 8000
# → Abrir http://localhost:8000/dashboard.html
```

El modo **Demo** genera datos sintéticos sin necesidad de JSON. SOLO PARA EL EQUIPO DE PRUEBAS, SERA ELIMINADO EN LA VERSION FINAL

### Límites de la API NVD

| Restricción | Valor |
|---|---|
| `resultsPerPage` máximo | 2,000 CVEs | por pagina
| Rango de fechas máximo (`pubStartDate`→`pubEndDate`) | **120 días** |
| Rate limit sin API key | 5 requests / 30 s |
| Rate limit con API key | 50 requests / 30 s |
| Límite total de CVEs paginados | **Sin límite** (paginación libre) |

El `--max 20000` del código es un tope **artificial de seguridad**, no un límite de la API.

---

## 4. nvd_fetcher.py — Extracción y procesamiento de datos

### Variables de configuración (módulo)

| Variable | Valor | Descripción |
|---|---|---|
| `BASE_URL` | `https://services.nvd.nist.gov/rest/json/cves/2.0` | Endpoint NVD API v2.0 |
| `PAGE_SIZE` | `2000` | CVEs por página (máximo permitido por la API) |
| `RATE_LIMIT` | `6` | Segundos entre requests sin API key |
| `OUTPUT_FILE` | `nvd_data.json` | Nombre del archivo de salida por defecto |

### Argumentos CLI (`parse_args`)

| Argumento | Default | Descripción |
|---|---|---|
| `--days` | `120` | Días hacia atrás desde hoy para el rango de fechas |
| `--keyword` | `None` | Filtro de búsqueda libre en descripciones |
| `--severity` | `None` | Filtro: `LOW`, `MEDIUM`, `HIGH` o `CRITICAL` |
| `--max` | `20000` | Tope artificial de CVEs a descargar |
| `--api-key` | `14a5fe4d-...` | API key de NVD (integrada en el código) |
| `--output` | `nvd_data.json` | Ruta del archivo JSON de salida |

### Clase `NVDClient`

Maneja la comunicación con la API.

**Constructor `__init__(api_key)`**
- Sin key: `delay = 6s` entre requests
- Con key: `delay = 0.6s` entre requests

**Método `_get(params)`**
- Hace `GET` al endpoint con reintentos (máx. 3 intentos)
- Maneja errores HTTP 403 y errores de red
- Back-off: `delay × número_de_intento`

**Método `fetch_cves(start_date, end_date, keyword, severity, max_records)`**

Paginación automática con `startIndex`:
```python
params = {"resultsPerPage": 2000, "startIndex": 0}
# Loop hasta:
#   len(all_cves) >= min(totalResults, max_records)
params["startIndex"] += PAGE_SIZE  # → 0, 2000, 4000, ...
```

Parámetros enviados a la API:
- `pubStartDate` / `pubEndDate` → formato `YYYY-MM-DDTHH:MM:SS.000Z`
- `keywordSearch` + `keywordExactMatch: false`
- `cvssV3Severity` → severidad filtrada

### Clase `CVEProcessor`

Pipeline completo de transformación y análisis.

**Método `process(raw_cves)`**

Orquesta todo el pipeline. Retorna un dict con estas claves:

```python
{
  "metadata":      {...},   # fuente, fecha de generación, total CVEs
  "records":       [...],   # CVEs individuales parseados
  "summary":       {...},   # métricas globales (media, mediana, std, conteos)
  "distributions": {...},   # distribuciones de frecuencia por dimensión
  "time_series":   {...},   # conteos mensuales por severidad
  "probabilities": {...},   # todas las probabilidades calculadas
  "top_cwe":       [...],   # top 15 CWEs más frecuentes
  "top_vendors":   [...],   # top 15 vendors más afectados
}
```

**Método `_parse_cve(vulnerability)`**

Extrae de cada entrada cruda los campos:

| Campo | Fuente en JSON de NVD |
|---|---|
| `id` | `cve.id` |
| `published` | `cve.published` (ISO 8601) |
| `month` | `published[:7]` → `"YYYY-MM"` |
| `year` | `cve.id.split("-")[1]` |
| `severity` | `cvssMetricV31[0].cvssData.baseSeverity` |
| `cvss3_score` | `cvssMetricV31[0].cvssData.baseScore` |
| `attack_vector` | `cvssMetricV31[0].cvssData.attackVector` |
| `attack_complexity` | `cvssMetricV31[0].cvssData.attackComplexity` |
| `privileges_required` | `cvssMetricV31[0].cvssData.privilegesRequired` |
| `cwe_ids` | `cve.weaknesses[].description[].value` |
| `vendors` | `cve.configurations[].nodes[].cpeMatch[].criteria` parte 4 |
| `status` | `cve.vulnStatus` |

> CVEs con `status == "Rejected"` son filtrados y descartados automáticamente.

**Método `_time_series(records)`**

Agrupa conteos por mes (`"YYYY-MM"`) y severidad:
```python
monthly[mes]["total"] += 1
monthly[mes][severidad] += 1
return dict(sorted(monthly.items()))  # ordenado cronológicamente
```

---

## 5. Fórmulas matemáticas y su equivalente en código

### ① Axiomas de Probabilidad

**Axioma 1 — No negatividad:**
```
∀s ∈ Ω, P(s) ≥ 0
```
```python
p_severity = {k: round(v / total, 4) for k, v in sev_counts.items()}
# Todos los valores son conteos/total → siempre ≥ 0
```

**Axioma 2 — Normalización:**
```
Σ P(sᵢ) = 1
```
```python
axiom2_sum = round(sum(p_severity.values()), 4)  # debe ser ≈ 1.0
```

**Axioma 3 — Aditividad (eventos mutuamente excluyentes):**
```
P(CRITICAL ∪ HIGH) = P(CRITICAL) + P(HIGH)
```
```python
p_crit_or_high = round(
    p_severity.get("CRITICAL", 0) + p_severity.get("HIGH", 0), 4
)
```

---

### ② Independencia de Eventos

Eventos: **A** = {AV:NETWORK}, **B** = {AC:LOW}

**Condición de independencia:**
```
P(A ∩ B) = P(A) · P(B)
```

```python
# P(A) — probabilidad marginal de AV:NETWORK
net_count = sum(1 for r in records if r["attack_vector"] == "NETWORK")
p_network = round(net_count / total, 4)

# P(B) — probabilidad marginal de AC:LOW
low_complex = sum(1 for r in records if r["attack_complexity"] == "LOW")
p_low_complex = round(low_complex / total, 4)

# P(A ∩ B) — observado en los datos
net_and_low = sum(
    1 for r in records
    if r["attack_vector"] == "NETWORK" and r["attack_complexity"] == "LOW"
)
p_net_and_low_observed = round(net_and_low / total, 4)

# P(A) · P(B) — teórico si fueran independientes
p_net_and_low_independent = round(p_network * p_low_complex, 4)

# |diferencia| — umbral < 0.02 → aproximadamente independientes
independence_diff = round(abs(p_net_and_low_observed - p_net_and_low_independent), 4)
are_approximately_independent = independence_diff < 0.02
```

---

### ③ Probabilidad Condicional

```
P(AV | Severidad) = P(AV ∩ Severidad) / P(Severidad)
```

```python
# joint_av_sev[severidad][vector] = conteo conjunto
joint_av_sev = defaultdict(lambda: defaultdict(int))
for r in records:
    joint_av_sev[r["severity"]][r["attack_vector"]] += 1

p_av_given_sev = {}
for sev, av_counts in joint_av_sev.items():
    sev_total = sum(av_counts.values()) or 1
    p_av_given_sev[sev] = {
        av: round(cnt / sev_total, 4) for av, cnt in av_counts.items()
    }
# → P(AV=NETWORK | CRITICAL) = conteo(NETWORK∩CRITICAL) / conteo(CRITICAL)
```

---

### ④ Teorema de Bayes

```
P(S | AV:NETWORK) = P(AV:NETWORK | S) · P(S) / P(AV:NETWORK)
       posterior  =    likelihood    · prior  /    evidencia
```

```python
for sev_key in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
    p_s = p_severity.get(sev_key, 0)                        # prior P(S)
    net_in_sev = joint_av_sev.get(sev_key, {}).get("NETWORK", 0)
    sev_total_cnt = sev_counts.get(sev_key, 1) or 1
    p_net_given_s = round(net_in_sev / sev_total_cnt, 4)    # likelihood P(AV:N|S)
    posterior = round((p_net_given_s * p_s) / p_network, 4) # posterior P(S|AV:N)
```

---

### ⑤ Variables Aleatorias — Score CVSS3 como variable X

**Valor esperado:**
```
E[X] = (1/n) · Σ xᵢ
```
```python
score_mean = sum(scores) / len(scores)
```

**Varianza:**
```
Var[X] = (1/n) · Σ (xᵢ − E[X])²
```
```python
score_var = sum((x - score_mean) ** 2 for x in scores) / n_scores
```

**Desviación estándar:**
```
σ = √Var[X]
```
```python
score_std = round(score_var ** 0.5, 4)
```

**Percentiles / Cuartiles / Deciles** (función cuantil inversa F⁻¹(p)):
```python
scores = sorted(scores)  # orden ascendente

# Percentil p%:
idx = int(n_scores * p_val / 100)
percentile = scores[min(idx, n_scores - 1)]

# Q1 = p25, Q2 = p50, Q3 = p75
# IQR = Q3 - Q1
quartiles = {"Q1": p25, "Q2": p50, "Q3": p75, "IQR": round(p75 - p25, 2)}
```

**Probabilidades de impacto marginal:**
```
P(CIA alto) = P(C=HIGH ∩ I=HIGH ∩ A=HIGH)
```
```python
high_cia = sum(
    1 for r in records
    if r["confidentiality"] == "HIGH"
    and r["integrity"] == "HIGH"
    and r["availability"] == "HIGH"
)
p_high_cia = round(high_cia / total, 4)
```

---

### ⑥ Análisis Combinatorio

**Combinaciones sin repetición:**
```
C(n, r) = n! / [r! · (n−r)!]
```

**C(n, 2) — pares posibles:**
```python
c_total_2 = total * (total - 1) // 2
```

**P(seleccionar un par ambos CRITICAL):**
```
P(par doble-CRITICAL) = C(n_crit, 2) / C(n_total, 2)
```
```python
c_crit_2 = n_crit * (n_crit - 1) // 2
p_pair_both_crit = round(c_crit_2 / c_total_2, 6)
```

**Distribución Hipergeométrica — P(≥1 CRITICAL en muestra de 3):**
```
P(≥1 crit en 3) = 1 − P(0 críticos en 3)
P(0 crit en 3)  = C(n − n_crit, 3) / C(n, 3)
```
```python
n_non_crit   = total - n_crit
c_non_crit_3 = (n_non_crit * (n_non_crit-1) * (n_non_crit-2)) // 6
c_total_3    = (total * (total-1) * (total-2)) // 6
p_no_crit_3  = round(c_non_crit_3 / c_total_3, 6)
p_at_least_1_crit_3 = round(1 - p_no_crit_3, 6)
```

---

## 6. dashboard.js — Lógica del dashboard y visualizaciones

### Variables y constantes globales

```javascript
const SEV_COLOR = {                     // Paleta Carbon por severidad
  CRITICAL: '#da1e28', HIGH: '#ff832b',
  MEDIUM: '#f1c21b',  LOW: '#42be65',
  NONE: '#525252',    UNKNOWN: '#6f6f6f'
};
const DV = ['#6929c4', '#1192e8', ...]; // 14 colores diversificados (DataViz Carbon)
let DATA  = null;                        // JSON cargado actualmente
let CHARTS = {};                         // Instancias Chart.js activas
```

> `window.DATA = data` se asigna dentro de `initDashboard()` para exponer los datos a `chatbot.js` (que vive en otro script y no comparte el scope `let`).

### Carga de datos

**3 métodos de entrada, todos terminan en `initDashboard(json)`:**

| Método | Código |
|---|---|
| Selector de archivo | `document.getElementById('json-file-input').addEventListener('change', ...)` |
| Drag & drop | `document.body.addEventListener('drop', ...)` |
| Auto-fetch local | `fetch('./nvd_data.json')` en IIFE asíncrona al cargar la página |

### Flujo de `initDashboard(data)`

```
initDashboard(data)
  ├── showLoading('Renderizando dashboard...')
  ├── DATA = data; window.DATA = data
  ├── Destruye instancias Chart.js previas: CHARTS.forEach(c => c.destroy())
  └── setTimeout(60ms) → renderiza todo en orden:
       ├── renderPageHeader()       — metadatos (fecha generación, total CVSS3)
       ├── renderStatTiles()        — 4 tiles: total CVEs, score promedio, críticos, altos
       ├── populateVendorSelect()   — carga vendors en <select> calculadora
       ├── renderDonut()            — gráfica donut distribución severidad
       ├── renderAxiomVerification()— verificación axiomas 1-3
       ├── renderHistogram()        — histograma CVSS3 (10 bins)
       ├── renderTimeSeries()       — líneas por severidad a lo largo del tiempo
       ├── renderSmallCharts()      — barras horizontales: AV, AC, PR
       ├── renderIndependence()     — panel de independencia de eventos
       ├── renderProbabilities()    — 4 tarjetas de probabilidades marginales
       ├── renderMatrix()           — tabla P(AV|Severidad)
       ├── renderBayes()            — 4 tarjetas Bayes por severidad
       ├── renderPercentiles()      — barras de percentiles/cuartiles/deciles
       ├── renderCombinatorial()    — análisis combinatorio
       ├── renderCWETable()         — tabla top 12 CWEs
       ├── renderVendorChart()      — barras horizontales top 12 vendors
       └── renderInterpretation()   — 6 tarjetas de conclusiones
```

### Funciones de renderizado

#### `renderTimeSeries()` — Gráfica de tendencia mensual

Lee `DATA.time_series` (dict `{"YYYY-MM": {CRITICAL, HIGH, MEDIUM, LOW, total}}`).

```javascript
const months = Object.keys(ts).sort();  // orden cronológico
const datasets = ['CRITICAL','HIGH','MEDIUM','LOW'].map(sev => ({
  label: sev,
  data: months.map(m => ts[m][sev] || 0),
  borderColor: SEV_COLOR[sev],
  pointRadius: months.length > 30 ? 0 : 2,  // sin puntos si hay muchos meses
  fill: false, tension: 0.3
}));
// Chart.js tipo 'line', interaction: {mode:'index'} → tooltip vertical compartido
```

#### `renderDonut()` — Distribución por severidad

Tipo `doughnut` con `cutout: '72%'`. Leyenda personalizada en `#sev-legend` con conteo y porcentaje.

#### `renderHistogram()` — Scores CVSS3

10 bins de 0–10. Colores graduales verde→amarillo→rojo. Cada CVE se ubica en `bin = Math.min(Math.floor(score), 9)`.

#### `renderHBar(id, distObj, colorMap)` — Barras horizontales

Reutilizada por `renderSmallCharts()` para AV, AC y PR. `indexAxis: 'y'` en Chart.js para barras horizontales.

#### `renderMatrix()` — P(AV | Severidad)

Construye `<table>` dinámicamente. Cada celda tiene un `<div class="heat-bg">` con opacidad proporcional al valor como fondo de calor visual:
```javascript
const opacity = val * 0.8;  // 0 = transparente, 1 = máximo azul
```

#### `renderBayes()` — Teorema de Bayes

Genera 4 tarjetas (CRITICAL, HIGH, MEDIUM, LOW) con prior, likelihood y posterior calculados del JSON o recomputados si faltan:
```javascript
posterior = (likelih * prior / pNet).toFixed(4)
```

#### `renderPercentiles()` — Cuartiles, percentiles, deciles

Barras de progreso donde `width = val / 10 * 100%` (normaliza 0–10 a 0–100%).

#### `renderCombinatorial()` — C(n,r)

Muestra C(n,2), C(n_crit,2), C(n_crit_high,2) y la probabilidad hipergeométrica. Si los campos no están en el JSON, los recomputa en el cliente con la misma fórmula.

#### `runCalculator()` — Calculadora de riesgo personal

Combina datos del dataset cargado con las selecciones del usuario (vendor, AV, PR, patch):

```javascript
// 1. P(vendor) = vendorCount / total  (o 0.02 si no está en dataset)
// 2. P(AV)     = dist.attack_vector[av].pct / 100
// 3. P(PR)     = dist.privileges_required[pr].pct / 100
// 4. P(CRIT|AV:N) = bayes posterior (o ajustado si AV ≠ NETWORK)
// 5. patchFactor  = {no:1.0, partial:0.60, yes:0.20}
// 6. P(AV∩PR)  = P(AV)·P(PR)  si independientes; ajustado por ratio si dependientes
// 7. rawRisk   = P(vendor) × P(AV∩PR) × P(CRIT|AV) × patchFactor
// 8. riskScore = min(100, ln(rawRisk×5000) / ln(6) × 100)  ← escala logarítmica 0–100
```

#### `loadDemoData()` — Modo demo

Genera un dataset sintético con `generateDemoRecords(4823)` (distribuciones aleatorias con seed fija) y `generateDemoTimeSeries(14)` (14 meses de datos simulados). Usa las mismas funciones de renderizado que los datos reales.

### Funciones utilitarias

```javascript
setText(id, val)          // document.getElementById(id).textContent = val
setPct(id, ratio)         // el.style.width = ratio*100 + '%'
pct(a, b)                 // (a/b*100).toFixed(1)
fmtPct(ratio)             // (ratio*100).toFixed(1) + '%'
```

---

## 7. dashboard.html — Estructura HTML

### Layout general

```
<header class="nvd-header">          ← Barra superior fija
  [sidebar-toggle] [logo IBM] [NVD Dashboard] [Análisis...]
  [file-status] [input file] [Demo] [Cargar]

<div class="nvd-main">
  <div id="empty-state">             ← Pantalla inicial (se oculta al cargar datos)
    [drop-icon] [instrucciones] [code-block] [drop-zone] [Ver demo]

  <div id="dashboard">               ← Dashboard principal (oculto hasta cargar)
    [page-header]                    ← Eyebrow + título + metadatos
    [stat-row]                       ← 4 tiles: Total / Score / CRITICAL / HIGH
    [#vuln-calc-tile]                ← Calculadora de riesgo (full-width)
    [.grid-2-1]                      ← Donut severidad + Histograma CVSS3
    [.tile.full-row]                 ← Time series mensual
    [.grid-3]                        ← AV + AC + PR (barras horizontales)
    [.tile.full-row]                 ← Independencia de eventos
    [.prob-row]                      ← 4 tarjetas probabilidades marginales
    [.tile.full-row]                 ← Matriz condicional P(AV|Severidad)
    [.tile.full-row]                 ← Bayes — 4 tarjetas
    [.tile.full-row]                 ← Percentiles / Cuartiles / Deciles
    [.tile.full-row]                 ← Análisis combinatorio
    [.grid-2]                        ← Top CWEs + Top Vendors
    [.tile.full-row]                 ← Interpretación de resultados

<footer class="nvd-footer">          ← Footer con fuente y fecha (solo cuando hay datos)

<!-- Scripts cargados al final del body -->
<script src="dashboard.js"></script>
<script src="chatbot.js"></script>
<script src="sidebar.js"></script>
```

### Secciones del dashboard

| ID / selector | Función JS | Descripción |
|---|---|---|
| `#st-total`, `#st-score`, `#st-crit`, `#st-high` | `renderStatTiles()` | Tiles de métricas clave |
| `#vuln-calc-tile` | `runCalculator()` | Calculadora de riesgo interactiva |
| `#chart-donut` | `renderDonut()` | Donut severidad |
| `#axiom-verify` | `renderAxiomVerification()` | Verificación axiomas |
| `#chart-histogram` | `renderHistogram()` | Histograma CVSS3 |
| `#chart-timeseries` | `renderTimeSeries()` | Líneas temporales |
| `#chart-av`, `#chart-ac`, `#chart-pr` | `renderSmallCharts()` | AV / AC / PR |
| `#independence-display` | `renderIndependence()` | Test de independencia |
| `#matrix-table` | `renderMatrix()` | Matriz condicional |
| `#bayes-display` | `renderBayes()` | Tarjetas Bayes |
| `#pct-list` | `renderPercentiles()` | Percentiles y cuartiles |
| `#combo-display` | `renderCombinatorial()` | Combinatorio |
| `#cwe-body` | `renderCWETable()` | Tabla CWEs |
| `#chart-vendors` | `renderVendorChart()` | Barras vendors |
| `#interp-display` | `renderInterpretation()` | Interpretación |

### Chatbot (en HTML)

```html
<button id="chat-fab">              ← FAB flotante (esquina inferior derecha)
<div id="chat-panel">               ← Panel del chat
  <div class="chat-header">         ← "Analista IA-NVD · Gemini 2.5 Flash"
  <div id="chat-messages">          ← Historial de mensajes
  <div id="quick-prompts">          ← 4 chips de prompts rápidos
  <div id="chat-error">             ← Mensaje de error visible
  <div class="chat-input-area">     ← <textarea> + botón enviar
```

### Sidebar (en HTML)

```html
<div id="sidebar-overlay">          ← Fondo oscuro clickeable
<nav id="sidebar">
  <div class="sidebar-header">      ← Logo + botón X
  <div class="sidebar-tabs-bar">    ← Tabs: "Secciones" / "Créditos"
  <div id="sidebar-nav-panel">      ← 13 links de navegación agrupados
  <div id="sidebar-credits-panel">  ← 3 tarjetas de desarrolladores
```

---

## 8. chatbot.js — Asistente IA (Gemini 2.5 Flash)

### Estado y constantes

```javascript
const GEMINI_API_KEY = 'AQ.Ab8RN6...';  // API key de Google Gemini
let chatOpen    = false;                  // Panel abierto o cerrado
let chatBusy    = false;                  // Request en curso (bloquea envíos)
let chatHistory = [];                     // [{role:'user'|'model', parts:[{text}]}]
```

### Flujo de envío de mensaje — `sendMessage(userText)`

```
triggerSend()
  → inputEl.value.trim()  ← texto del usuario
  → sendMessage(text)
       ├── chatHistory.push({role:'user', parts:[{text}]})
       ├── appendMessage('user', text)     ← burbuja en el DOM
       ├── showTyping()                    ← tres puntos animados
       ├── buildSystemPrompt()             ← system prompt + snapshot de datos
       │     └── buildDataContext()        ← serializa window.DATA a texto
       ├── fetch Gemini API
       │   contents = [
       │     {role:'user',  parts:[{text: systemPrompt}]},
       │     {role:'model', parts:[{text: 'Entendido...'}]},
       │     ...chatHistory
       │   ]
       ├── chatHistory.push({role:'model', parts:[{text: reply}]})
       └── appendMessage('ai', reply)      ← burbuja con formato markdown
```

### `buildDataContext()` — Snapshot del dashboard

Serializa `window.DATA` a texto plano estructurado. Si no hay datos cargados, retorna `'No hay datos cargados en el dashboard actualmente.'`

Incluye:
- Metadata (fuente, fecha)
- Resumen (total, score medio, σ, varianza)
- Conteo por severidad
- ① Axiomas: ΣP, P(CRIT∪HIGH)
- ② Independencia: P(A), P(B), P(A∩B), teórico, veredicto
- ③ Marginales: P(red), P(baja complejidad), P(CIA alto)
- ④ Bayes: prior/likelihood/posterior por severidad
- ⑤ Cuartiles y percentiles
- ⑥ Combinatorio: C(n,2), P(par doble-CRIT), P(≥1 CRIT en 3)
- Vectores de ataque, top CWEs, top vendors

### `buildSystemPrompt()`

Construye el prompt del sistema con rol, instrucciones y el contexto de datos:
```javascript
`Eres un experto en ciberseguridad y probabilidad estadística...
${buildDataContext()}`
```

El prompt de sistema se envía como primer turno `role:'user'` + respuesta ficticia `role:'model'` para simular instrucciones de sistema en la API de Gemini (que no tiene campo `system` separado en esta versión).

### `formatMd(text)` — Renderer markdown ligero

Convierte markdown básico a HTML:
- `**texto**` → `<strong>`
- `*texto*` → `<em>`
- `` `código` `` → `<code style="...">`
- `- item` / `• item` → `<li>` dentro de `<ul>`
- `\n` → `<br>`

### `patchInitDashboard` — IIFE de integración

Al cargar `chatbot.js`, envuelve `window.initDashboard` para que cuando se carguen datos, los chips de prompts rápidos aparezcan y el badge `!` del FAB se active. Como fallback, también usa `setInterval(500ms)` observando `window.DATA` directamente.

### Quick prompts predefinidos

| Chip | Prompt enviado |
|---|---|
| Bayes explicado | Pregunta sobre P(Severidad\|AV:Network) y cómo cambia el prior |
| Independencia de eventos | Interpretación del test AV:Network vs AC:Low |
| Variables aleatorias | Interpretación de Q1, Q2, Q3, IQR del CVSS3 |
| Resumen ejecutivo | Síntesis completa de los 6 análisis probabilísticos |

### Manejo de errores

| Condición | Mensaje al usuario |
|---|---|
| `API_KEY` / HTTP 400 | `API key inválida. Revisa GEMINI_API_KEY en el código.` |
| `quota` / HTTP 429 | `Cuota agotada. Espera un momento e intenta de nuevo.` |
| Error de red | `Error de red. Verifica tu conexión.` |

En caso de error, el último mensaje del usuario se elimina de `chatHistory` para evitar que un turno fallido corrompa el historial de conversación.

### Parámetros de generación (Gemini API)

```javascript
generationConfig: {
  temperature: 0.7,       // creatividad moderada
  maxOutputTokens: 800,   // respuestas concisas
  topP: 0.9
}
```

---

## 9. sidebar.js — Panel lateral de navegación

IIFE `(function initSidebar() { ... })()` — no contamina el scope global.

### Funciones internas

```javascript
function open()   // añade clase 'open' al <nav>, 'visible' al overlay, foco en botón X
function close()  // remueve las clases anteriores
```

### Eventos registrados

| Evento | Elemento | Acción |
|---|---|---|
| `click` | `#sidebar-toggle` (hamburger) | Alterna open/close |
| `click` | `#sidebar-close` (X) | Cierra |
| `click` | `#sidebar-overlay` | Cierra |
| `keydown` `Escape` | `document` | Cierra |
| `click` | `.sidebar-tab-btn` | Cambia tab activa (Secciones/Créditos) |
| `click` | `.sidebar-nav-item` | Cierra sidebar si `window.innerWidth < 1024px` |

### Cambio de tabs

```javascript
// Marca el botón clickeado como activo (aria-selected)
// Muestra el panel correspondiente (id: sidebar-${tab}-panel)
// Oculta los demás (clase 'hidden')
```

---

## 10. Variables globales y estado

### `dashboard.js`

| Variable | Tipo | Descripción |
|---|---|---|
| `DATA` | `Object \| null` | JSON cargado. Espejado en `window.DATA` para acceso cross-script |
| `CHARTS` | `Object` | Mapa `{id: Chart}` de instancias Chart.js activas |
| `SEV_COLOR` | `Object` | Colores Carbon por nivel de severidad |
| `DV` | `Array<string>` | 14 colores diversificados para gráficas de datos |

### `chatbot.js`

| Variable | Tipo | Descripción |
|---|---|---|
| `GEMINI_API_KEY` | `string` | API key de Google Gemini (hardcodeada) |
| `chatOpen` | `boolean` | Estado de visibilidad del panel |
| `chatBusy` | `boolean` | Bloqueo durante requests activos |
| `chatHistory` | `Array` | Historial de turnos `{role, parts}` para contexto multi-turno |

### Estructura del JSON `nvd_data.json`

```json
{
  "metadata": {
    "generated_at": "2026-05-09T...",
    "total_cves": 9823,
    "source": "National Vulnerability Database (NVD) API v2.0"
  },
  "records": [
    {
      "id": "CVE-2026-XXXX",
      "published": "2026-01-15T12:00:00.000",
      "month": "2026-01",
      "year": 2026,
      "severity": "HIGH",
      "cvss3_score": 8.1,
      "attack_vector": "NETWORK",
      "attack_complexity": "LOW",
      "privileges_required": "NONE",
      "cwe_ids": ["CWE-79"],
      "vendors": ["microsoft"],
      "status": "Analyzed"
    }
  ],
  "summary": {
    "total": 9823, "with_cvss3": 9700,
    "score_mean": 7.12, "score_median": 7.5, "score_std": 1.98,
    "severity_counts": {"CRITICAL": 981, "HIGH": 3210, "MEDIUM": 4100, "LOW": 1532}
  },
  "distributions": {
    "severity": {"HIGH": {"count": 3210, "pct": 32.68}, ...},
    "attack_vector": {...},
    "attack_complexity": {...},
    "privileges_required": {...}
  },
  "time_series": {
    "2026-01": {"total": 2100, "CRITICAL": 280, "HIGH": 720, "MEDIUM": 890, "LOW": 210},
    "2026-02": {"total": 1900, ...}
  },
  "probabilities": {
    "p_severity": {"CRITICAL": 0.0998, "HIGH": 0.3268, ...},
    "axiom2_sum": 1.0,
    "p_crit_or_high": 0.4266,
    "independence": {
      "p_A": 0.712, "p_B": 0.821,
      "p_A_and_B_observed": 0.584,
      "p_A_and_B_independent": 0.585,
      "difference": 0.001, "ratio": 0.998,
      "are_approximately_independent": true
    },
    "p_av_given_severity": {
      "CRITICAL": {"NETWORK": 0.78, "LOCAL": 0.14, ...}
    },
    "bayes_sev_given_net": {
      "CRITICAL": {"prior": 0.0998, "likelihood": 0.78, "posterior": 0.109}
    },
    "p_network_exploitable": 0.712,
    "p_low_complexity": 0.821,
    "p_high_cia_impact": 0.291,
    "expected_cvss": 7.12,
    "score_variance": 3.92,
    "score_std": 1.98,
    "score_percentiles": {"p10": 4.3, "p25": 6.1, "p50": 7.5, "p75": 8.8, "p90": 9.3, "p95": 9.6, "p99": 9.9},
    "score_deciles": {"d10": 4.3, ...},
    "score_quartiles": {"Q1": 6.1, "Q2": 7.5, "Q3": 8.8, "IQR": 2.7},
    "combinatorial": {
      "n_total": 9823, "n_critical": 981,
      "C_n_2": 48241053, "C_crit_2": 480090,
      "p_pair_both_critical": 0.009954,
      "p_at_least_1_crit_in_3": 0.2634
    }
  },
  "top_cwe": [{"name": "CWE-79", "count": 412, "pct": 8.54}],
  "top_vendors": [{"name": "microsoft", "count": 524, "pct": 10.9}]
}
```

---

## 11. Stack tecnológico

| Tecnología | Versión | Uso |
|---|---|---|
| Python | 3.10+ | Script de extracción y análisis (`nvd_fetcher.py`) |
| `requests` | stdlib-compatible | HTTP client para la NVD API |
| IBM Carbon Design System g100 | CSS tokens `--cds-*` | Diseño oscuro, tema g100 |
| Chart.js | 4.4.0 (CDN) | Visualizaciones: donut, histogram, line, bar |
| IBM Plex Sans / Mono | Google Fonts | Tipografía del dashboard |
| Google Gemini 2.5 Flash | API REST | Motor del chatbot IA |
| NVD REST API | v2.0 | Fuente de datos de vulnerabilidades CVE |

---

## 12. Jerarquía z-index

| Elemento | z-index |
|---|---|
| `#loading-overlay` | 9999 |
| `#chat-panel` | 999 |
| `#sidebar` | 300 |
| `#sidebar-overlay` | 299 |
| `.nvd-header` | 200 |
