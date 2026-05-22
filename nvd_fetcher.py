"""
nvd_fetcher.py
==============
Cliente de recoleccion y extracción de datos de la National Vulnerability Database (NVD).
Proyecto: Análisis Probabilístico de Vulnerabilidades
Materia: Probabilidad y Estadistica 

API: NVD REST API v2.0 — https://nvd.nist.gov/developers/vulnerabilities

Uso:
    python nvd_fetcher.py                        # Corre el análisis completo y exporta JSON
    python nvd_fetcher.py --days 90              # Últimos 90 días
    python nvd_fetcher.py --keyword "apache"     # Filtrar por keyword
    python nvd_fetcher.py --severity CRITICAL    # Solo CRITICAL
    python nvd_fetcher.py --api-key TU_API_KEY   # Usar API key para realizar la consulta. 

"""

import requests
import json
import time
import logging
import argparse
from datetime import datetime, timedelta, timezone
from collections import defaultdict
from pathlib import Path

# ─── Configuración ────────────────────────────────────────────────────────────

BASE_URL    = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE   = 2000          # Máximo permitido por la API
RATE_LIMIT  = 6             # segundos entre requests (sin API key: 5 req/30s)
OUTPUT_FILE = "nvd_data.json"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S"
)
log = logging.getLogger("nvd_fetcher")


# ─── Cliente NVD ──────────────────────────────────────────────────────────────

class NVDClient:
    """
    Cliente para la NVD REST API v2.0.

    Sin API key: 5 requests / 30 segundos.
    Con API key: 50 requests / 30 segundos (pasar api_key al constructor).
    Obtén tu API key gratis en: https://nvd.nist.gov/developers/request-an-api-key
    
    """

    def __init__(self, api_key: str = None):
        self.session = requests.Session()
        self.headers = {"Content-Type": "application/json"}
        if api_key:
            self.headers["apiKey"] = api_key
            self.delay = 0.6   # Con key: ~50 req/30s → 0.6s entre calls
            log.info("Modo autenticado (API key provista).")
        else:
            self.delay = RATE_LIMIT
            log.warning(
                "Sin API key → rate limit de 5 req/30s. "
                "Esto puede ser lento para datasets grandes."
            )

    def _get(self, params: dict) -> dict:
        """Hace un GET con reintentos y respeta el rate limit."""
        for attempt in range(1, 4):
            try:
                resp = self.session.get(BASE_URL, headers=self.headers, params=params, timeout=30)
                resp.raise_for_status()
                return resp.json()
            except requests.exceptions.HTTPError as e:
                if resp.status_code == 403:
                    log.error("403 Forbidden — verifica tu API key o espera el rate limit.")
                    raise
                log.warning(f"HTTP {resp.status_code}, intento {attempt}/3...")
                time.sleep(self.delay * attempt)
            except requests.exceptions.RequestException as e:
                log.warning(f"Error de red (intento {attempt}/3): {e}")
                time.sleep(self.delay * attempt)
        raise RuntimeError("Falló después de 3 intentos.")

    def fetch_cves(
        self,
        start_date: datetime = None,
        end_date: datetime   = None,
        keyword: str         = None,
        severity: str        = None,
        max_records: int     = 10_000,
    ) -> list[dict]:
        """
        Descarga CVEs con paginación automática.

        Parámetros
        ----------
        start_date   : Fecha de inicio (publicación).
        end_date     : Fecha de fin (publicación).
        keyword      : Término de búsqueda libre.
        severity     : LOW | MEDIUM | HIGH | CRITICAL
        max_records  : Tope máximo de CVEs a descargar.

        Retorna
        -------
        Lista de dicts con los datos crudos de cada CVE.
        """
        params = {"resultsPerPage": PAGE_SIZE, "startIndex": 0}

        # Rango de fechas — NVD espera formato ISO 8601 con timezone
        if start_date and end_date:
            params["pubStartDate"] = _to_iso(start_date)
            params["pubEndDate"]   = _to_iso(end_date)

        if keyword:
            params["keywordSearch"] = keyword
            params["keywordExactMatch"] = False

        if severity:
            params["cvssV3Severity"] = severity.upper()

        all_cves = []
        total    = None

        while True:
            log.info(f"Descargando desde índice {params['startIndex']}...")
            data  = self._get(params)
            total = total or data.get("totalResults", 0)

            batch = data.get("vulnerabilities", [])
            if not batch:
                break

            all_cves.extend(batch)
            log.info(f"  → {len(all_cves):,} / {min(total, max_records):,} CVEs")

            params["startIndex"] += PAGE_SIZE

            if len(all_cves) >= min(total, max_records):
                break

            time.sleep(self.delay)

        log.info(f"Descarga completa: {len(all_cves):,} CVEs.")
        return all_cves


# ─── Procesador / Transformador ───────────────────────────────────────────────

class CVEProcessor:
    """
    Transforma los registros crudos de la NVD en estructuras
    listas para el análisis probabilístico y la visualización.
    """

    SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"]
    ATTACK_VECTORS = ["NETWORK", "ADJACENT", "LOCAL", "PHYSICAL"]

    def process(self, raw_cves: list[dict]) -> dict:
        """
        Pipeline completo: parsea → agrega → calcula probabilidades.

        Retorna un dict con:
          - records     : CVEs individuales parseados
          - summary     : métricas globales
          - distributions: distribuciones de frecuencia para cada dimensión
          - time_series : conteos mensuales
          - probabilities: probabilidades condicionales y marginales
          - top_cwe     : CWEs más frecuentes
          - top_vendors : Vendors más afectados
        """
        log.info("Procesando CVEs...")
        records = [self._parse_cve(v) for v in raw_cves]
        records = [r for r in records if r]  # Filtra nulos
        records = [r for r in records if r.get("status") != "Rejected"]  # Rechaza las CVE que ya hayan sido rechazadas, Previene los datos "Sucios"

        return {
            "metadata": {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "total_cves": len(records),
                "source": "National Vulnerability Database (NVD) API v2.0",
            },
            "records":       records,
            "summary":       self._summary(records),
            "distributions": self._distributions(records),
            "time_series":   self._time_series(records),
            "probabilities": self._probabilities(records),
            "top_cwe":       self._top_n(records, "cwe_ids", n=15),
            "top_vendors":   self._top_n(records, "vendors", n=15),
        }

    # ── Parsers ─────────────────────────────────────────────────────────────

    def _parse_cve(self, vulnerability: dict) -> dict | None:
        try:
            cve = vulnerability.get("cve", {})
            cve_id = cve.get("id", "")

            metrics   = cve.get("metrics", {})
            cvss3     = self._extract_cvss3(metrics)
            cvss2     = self._extract_cvss2(metrics)
            cwes      = self._extract_cwes(cve)
            vendors   = self._extract_vendors(cve)
            published = cve.get("published", "")
            modified  = cve.get("lastModified", "")

            return {
                "id":           cve_id,
                "published":    published,
                "modified":     modified,
                "year":         int(cve_id.split("-")[1]) if cve_id else None,
                "month":        published[:7] if published else None,   # "YYYY-MM"
                "description":  self._extract_desc(cve),
                "severity":     cvss3.get("baseSeverity", "UNKNOWN"),
                "cvss3_score":  cvss3.get("baseScore"),
                "cvss3_vector": cvss3.get("vectorString"),
                "attack_vector":       cvss3.get("attackVector", "UNKNOWN"),
                "attack_complexity":   cvss3.get("attackComplexity", "UNKNOWN"),
                "privileges_required": cvss3.get("privilegesRequired", "UNKNOWN"),
                "user_interaction":    cvss3.get("userInteraction", "UNKNOWN"),
                "scope":               cvss3.get("scope", "UNKNOWN"),
                "confidentiality":     cvss3.get("confidentialityImpact", "UNKNOWN"),
                "integrity":           cvss3.get("integrityImpact", "UNKNOWN"),
                "availability":        cvss3.get("availabilityImpact", "UNKNOWN"),
                "cvss2_score":  cvss2.get("baseScore"),
                "cwe_ids":      cwes,
                "vendors":      vendors,
                "status":       cve.get("vulnStatus", "UNKNOWN"),
            }
#NOTA: EL script automaticamente debe de descartar las vulnerabilidades con estado "status": "Rejected"

        except Exception as e:
            log.debug(f"Error parseando CVE: {e}")
            return None


    def _extract_cvss3(self, metrics: dict) -> dict:
        """Extrae métricas CVSS v3.1 o v3.0."""
        for key in ("cvssMetricV31", "cvssMetricV30"):
            entries = metrics.get(key, [])
            if entries:
                data = entries[0].get("cvssData", {})
                return {
                    "baseScore":             data.get("baseScore"),
                    "baseSeverity":          data.get("baseSeverity", "UNKNOWN"),
                    "vectorString":          data.get("vectorString"),
                    "attackVector":          data.get("attackVector", "UNKNOWN"),
                    "attackComplexity":      data.get("attackComplexity", "UNKNOWN"),
                    "privilegesRequired":    data.get("privilegesRequired", "UNKNOWN"),
                    "userInteraction":       data.get("userInteraction", "UNKNOWN"),
                    "scope":                 data.get("scope", "UNKNOWN"),
                    "confidentialityImpact": data.get("confidentialityImpact", "UNKNOWN"),
                    "integrityImpact":       data.get("integrityImpact", "UNKNOWN"),
                    "availabilityImpact":    data.get("availabilityImpact", "UNKNOWN"),
                }
        return {}

    def _extract_cvss2(self, metrics: dict) -> dict:
        entries = metrics.get("cvssMetricV2", [])
        if entries:
            return {"baseScore": entries[0].get("cvssData", {}).get("baseScore")}
        return {}

    def _extract_cwes(self, cve: dict) -> list[str]:
        cwes = []
        for weakness in cve.get("weaknesses", []):
            for desc in weakness.get("description", []):
                val = desc.get("value", "")
                if val.startswith("CWE-"):
                    cwes.append(val)
        return list(set(cwes)) or ["UNKNOWN"]

    def _extract_vendors(self, cve: dict) -> list[str]:
        vendors = set()
        for config in cve.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    cpe = match.get("criteria", "")
                    parts = cpe.split(":")
                    if len(parts) > 3:
                        vendors.add(parts[3])
        return list(vendors)[:10]  # Tope de 10 por CVE

    def _extract_desc(self, cve: dict) -> str:
        for desc in cve.get("descriptions", []):
            if desc.get("lang") == "en":
                return desc.get("value", "")
        return ""

    # ── Agregaciones ────────────────────────────────────────────────────────

    def _summary(self, records: list[dict]) -> dict:
        scores = [r["cvss3_score"] for r in records if r["cvss3_score"]]
        severities = defaultdict(int)
        for r in records:
            severities[r["severity"]] += 1

        return {
            "total":           len(records),
            "with_cvss3":      len(scores),
            "score_mean":      round(_mean(scores), 3) if scores else None,
            "score_median":    round(_median(scores), 3) if scores else None,
            "score_std":       round(_std(scores), 3) if scores else None,
            "score_min":       round(min(scores), 1) if scores else None,
            "score_max":       round(max(scores), 1) if scores else None,
            "severity_counts": dict(severities),
        }

    def _distributions(self, records: list[dict]) -> dict:
        dims = [
            "severity", "attack_vector", "attack_complexity",
            "privileges_required", "user_interaction", "scope",
            "confidentiality", "integrity", "availability",
            "status",
        ]
        result = {}
        for dim in dims:
            counts = defaultdict(int)
            for r in records:
                val = r.get(dim, "UNKNOWN") or "UNKNOWN"
                counts[val] += 1
            total = sum(counts.values())
            result[dim] = {
                k: {"count": v, "pct": round(v / total * 100, 2)}
                for k, v in sorted(counts.items(), key=lambda x: -x[1])
            }
        return result

    def _time_series(self, records: list[dict]) -> dict:
        monthly = defaultdict(lambda: defaultdict(int))
        for r in records:
            m = r.get("month")
            s = r.get("severity", "UNKNOWN")
            if m:
                monthly[m]["total"] += 1
                monthly[m][s] += 1

        return dict(sorted(monthly.items()))

    def _probabilities(self, records: list[dict]) -> dict:
        """
        Calcula probabilidades para el análisis probabilístico completo:
          ① Axiomas de probabilidad  — P(severity) marginal, verificación de axiomas
          ② Independencia de eventos — P(AV:Network ∩ AC:Low) observada vs teórica
          ③ Probabilidad condicional — P(AV | Severity)
          ④ Teorema de Bayes        — P(Severity | AV:Network) via Bayes inverso
          ⑤ Variables aleatorias    — E[X], Var[X], percentiles, deciles, cuartiles
          ⑥ Análisis combinatorio   — C(n,2) pares críticos / total de pares posibles
        """
        total = len(records) or 1

        # ──────────────────────────────────────────────────────────────────
        # ① AXIOMAS DE PROBABILIDAD
        #    Axioma 1: ∀s, P(s) ≥ 0
        #    Axioma 2: P(Ω) = ΣP(si) = 1
        #    Axioma 3: Aditividad — P(A∪B) = P(A)+P(B) si A∩B=∅
        # ──────────────────────────────────────────────────────────────────
        sev_counts = defaultdict(int)
        for r in records:
            sev_counts[r["severity"]] += 1
        p_severity = {k: round(v / total, 4) for k, v in sev_counts.items()}

        # Verificar axioma 2 — la suma debe ser exactamente 1.0
        axiom2_sum = round(sum(p_severity.values()), 4)
        # P(CRITICAL ∪ HIGH) = P(CRITICAL) + P(HIGH)  [mutuamente excluyentes]
        p_crit_or_high = round(
            p_severity.get("CRITICAL", 0) + p_severity.get("HIGH", 0), 4
        )

        # ──────────────────────────────────────────────────────────────────
        # JOINT: P(attack_vector ∩ severity)  — base para condicional y Bayes
        # ──────────────────────────────────────────────────────────────────
        joint_av_sev = defaultdict(lambda: defaultdict(int))
        for r in records:
            joint_av_sev[r["severity"]][r["attack_vector"]] += 1

        # ③ PROBABILIDAD CONDICIONAL — P(AV | Severity)
        p_av_given_sev = {}
        for sev, av_counts in joint_av_sev.items():
            sev_total = sum(av_counts.values()) or 1
            p_av_given_sev[sev] = {
                av: round(cnt / sev_total, 4) for av, cnt in av_counts.items()
            }

        # ──────────────────────────────────────────────────────────────────
        # Probabilidades marginales base
        # ──────────────────────────────────────────────────────────────────
        net_count   = sum(1 for r in records if r["attack_vector"] == "NETWORK")
        p_network   = round(net_count / total, 4)

        low_complex = sum(1 for r in records if r["attack_complexity"] == "LOW")
        p_low_complex = round(low_complex / total, 4)

        high_cia = sum(
            1 for r in records
            if r["confidentiality"] == "HIGH"
            and r["integrity"] == "HIGH"
            and r["availability"] == "HIGH"
        )
        p_high_cia = round(high_cia / total, 4)

        # ──────────────────────────────────────────────────────────────────
        # ② INDEPENDENCIA DE EVENTOS
        #    Eventos A = {AV:NETWORK},  B = {AC:LOW}
        #    Si A y B son independientes: P(A∩B) = P(A)·P(B)
        #    Diferencia significativa → eventos dependientes
        # ──────────────────────────────────────────────────────────────────
        net_and_low = sum(
            1 for r in records
            if r["attack_vector"] == "NETWORK" and r["attack_complexity"] == "LOW"
        )
        p_net_and_low_observed    = round(net_and_low / total, 4)
        p_net_and_low_independent = round(p_network * p_low_complex, 4)
        independence_diff         = round(
            abs(p_net_and_low_observed - p_net_and_low_independent), 4
        )
        # Ratio: 1.0 = perfectamente independientes
        independence_ratio = round(
            p_net_and_low_observed / p_net_and_low_independent, 4
        ) if p_net_and_low_independent else None
        # Umbral heurístico: |diferencia| < 2% → "aproximadamente independientes"
        are_approximately_independent = independence_diff < 0.02

        # ──────────────────────────────────────────────────────────────────
        # ④ TEOREMA DE BAYES — P(Severity | AV:NETWORK)
        #    P(S|AV:N) = P(AV:N|S) · P(S) / P(AV:N)
        # ──────────────────────────────────────────────────────────────────
        bayes_sev_given_net = {}
        for sev_key in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
            p_s = p_severity.get(sev_key, 0)
            net_in_sev = joint_av_sev.get(sev_key, {}).get("NETWORK", 0)
            sev_total_cnt = sev_counts.get(sev_key, 1) or 1
            p_net_given_s = round(net_in_sev / sev_total_cnt, 4)
            posterior = round((p_net_given_s * p_s) / p_network, 4) if p_network else 0
            bayes_sev_given_net[sev_key] = {
                "prior":      p_s,              # P(S) — antes de saber el vector
                "likelihood": p_net_given_s,    # P(AV:N | S)
                "posterior":  posterior,         # P(S | AV:N) — después de Bayes
            }

        # ──────────────────────────────────────────────────────────────────
        # ⑤ VARIABLES ALEATORIAS — Score CVSS3 como variable continua
        #    E[X] = media,  Var[X] = σ²,  percentiles, deciles, cuartiles
        # ──────────────────────────────────────────────────────────────────
        scores = sorted(r["cvss3_score"] for r in records if r["cvss3_score"])
        n_scores = len(scores)

        # Percentiles estándar (p10..p99)
        percentiles = {}
        for p_val in [10, 25, 50, 75, 90, 95, 99]:
            idx = int(n_scores * p_val / 100)
            percentiles[f"p{p_val}"] = scores[min(idx, n_scores - 1)] if scores else None

        # Deciles (d10, d20, …, d90)
        deciles = {}
        for d in range(10, 100, 10):
            idx = int(n_scores * d / 100)
            deciles[f"d{d}"] = scores[min(idx, n_scores - 1)] if scores else None

        # Cuartiles explícitos (Q1, Q2, Q3)
        quartiles = {
            "Q1": percentiles.get("p25"),
            "Q2": percentiles.get("p50"),
            "Q3": percentiles.get("p75"),
            "IQR": round(
                (percentiles.get("p75") or 0) - (percentiles.get("p25") or 0), 2
            ),
        }

        score_mean = _mean(scores)
        score_var  = round(sum((x - score_mean) ** 2 for x in scores) / n_scores, 4) \
                     if n_scores > 1 else 0
        score_std  = round(score_var ** 0.5, 4)

        # ──────────────────────────────────────────────────────────────────
        # ⑥ ANÁLISIS COMBINATORIO
        #    C(n,r) = n! / (r!(n-r)!)
        #    ¿Cuál es la probabilidad de elegir AL AZAR 2 CVEs y que ambos sean CRÍTICOS?
        #    P(par crítico) = C(n_crit,2) / C(n_total,2)
        # ──────────────────────────────────────────────────────────────────
        n_crit       = sev_counts.get("CRITICAL", 0)
        n_high       = sev_counts.get("HIGH", 0)
        n_crit_high  = n_crit + n_high

        c_total_2      = total * (total - 1) // 2 if total > 1 else 1
        c_crit_2       = n_crit * (n_crit - 1) // 2 if n_crit > 1 else 0
        c_crit_high_2  = n_crit_high * (n_crit_high - 1) // 2 if n_crit_high > 1 else 0

        p_pair_both_crit      = round(c_crit_2 / c_total_2, 6) if c_total_2 else 0
        p_pair_both_crit_high = round(c_crit_high_2 / c_total_2, 6) if c_total_2 else 0

        # P(al menos 1 crítico en muestra de 3) usando complemento
        # P(0 críticos en 3) = C(n-n_crit,3)/C(n,3)  — hipergeométrica
        n_non_crit = total - n_crit
        c_non_crit_3 = (n_non_crit * (n_non_crit-1) * (n_non_crit-2)) // 6 if n_non_crit >= 3 else 0
        c_total_3    = (total * (total-1) * (total-2)) // 6 if total >= 3 else 1
        p_no_crit_3  = round(c_non_crit_3 / c_total_3, 6) if c_total_3 else 0
        p_at_least_1_crit_3 = round(1 - p_no_crit_3, 6)

        return {
            # ── ① Axiomas ──────────────────────────────────────────────
            "p_severity":            p_severity,
            "axiom2_sum":            axiom2_sum,       # Debe ser ≈ 1.0
            "p_crit_or_high":        p_crit_or_high,   # P(CRITICAL ∪ HIGH) — aditividad

            # ── ② Independencia ────────────────────────────────────────
            "independence": {
                "p_A":                    p_network,               # P(AV:NETWORK)
                "p_B":                    p_low_complex,            # P(AC:LOW)
                "p_A_and_B_observed":     p_net_and_low_observed,  # P(A∩B) real
                "p_A_and_B_independent":  p_net_and_low_independent,# P(A)·P(B) teórico
                "difference":             independence_diff,
                "ratio":                  independence_ratio,
                "are_approximately_independent": are_approximately_independent,
            },

            # ── ③ Condicional ──────────────────────────────────────────
            "p_av_given_severity":   p_av_given_sev,

            # ── ④ Bayes ────────────────────────────────────────────────
            "bayes_sev_given_net":   bayes_sev_given_net,

            # ── ⑤ Variables aleatorias ─────────────────────────────────
            "p_network_exploitable": p_network,
            "p_high_cia_impact":     p_high_cia,
            "p_low_complexity":      p_low_complex,
            "expected_cvss":         round(score_mean, 3) if scores else None,
            "score_variance":        score_var,
            "score_std":             score_std,
            "score_percentiles":     percentiles,
            "score_deciles":         deciles,
            "score_quartiles":       quartiles,

            # ── ⑥ Combinatorio ─────────────────────────────────────────
            "combinatorial": {
                "n_total":                total,
                "n_critical":             n_crit,
                "n_high":                 n_high,
                "n_critical_high":        n_crit_high,
                "C_n_2":                  c_total_2,
                "C_crit_2":               c_crit_2,
                "C_crit_high_2":          c_crit_high_2,
                "p_pair_both_critical":   p_pair_both_crit,
                "p_pair_both_crit_high":  p_pair_both_crit_high,
                "p_at_least_1_crit_in_3": p_at_least_1_crit_3,
            },
        }

    def _top_n(self, records: list[dict], field: str, n: int = 15) -> list[dict]:
        counts = defaultdict(int)
        for r in records:
            values = r.get(field, []) or ["UNKNOWN"]
            for v in values:
                counts[v] += 1
        total = sum(counts.values()) or 1
        sorted_items = sorted(counts.items(), key=lambda x: -x[1])[:n]
        return [
            {"name": k, "count": v, "pct": round(v / total * 100, 2)}
            for k, v in sorted_items
        ]


# ─── Helpers estadísticos ─────────────────────────────────────────────────────

def _mean(data):
    return sum(data) / len(data) if data else 0

def _median(data):
    s = sorted(data)
    n = len(s)
    return (s[n // 2 - 1] + s[n // 2]) / 2 if n % 2 == 0 else s[n // 2]

def _std(data):
    if len(data) < 2:
        return 0
    m = _mean(data)
    return (sum((x - m) ** 2 for x in data) / len(data)) ** 0.5

def _to_iso(dt: datetime) -> str:
    """Convierte a formato ISO 8601 que acepta la NVD, POR QUE SON TAN EXIGENTES CON LOS FORMATOS DE FECHA.??"""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000") + "Z" # La NVD requiere el sufijo 'Z' para indicar UTC



# ─── CLI ──────────────────────────────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        description="Descarga y procesa datos de vulnerabilidades de la NVD."
    )
    parser.add_argument(
        "--days", type=int, default=120,
        help="Últimos N días a consultar (default: 120, el firewall de la nvd no permite solicitar datos de mas de 120 dias atras)"
    )
    parser.add_argument(
        "--keyword", type=str, default=None,
        help="Filtrar CVEs por keyword (ej: 'apache', 'windows', 'sql injection')"
    )
    parser.add_argument(
        "--severity", type=str, default=None,
        choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Filtrar por severidad CVSS v3"
    )
    parser.add_argument(
        "--max", type=int, default=20000,
        help="Máximo de CVEs a descargar (default: 20000 — cubre ~120 días a ~2500 CVEs/mes)"
    )
    #AQUI VA LA API_KEY La colocamos como argumento opcional, para que puedas poner la tuya al correr el script en la terminal de Python.
    #Si no se provee, el script funcionará en modo no autenticado con un rate limit más estricto. o no funcionara. 
    #La solicitud de API es sencilla y gratuita en https://nvd.nist.gov/developers/request-an-api-key (Link generado por IA, puede no funcionar.)
    parser.add_argument(
        "--api-key", type=str, default="",
        help="API key."
    )
    parser.add_argument(
        "--output", type=str, default=OUTPUT_FILE,
        help=f"Archivo JSON de salida (default: {OUTPUT_FILE})"
    )
    return parser.parse_args()


# ─── Entrypoint ───────────────────────────────────────────────────────────────

def main():
    args = parse_args()

    end_date   = datetime.now(timezone.utc)
    start_date = end_date - timedelta(days=args.days)

    log.info("=" * 60)
    log.info("  NVD Fetcher — Análisis Probabilístico de Vulnerabilidades")
    log.info("=" * 60)
    log.info(f"  Rango:    {start_date.date()} → {end_date.date()} ({args.days} días)")
    if args.keyword:
        log.info(f"  Keyword:  {args.keyword}")
    if args.severity:
        log.info(f"  Severity: {args.severity}")
    log.info(f"  Máximo:   {args.max:,} CVEs")
    log.info("=" * 60)

    # 1. Descargar datos
    client   = NVDClient(api_key=args.api_key)
    raw_cves = client.fetch_cves(
        start_date  = start_date,
        end_date    = end_date,
        keyword     = args.keyword,
        severity    = args.severity,
        max_records = args.max,
    )

    if not raw_cves:
        log.warning("No se obtuvieron CVEs. Revisa los parámetros o la conexión.")
        return

    # 2. Procesar y calcular probabilidades
    processor = CVEProcessor()
    result    = processor.process(raw_cves)

    # 3. Guardar JSON
    out_path = Path(args.output)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2, default=str)

    log.info(f"\n DATOS EXPORTADOS → {out_path.resolve()}")
    log.info(f"   Total CVEs procesados : {result['metadata']['total_cves']:,}")
    log.info(f"   Score promedio (CVSS3) : {result['summary']['score_mean']}")
    log.info(f"   Score mediana  (CVSS3) : {result['summary']['score_median']}")

    # Mini resumen en consola
    sev = result["summary"]["severity_counts"]
    log.info("\n   Distribución por severidad:")
    for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]:
        cnt = sev.get(s, 0)
        bar = "█" * int(cnt / max(sev.values()) * 30) if sev else ""
        log.info(f"     {s:<10} {cnt:>6,}  {bar}")

    probs = result["probabilities"]
    log.info(f"\n   ── Probabilidades marginales (Axioma 2: ΣP = {probs['axiom2_sum']}) ──")
    log.info(f"   P(Red explotable)    : {probs['p_network_exploitable']:.1%}")
    log.info(f"   P(Baja complejidad)  : {probs['p_low_complexity']:.1%}")
    log.info(f"   P(Alto impacto CIA)  : {probs['p_high_cia_impact']:.1%}")
    log.info(f"   P(CRITICAL ∪ HIGH)   : {probs['p_crit_or_high']:.1%}  [aditividad]")

    ind = probs["independence"]
    indep_str = "approx. independientes" if ind["are_approximately_independent"] else "DEPENDIENTES"
    log.info(f"\n   ── Independencia de Eventos ──")
    log.info(f"   P(Network AND Low)  observada  : {ind['p_A_and_B_observed']:.4f}")
    log.info(f"   P(Network)*P(Low)   teorica    : {ind['p_A_and_B_independent']:.4f}")
    log.info(f"   Diferencia                     : {ind['difference']:.4f}  -> {indep_str}")

    log.info(f"\n   ── Teorema de Bayes P(Severity | AV:NETWORK) ──")
    for sev_k in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        b = probs["bayes_sev_given_net"].get(sev_k, {})
        log.info(
            f"   P({sev_k:<10} | NET) : prior={b.get('prior',0):.3f}  "
            f"likelihood={b.get('likelihood',0):.3f}  "
            f"posterior={b.get('posterior',0):.3f}"
        )

    combo = probs["combinatorial"]
    log.info(f"\n   ── Analisis Combinatorio ──")
    log.info(f"   C({combo['n_total']},2) = {combo['C_n_2']:,}  pares posibles")
    log.info(f"   C({combo['n_critical']},2) = {combo['C_crit_2']:,}  pares critico-critico")
    log.info(f"   P(par ambos CRITICAL)      = {combo['p_pair_both_critical']:.6f}")
    log.info(f"   P(>=1 critico en muestra 3)= {combo['p_at_least_1_crit_in_3']:.4f}")

    q = probs["score_quartiles"]
    log.info(f"\n   ── Cuartiles del Score CVSS3 ──")
    log.info(f"   Q1={q['Q1']}  Q2={q['Q2']}  Q3={q['Q3']}  IQR={q['IQR']}")

if __name__ == "__main__":
    main()
