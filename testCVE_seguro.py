#!/usr/bin/env python3
import argparse
import sys
import time
import re
import json
import shelve
import hashlib
import requests
import pandas as pd

from constantes import *

# ── Lectura del inventario ────────────────────────────────────────────────────

def leer_inventario(path):
    activos = []
    xls = pd.ExcelFile(path)
    for hoja in xls.sheet_names:
        df = pd.read_excel(xls, sheet_name=hoja, dtype=str, header=None)
        header_row = None
        for i, row in df.iterrows():
            vals = [str(v).strip() for v in row if pd.notna(v)]
            if "Nombre" in vals and "Fabricante" in vals:
                header_row = i
                break
        if header_row is None:
            continue
        df.columns = df.iloc[header_row]
        df = df.iloc[header_row + 1:].reset_index(drop=True)
        df.columns = [str(c).strip() for c in df.columns]
        col_red = next((c for c in df.columns if "segmento" in c.lower()), None)
        col_crit = next((c for c in df.columns if "criticidad" in c.lower()), None)

        for _, row in df.iterrows():
            nombre = str(row.get("Nombre", "")).strip()
            if not nombre or nombre.startswith("──") or nombre == "nan":
                continue

            red_val = str(row[col_red]).strip().upper() if col_red and col_red in row.index else "INTERNO"
            crit_raw = str(row[col_crit]).strip() if col_crit and col_crit in row.index else ""

            try:
                crit_val = float(crit_raw)
                crit_val = max(1.0, min(10.0, crit_val))  # clamp 1-10
            except (ValueError, TypeError):
                crit_val = 5.0  # por defecto si está vacío o no es número


            activos.append({
                "nombre":     nombre,
                "tipo":       str(row.get("Tipo", "")).strip(),
                "fabricante": str(row.get("Fabricante", "")).strip(),
                "modelo":     str(row.get("Modelo / Plataforma", "")).strip(),
                "version":    str(row.get("Versión de Software", "")).strip(),
                "hoja":       hoja,
                "red":        red_val,
                "criticidad": crit_val,
            })
    return activos


def terminos_activo(activo):
    terminos = set()
    fab   = activo["fabricante"].lower()
    model = activo["modelo"].lower()
    ver   = activo["version"].lower()
    texto = f"{fab} {model} {ver}"
    for clave, vals in ALIASES.items():
        if clave in texto:
            terminos.update(vals)
    for token in re.split(r"[\s\-/\.]+", fab):
        token = token.lower()
        if len(token) > 3 and token not in TOKENS_PROHIBIDOS:
            terminos.add(token)
    return terminos

def pedir_criticidad_activos(activos_afectados):
    """
    Pregunta C_A SOLO para los activos únicos que tienen al menos una CVE
    asociada. Se llama DESPUÉS del cruce, no antes.
    """
    print("\n" + "═"*70)
    print("  ASIGNACIÓN DE CRITICIDAD DE ACTIVO (C_A)")
    print(f"  Solo los {len(activos_afectados)} activos con CVEs detectadas.")
    print("  Escala: 1 (monitorización) → 10 (HIS/Receta Electrónica)")
    print("  Pulsa ENTER para confirmar, 's' para saltar (asigna 5).")
    print("═"*70)
    for k, v in EJEMPLOS_CA.items():
        print(f"  {k:2} → {v}")
    print("─"*70)

    cache = {}   # nombre → C_A

    for activo in activos_afectados:
        nombre = activo["nombre"]
        if nombre in cache:
            activo["criticidad"] = cache[nombre]
            continue

        fab_mod = f"{activo['fabricante']} / {activo['modelo']} ({activo['tipo']})"
        while True:
            try:
                resp = input(f"\n  [{activo['hoja']}] {nombre}\n  {fab_mod}\n  C_A (1-10) [s=saltar/5]: ").strip()
            except EOFError:
                resp = ""
            if resp.lower() == "s" or resp == "":
                val = 5
                print(f"  → C_A = {val} (por defecto)")
                break
            try:
                val = int(resp)
                if 1 <= val <= 10:
                    break
                print("  ⚠ Introduce un número entre 1 y 10.")
            except ValueError:
                print("  ⚠ Valor no válido.")
        activo["criticidad"] = val
        cache[nombre] = val

    print("\n[✓] Criticidades asignadas.\n")


# ── EPSS (FIRST) ──────────────────────────────────────────────────────────────

def obtener_epss(cve_ids):
    """
    Consulta la API de FIRST para obtener el score EPSS de una lista de CVEs.
    Devuelve dict {cve_id: float_epss}.
    """
    epss_map = {}
    # La API admite hasta ~1000 CVEs por llamada separados por coma
    chunk_size = 200
    for i in range(0, len(cve_ids), chunk_size):
        chunk = cve_ids[i:i + chunk_size]
        try:
            r = requests.get(
                EPSS_API_URL,
                params={"cve": ",".join(chunk), "limit": chunk_size},
                timeout=20,
            )
            if r.status_code == 200:
                for item in r.json().get("data", []):
                    epss_map[item["cve"].upper()] = float(item.get("epss", 0))
        except Exception as e:
            print(f"  [!] Error EPSS: {e}", file=sys.stderr)
    return epss_map


# ── CISA KEV ──────────────────────────────────────────────────────────────────

def obtener_cisa_kev():
    """
    Descarga el catálogo KEV de CISA.
    Devuelve set con todos los CVE IDs que tienen exploit conocido.
    """
    try:
        r = requests.get(CISA_KEV_URL, timeout=30)
        if r.status_code == 200:
            vulns = r.json().get("vulnerabilities", [])
            return {v["cveID"].upper() for v in vulns}
    except Exception as e:
        print(f"  [!] No se pudo descargar CISA KEV: {e}", file=sys.stderr)
    return set()


# ── Consulta OSV (Google) — fuente principal ──────────────────────────────────

def consultar_osv(cve_id):
    """
    OSV.dev: sin rate limit, sin API key, ~200 ms/CVE.
    Devuelve dict normalizado o {} si no encontrado.
    Los CPEs vienen en el campo 'ecosystem' NVD cuando OSV los tiene,
    o los construimos a partir de affected[].package.
    """
    try:
        r = requests.get(f"{OSV_API_URL}{cve_id}", timeout=15)
        if r.status_code == 404:
            return {}
        if r.status_code != 200:
            return {}
        d = r.json()
        if not d:
            return {}

        # ── Score / severidad ────────────────────────────────────────────────
        score3, sev3, vector3 = "", "", ""
        for sev in d.get("severity", []):
            typ = sev.get("type", "")
            if typ in ("CVSS_V3", "CVSS_V3_1", "CVSS_V3_0"):
                vector3 = sev.get("score", "")
                # Extraer baseScore del vector si está presente
                try:
                    import cvss as cvss_lib
                    c = cvss_lib.CVSS3(vector3)
                    score3 = float(c.base_score)
                    sev3   = c.severities()[0].upper()
                except Exception:
                    pass
                break

        # Fallback: database_specific de NVD embebido en OSV
        db = d.get("database_specific", {})
        if not score3:
            score3 = db.get("cvss", {}).get("score") if isinstance(db.get("cvss"), dict) else db.get("nvd_published_at") and None
            # segundo intento más simple
            if not score3:
                cvss_block = db.get("cvss") or {}
                score3 = cvss_block.get("score", "") if isinstance(cvss_block, dict) else ""
        if not sev3:
            sev3 = (db.get("severity") or db.get("cvss_severity") or "").upper()

        # ── CWEs ─────────────────────────────────────────────────────────────
        cwes = []
        for ref in d.get("references", []):
            u = ref.get("url", "")
            m = re.search(r"CWE-\d+", u)
            if m:
                cwes.append(m.group())
        cwes_str = ", ".join(set(cwes))

        # ── CPEs: OSV los expone en affected[].ecosystem == "NVD" ─────────────
        cpes = []
        for aff in d.get("affected", []):
            pkg = aff.get("package", {})
            eco = pkg.get("ecosystem", "")
            if eco == "NVD":
                # Los rangos de versión vienen en ranges[], pero los CPEs
                # exactos están en database_specific.cpes de cada affected
                db_aff = aff.get("database_specific", {})
                for cpe in db_aff.get("cpes", []):
                    cpes.append(cpe.lower())
            # También buscar en ecosystem_specific
            es = aff.get("ecosystem_specific", {})
            for cpe in es.get("cpes", []):
                cpes.append(cpe.lower())

        return {
            "fuente":  "OSV",
            "id":      d.get("id", cve_id),
            "fecha":   (d.get("published") or "")[:10],
            "desc":    d.get("summary") or d.get("details") or "",
            "score3":  score3,
            "sev3":    sev3,
            "vector3": vector3,
            "score2":  "",
            "cwes":    cwes_str,
            "cpes":    cpes,
        }
    except Exception as e:
        return {}


# ── Fallback NVD ──────────────────────────────────────────────────────────────

def consultar_nvd(cve_id, api_key=None, intentos=3):
    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; cve-cruce-sergas/1.0)",
        "Accept": "application/json",
    }
    if api_key:
        headers["apiKey"] = api_key
    for intento in range(1, intentos + 1):
        try:
            r = requests.get(NVD_API_URL, headers=headers,
                             params={"cveId": cve_id}, timeout=30)
            if r.status_code in (403, 429, 503):
                espera = DELAY_RETRY * intento
                print(f"HTTP {r.status_code} (intento {intento}/{intentos}), {espera}s...", end=" ", flush=True)
                time.sleep(espera)
                continue
            if r.status_code == 404:
                return {}
            r.raise_for_status()
            return r.json()
        except requests.exceptions.Timeout:
            print(f"Timeout ({intento}/{intentos})...", end=" ", flush=True)
            time.sleep(DELAY_RETRY)
    return {}


def extraer_nvd(cve_id, api_key=None):
    """Extrae datos normalizados de NVD. Solo se llama si OSV no tiene CPEs."""
    datos = {"id": cve_id, "fuente": "NVD", "desc": "", "score3": "",
             "sev3": "", "vector3": "", "score2": "", "cwes": "", "fecha": "", "cpes": []}
    raw = consultar_nvd(cve_id, api_key)
    if not raw or raw.get("totalResults", 0) == 0:
        return datos
    vuln = raw["vulnerabilities"][0]["cve"]
    datos["id"]    = vuln.get("id", cve_id)
    datos["fecha"] = vuln.get("published", "")[:10]
    descs = vuln.get("descriptions", [])
    datos["desc"] = next((d["value"] for d in descs if d["lang"] == "en"), "")
    m = vuln.get("metrics", {})
    cv3 = m.get("cvssMetricV31") or m.get("cvssMetricV30")
    if cv3:
        cd = cv3[0]["cvssData"]
        datos["score3"]  = cd.get("baseScore", "")
        datos["sev3"]    = cd.get("baseSeverity", "")
        datos["vector3"] = cd.get("vectorString", "")
    cv2 = m.get("cvssMetricV2")
    if cv2:
        datos["score2"] = cv2[0]["cvssData"].get("baseScore", "")
    cwes = []
    for w in vuln.get("weaknesses", []):
        for dw in w.get("description", []):
            if dw.get("value", "").startswith("CWE-"):
                cwes.append(dw["value"])
    datos["cwes"] = ", ".join(set(cwes))
    for cfg in vuln.get("configurations", []):
        for node in cfg.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if match.get("vulnerable"):
                    datos["cpes"].append(match.get("criteria", "").lower())
    return datos


# ── Fallback CIRCL ────────────────────────────────────────────────────────────

def consultar_circl(cve_id):
    try:
        r = requests.get(f"{CIRCL_API_URL}/{cve_id}", timeout=15)
        if r.status_code != 200:
            return {}
        raw = r.json()
        if not raw:
            return {}
        cvss3  = raw.get("cvss3", {})
        score3 = cvss3.get("cvssV3", {}).get("baseScore") or cvss3.get("baseScore") or raw.get("cvss")
        sev3   = (cvss3.get("cvssV3", {}).get("baseSeverity") or cvss3.get("baseSeverity", "")).upper()
        return {
            "fuente": "CIRCL", "id": cve_id,
            "fecha":   raw.get("Published", "")[:10],
            "desc":    raw.get("summary", ""),
            "score3":  score3, "sev3": sev3,
            "vector3": cvss3.get("vectorString", ""),
            "score2":  raw.get("cvss", ""), "cwes": raw.get("cwe", ""),
            "cpes":    [c.lower() for c in raw.get("vulnerable_configuration", []) if isinstance(c, str)],
        }
    except Exception:
        return {}


# ── Orquestador: OSV → NVD → CIRCL ───────────────────────────────────────────

def extraer_datos_raw(cve_id, api_key=None, nvd_delay=0):
    """
    1. OSV.dev  → rápido, sin rate limit
    2. NVD      → fallback si OSV no tiene CPEs (con delay si se indica)
    3. CIRCL    → último recurso
    """
    # Intento 1: OSV
    datos = consultar_osv(cve_id)
    if datos:
        # Si OSV tiene score y CPEs, perfecto
        if datos.get("cpes"):
            return datos
        # OSV encontró la CVE pero sin CPEs → completar con NVD solo los CPEs
        print("OSV sin CPEs → NVD...", end=" ", flush=True)
        nvd = extraer_nvd(cve_id, api_key)
        if nvd.get("cpes"):
            datos["cpes"]   = nvd["cpes"]
            datos["fuente"] = "OSV+NVD"
            # Si OSV no tenía score, usar el de NVD
            if not datos.get("score3"):
                datos["score3"]  = nvd["score3"]
                datos["sev3"]    = nvd["sev3"]
                datos["vector3"] = nvd["vector3"]
            if not datos.get("cwes"):
                datos["cwes"] = nvd["cwes"]
        if nvd_delay:
            time.sleep(nvd_delay)
        return datos

    # Intento 2: NVD directo
    print("OSV vacío → NVD...", end=" ", flush=True)
    nvd = extraer_nvd(cve_id, api_key)
    if nvd.get("cpes") or nvd.get("score3"):
        if nvd_delay:
            time.sleep(nvd_delay)
        return nvd

    # Intento 3: CIRCL
    print("NVD vacío → CIRCL...", end=" ", flush=True)
    circl = consultar_circl(cve_id)
    if circl:
        return circl

    # Sin datos en ninguna fuente
    return {
        "id": cve_id, "fuente": "—", "desc": "", "score3": "",
        "sev3": "", "vector3": "", "score2": "", "cwes": "", "fecha": "", "cpes": [],
    }


def extraer_datos(cve_id, api_key=None, nvd_delay=0):
    """Wrapper con caché en disco sobre extraer_datos_raw."""
    with shelve.open(CACHE_FILE) as cache:
        if cve_id in cache:
            return cache[cve_id]
        datos = extraer_datos_raw(cve_id, api_key, nvd_delay)
        cache[cve_id] = datos
        return datos


# ── Fórmula de criticidad ─────────────────────────────────────────────────────

def calcular_R(V, E, X, C_A, M_R=1.0):
    try:
        V   = float(V)   if V   not in ("", None) else 0.0
        E   = float(E)   if E   not in ("", None) else 0.0
        C_A = float(C_A) if C_A not in ("", None) else 5.0
        M_R = float(M_R) if M_R not in ("", None) else 1.0

        factor_vuln   = min(10.0, ((V * 0.6 + E * 4) / 10) * X)
        factor_activo = min(10.0, C_A * M_R)
        R = factor_vuln * factor_activo * 10
        return round(R, 2)
    except (TypeError, ValueError):
        return None


def nivel_R(R):
    """Clasifica R en nivel de riesgo."""
    if R is None:
        return "?"
    if R >= 80:
        return "CRÍTICO"
    if R >= 50:
        return "ALTO"
    if R >= 25:
        return "MEDIO"
    return "BAJO"


# ── Cruce ─────────────────────────────────────────────────────────────────────

def cpe_coincide_con_terminos(cpe_str, terminos):
    return any(t in cpe_str for t in terminos if len(t) > 3)


def cruzar(cves_datos, activos, epss_map, kev_set):
    hits = []
    for cve in cves_datos:
        cpes = cve.get("cpes", [])
        if not cpes:
            continue
        cve_id = cve["id"].upper()
        E  = epss_map.get(cve_id, 0.0)
        X  = 1.2 if cve_id in kev_set else 1.0
        V  = cve.get("score3") or cve.get("score2") or 0

        for activo in activos:
            terminos = terminos_activo(activo)
            cpes_match = [cpe for cpe in cpes if cpe_coincide_con_terminos(cpe, terminos)]
            if cpes_match:
                simpl = set()
                for cpe in cpes_match:
                    p = re.split(r"[:/]", cpe)
                    if len(p) >= 5:
                        simpl.add(f"{p[3]}/{p[4]}")

                red = activo.get("red", "INTERNO")
                M_R = MULTIPLICADOR_RED.get(red, 1.0)
                C_A = activo.get("criticidad") or 5
                R   = calcular_R(V, E, X, C_A, M_R)

                hits.append({
                    "cve":    cve,
                    "activo": activo,
                    "cpes":   sorted(simpl)[:5],
                    "epss":   E,
                    "kev":    cve_id in kev_set,
                    "X":      X,
                    "C_A":    C_A,
                    "M_R":    M_R,
                    "red":    red,
                    "R":      R,
                    "nivel":  nivel_R(R),
                })
    return hits

def badge(texto, color_map):
    c = color_map.get(str(texto).upper(), "")
    return f"{c}[{str(texto):8}]{RESET}"

def imprimir_resultados(hits, cves_sin_match, activos_sin_match):
    # Ordenar por R descendente
    hits_ord = sorted(hits, key=lambda h: (-(h["R"] or 0)))

    print("\n" + "═"*100)
    print("  INFORME DE IMPACTO CVE × INVENTARIO SERGAS  (con fórmula R)")
    print("═"*100)

    if not hits_ord:
        print("\n  ✅ Ninguna CVE coincide con activos del inventario.")
    else:
        print(f"\n  {'CVE ID':22} {'CVSS':6} {'EPSS':6} {'KEV':4} {'C_A':4} {'R':7} {'NIVEL':10}  {'Activo':20}  CPEs")
        print("  " + "─"*96)

        ultimo_nivel = None
        for h in hits_ord:
            cve   = h["cve"]
            activo = h["activo"]
            nivel  = h["nivel"]
            score  = cve.get("score3") or cve.get("score2") or "N/A"
            kev_s  = "✔" if h["kev"] else " "

            if nivel != ultimo_nivel:
                print(f"\n  ── {nivel} {'─'*78}")
                ultimo_nivel = nivel

            cpes_str = ", ".join(h["cpes"])[:35]
            print(
                f"  {cve['id']:22} {str(score):6} {h['epss']:.3f} {kev_s:4} "
                f"{h['C_A']:4} {badge(h['R'], COLOR_R)} {badge(nivel, COLOR_R)}  "
                f"{activo['nombre']:20}  {cpes_str}"
            )

        # Detalle extendido
        print("\n" + "─"*100)
        print("  DETALLE DE IMPACTOS")
        print("─"*100)
        for h in hits_ord:
            cve    = h["cve"]
            activo = h["activo"]
            score  = cve.get("score3") or cve.get("score2") or "N/A"
            print(
                f"\n  {badge(h['nivel'], COLOR_R)} {cve['id']}  "
                f"R={h['R']}  CVSS={score}  EPSS={h['epss']:.4f}  "
                f"KEV={'SÍ' if h['kev'] else 'NO'}  X={h['X']}  C_A={h['C_A']}  "
                f"[{cve.get('fuente','?')}]  {cve.get('fecha','')}"
            )
            print(f"     Fórmula  : R = ((CVSS×0.6 + EPSS×4) / 10 × X) × C_A × 10")
            print(f"              : R = (({score}×0.6 + {h['epss']:.4f}×4) / 10 × {h['X']}) × {h['C_A']} × 10 = {h['R']}")
            print(f"     Activo   : {activo['nombre']} ({activo['tipo']}) — Hoja: {activo['hoja']}")
            print(f"     Fabricante: {activo['fabricante']}  |  Modelo: {activo['modelo']}")
            print(f"     Versión  : {activo['version']}")
            print(f"     CWE      : {cve.get('cwes') or '—'}")
            print(f"     Vector   : {cve.get('vector3') or '—'}")
            print(f"     CPEs     : {', '.join(h['cpes']) or '—'}")
            desc = cve.get("desc","")
            print(f"     Descripción: {desc[:160]}{'...' if len(desc)>160 else ''}")

    # CVEs sin match
    print("\n" + "─"*100)
    print(f"  CVEs SIN COINCIDENCIA EN EL INVENTARIO ({len(cves_sin_match)})")
    print("─"*100)
    if cves_sin_match:
        for cve in cves_sin_match:
            score = cve.get("score3") or cve.get("score2") or "N/A"
            sev   = cve.get("sev3") or "?"
            print(f"  {cve['id']:22} Score:{str(score):5} {sev:10}  CPEs en NVD: {len(cve.get('cpes',[]))}")
    else:
        print("  (todas las CVEs tienen al menos un activo afectado)")

    # Activos sin match
    print("\n" + "─"*100)
    print(f"  ACTIVOS SIN CVEs DETECTADAS ({len(activos_sin_match)})")
    print("─"*100)
    for a in activos_sin_match:
        print(f"  {a['nombre']:22}  {a['fabricante']:20}  {a['modelo']}")

    # Resumen ejecutivo
    print("\n" + "═"*100)
    print("  RESUMEN EJECUTIVO")
    print("═"*100)
    total_cves      = len(set(h["cve"]["id"] for h in hits) | {c["id"] for c in cves_sin_match})
    cves_impacto    = len(set(h["cve"]["id"] for h in hits))
    activos_impacto = len(set(h["activo"]["nombre"] for h in hits))
    cnt = {n: sum(1 for h in hits if h["nivel"] == n) for n in ["CRÍTICO","ALTO","MEDIO","BAJO"]}

    kev_hits = sum(1 for h in hits if h["kev"])
    avg_epss  = (sum(h["epss"] for h in hits) / len(hits)) if hits else 0

    print(f"  Total CVEs analizadas        : {total_cves}")
    print(f"  CVEs con impacto detectado   : {cves_impacto}")
    print(f"  CVEs sin impacto             : {len(cves_sin_match)}")
    print(f"  Activos afectados            : {activos_impacto} de "
          f"{len(set(a['nombre'] for a in activos_sin_match)) + activos_impacto}")
    print(f"  Pares CVE-Activo CRÍTICO     : {COLOR_R['CRÍTICO']}{cnt['CRÍTICO']}{RESET}")
    print(f"  Pares CVE-Activo ALTO        : {COLOR_R['ALTO']}{cnt['ALTO']}{RESET}")
    print(f"  Pares CVE-Activo MEDIO       : {COLOR_R['MEDIO']}{cnt['MEDIO']}{RESET}")
    print(f"  Pares CVE-Activo BAJO        : {COLOR_R['BAJO']}{cnt['BAJO']}{RESET}")
    print(f"  Pares con exploit en KEV     : {kev_hits}")
    print(f"  EPSS medio (pares con hit)   : {avg_epss:.4f}")
    if hits:
        top = max(hits, key=lambda h: h["R"] or 0)
        print(f"  Riesgo máximo (R)            : {top['R']} → {top['cve']['id']} × {top['activo']['nombre']}")
    print("═"*100 + "\n")


def exportar_csv(hits, cves_sin_match, activos_sin_match, path_out):
    """
    Genera un CSV completo con todas las columnas necesarias para una dashboard.
    Incluye: identificación, scoring completo, fórmula R, activo, contexto.
    """
    import csv, datetime

    ahora = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")

    filas = []

    # ── Bloque 1: pares CVE × Activo (hits) ──────────────────────────────────
    for h in sorted(hits, key=lambda x: -(x["R"] or 0)):
        cve    = h["cve"]
        activo = h["activo"]
        score  = cve.get("score3") or cve.get("score2") or ""
        filas.append({
            # — Identificación —
            "cve_id":              cve["id"],
            "fecha_publicacion":   cve.get("fecha", ""),
            "fuente_datos":        cve.get("fuente", ""),
            "fecha_informe":       ahora,
            # — Descripción —
            "descripcion":         cve.get("desc", "")[:300],
            "cwe":                 cve.get("cwes", ""),
            # — Scoring CVSS —
            "cvss_score":          score,
            "cvss_severidad":      cve.get("sev3", ""),
            "cvss_vector":         cve.get("vector3", ""),
            "cvss_v2_score":       cve.get("score2", ""),
            # — EPSS —
            "epss_score":          h["epss"],
            "epss_pct":            f"{h['epss']*100:.2f}%",
            # — Exploit / KEV —
            "exploit_kev":         "SÍ" if h["kev"] else "NO",
            "factor_X":            h["X"],
            # — CPEs afectados —
            "cpes_match":          " | ".join(h["cpes"]),
            # — Activo afectado —
            "activo_nombre":       activo["nombre"],
            "activo_tipo":         activo["tipo"],
            "activo_fabricante":   activo["fabricante"],
            "activo_modelo":       activo["modelo"],
            "activo_version":      activo["version"],
            "activo_hoja":         activo["hoja"],
            # — Red —
            "red_activo":          h["red"],
            "factor_MR":           h["M_R"],
            # — Criticidad del activo —
            "criticidad_activo_CA": activo.get("criticidad", 5),
            # — Fórmula R —
            "formula_R":           (
                f"min(10,(({score}×0.6 + {h['epss']:.4f}×4)/10×{h['X']})) "
                f"× min(10,{activo.get('criticidad',5)}×{h['M_R']}) × 10"
            ),
            "puntuacion_R":        h["R"],
            "nivel_riesgo":        h["nivel"],
            # — Estado (útil para dashboard) —
            "estado":              "ACTIVO",
            "tiene_match":         "SÍ",
        })

    # ── Bloque 2: CVEs sin match (para dashboard de cobertura) ───────────────
    # for cve in cves_sin_match:
    #     score = cve.get("score3") or cve.get("score2") or ""
    #     filas.append({
    #         "cve_id":              cve["id"],
    #         "fecha_publicacion":   cve.get("fecha", ""),
    #         "fuente_datos":        cve.get("fuente", ""),
    #         "fecha_informe":       ahora,
    #         "descripcion":         cve.get("desc", "")[:300],
    #         "cwe":                 cve.get("cwes", ""),
    #         "cvss_score":          score,
    #         "cvss_severidad":      cve.get("sev3", ""),
    #         "cvss_vector":         cve.get("vector3", ""),
    #         "cvss_v2_score":       cve.get("score2", ""),
    #         "epss_score":          "",
    #         "epss_pct":            "",
    #         "exploit_kev":         "",
    #         "factor_X":            "",
    #         "cpes_match":          f"{len(cve.get('cpes',[]))} CPEs en fuente (sin match inventario)",
    #         "activo_nombre":       "",
    #         "activo_tipo":         "",
    #         "activo_fabricante":   "",
    #         "activo_modelo":       "",
    #         "activo_version":      "",
    #         "activo_hoja":         "",
    #         "criticidad_activo_CA": "",
    #         "formula_R":           "",
    #         "puntuacion_R":        "",
    #         "nivel_riesgo":        "",
    #         "estado":              "SIN_MATCH",
    #         "tiene_match":         "NO",
    #     })

    if not filas:
        print("[!] Sin datos para exportar.")
        return

    columnas = list(filas[0].keys())
    with open(path_out, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=columnas)
        writer.writeheader()
        writer.writerows(filas)

    hits_count = sum(1 for f in filas if f["tiene_match"] == "SÍ")
    print(f"[✓] CSV exportado → {path_out}")
    print(f"    {hits_count} pares CVE×Activo  |  {len(cves_sin_match)} CVEs sin match  |  {len(activos_sin_match)} activos sin CVE")
    print(f"    Columnas: {len(columnas)}  |  Filas totales: {len(filas)}")



def main():
    parser = argparse.ArgumentParser(
        description="Cruza CVEs con inventario SERGAS + EPSS + KEV + fórmula R"
    )
    parser.add_argument("xlsx_cves", help="XLSX con columna de CVE IDs")
    parser.add_argument("--inventario", default=None,
                        help="XLSX de inventario (default: SERGAS_Inventario_participantes.xlsx)")
    parser.add_argument("--api-key",   help="API key NVD (recomendada)")
    parser.add_argument("--col-cves",  default=None,
                        help="Nombre columna CVEs (default: primera columna)")
    parser.add_argument("--sin-epss",  action="store_true",
                        help="Desactivar consulta EPSS (usa E=0)")
    parser.add_argument("--sin-kev",   action="store_true",
                        help="Desactivar descarga CISA KEV (usa X=1.0 siempre)")
    parser.add_argument("--limpiar-cache", action="store_true",
                        help="Borrar caché local de CVEs antes de ejecutar")
    parser.add_argument("--csv", default=None, metavar="FICHERO.csv",
                        help="Exportar resultados a CSV para dashboard (ej: --csv resultados.csv)")
    args = parser.parse_args()

    inventario_path = args.inventario or "SERGAS_Inventario_participantes.xlsx"

    # Limpiar caché si se pide
    if args.limpiar_cache:
        import os, glob
        for f in glob.glob(f"{CACHE_FILE}*"):
            os.remove(f)
        print("[*] Caché borrada.")

    # Leer CVEs
    try:
        df = pd.read_excel(args.xlsx_cves, dtype=str)
    except Exception as e:
        print(f"Error leyendo {args.xlsx_cves}: {e}", file=sys.stderr)
        sys.exit(1)
    col = args.col_cves or df.columns[0]
    cves_ids = df[col].dropna().str.strip().str.upper().unique().tolist()
    cves_ids = [c for c in cves_ids if c.startswith("CVE-")]

    # Leer inventario
    try:
        activos = leer_inventario(inventario_path)
    except Exception as e:
        print(f"Error leyendo inventario: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"\n[+] {len(cves_ids)} CVEs  |  {len(activos)} activos en inventario")

    # EPSS (lote único, rápido)
    epss_map = {}
    if not args.sin_epss:
        print("[*] Consultando EPSS (FIRST)...", end=" ", flush=True)
        epss_map = obtener_epss(cves_ids)
        print(f"{len(epss_map)} scores obtenidos.")
    else:
        print("[!] EPSS desactivado (E=0).")

    # CISA KEV (descarga única)
    kev_set = set()
    if not args.sin_kev:
        print("[*] Descargando CISA KEV...", end=" ", flush=True)
        kev_set = obtener_cisa_kev()
        print(f"{len(kev_set)} CVEs con exploit conocido.")
    else:
        print("[!] CISA KEV desactivado (X=1.0).")

    if args.api_key:
        print(f"[✓] API key NVD presente (fallback a {DELAY_NVD_KEY}s/CVE si OSV falla).")
    else:
        print(f"[!] Sin API key NVD — si OSV falla el fallback NVD irá a {DELAY_NVD_NOKEY}s/CVE.")
    nvd_delay = DELAY_NVD_KEY if args.api_key else DELAY_NVD_NOKEY

    # ── PASO 1: Consultar CVEs — OSV primero, NVD/CIRCL solo si falla ────────
    cves_datos = []
    cached = 0
    for i, cve_id in enumerate(cves_ids, 1):
        en_cache = False
        with shelve.open(CACHE_FILE) as cache:
            en_cache = cve_id in cache
        print(f"  [{i:2}/{len(cves_ids)}] {cve_id}{'  [caché]' if en_cache else '...':10}", end=" ", flush=True)
        datos = extraer_datos(cve_id, args.api_key, nvd_delay=0 if en_cache else nvd_delay)
        cves_datos.append(datos)
        score = datos.get("score3") or datos.get("score2") or "N/A"
        sev   = datos.get("sev3") or "-"
        ncpes = len(datos.get("cpes", []))
        epss_v = epss_map.get(cve_id.upper(), "—")
        kev_v  = "KEV✔" if cve_id.upper() in kev_set else ""
        print(f"[{datos['fuente']:8}] {sev:10} Score:{score}  EPSS:{epss_v}  {kev_v}  ({ncpes} CPEs)")
        if en_cache:
            cached += 1

    if cached:
        print(f"[✓] {cached}/{len(cves_ids)} CVEs servidas desde caché local.")

    # ── PASO 2: Cruce preliminar (sin C_A aún, para saber qué activos importan)
    # hits_pre = cruzar(cves_datos, activos, epss_map, kev_set)

    # # Activos únicos con hits — deduplicados por nombre
    # nombres_afectados = {h["activo"]["nombre"] for h in hits_pre}
    # activos_afectados = []
    # vistos = set()
    # for h in hits_pre:
    #     n = h["activo"]["nombre"]
    #     if n not in vistos:
    #         activos_afectados.append(h["activo"])
    #         vistos.add(n)

    # ── PASO 3: Preguntar C_A SOLO para activos afectados ────────────────────
    # if activos_afectados:
    #     pedir_criticidad_activos(activos_afectados)
    # else:
    #     print("\n[✓] Ningún activo afectado — no se piden criticidades.")

    # # Propagar C_A a todos los objetos activo (mismo nombre → misma criticidad)
    # ca_map = {a["nombre"]: a.get("criticidad", 5) for a in activos_afectados}
    # for activo in activos:
    #     activo["criticidad"] = ca_map.get(activo["nombre"], 5)

    # ── PASO 4: Cruce final con C_A ya asignados ──────────────────────────────
    hits = cruzar(cves_datos, activos, epss_map, kev_set)
    cves_con_hit      = {h["cve"]["id"] for h in hits}
    names_con_hit     = {h["activo"]["nombre"] for h in hits}
    cves_sin_match    = [d for d in cves_datos if d["id"] not in cves_con_hit]
    activos_sin_match = [a for a in activos if a["nombre"] not in names_con_hit]

    imprimir_resultados(hits, cves_sin_match, activos_sin_match)

    if args.csv:
        exportar_csv(hits, cves_sin_match, activos_sin_match, args.csv)


if __name__ == "__main__":
    main()