#!/usr/bin/env python3
"""
Monitor de subdominios 'rawayana' para ticketmundo.com.ve
Fuentes:
  1) Passive DNS: AlienVault OTX, HackerTarget, RapidDNS
  2) CT logs: crt.sh, CertSpotter
  3) Sondeo DNS activo (Cloudflare DoH) sobre patrones conocidos de 'rawayana'
Envía un correo con los nuevos detectados y guarda línea base en known_subdomains.txt.
"""

import json
import logging
import os
import re
import smtplib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

import requests

# ---------------- CONFIGURACIÓN ----------------
DOMINIO = "ticketmundo.com.ve"
PALABRA_CLAVE = "rawayana"

SMTP_SERVER = os.environ.get("SMTP_SERVER", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USERNAME = os.environ.get("SMTP_USERNAME", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
DESTINATARIOS = [
    e.strip() for e in os.environ.get("EMAIL_RECIPIENTS", "").split(",") if e.strip()
]

BASELINE_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "known_subdomains.txt"
)

HEADERS = {"User-Agent": "Mozilla/5.0 (monitor-subdominios/1.0)"}

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s"
)
logger = logging.getLogger(__name__)


# ---------------- FUENTE 1: PASSIVE DNS ----------------
def consultar_otx():
    """AlienVault OTX Passive DNS (JSON, gratuito, sin API key)."""
    url = f"https://otx.alienvault.com/api/v1/indicators/domain/{DOMINIO}/passive_dns"
    try:
        r = requests.get(url, headers=HEADERS, timeout=30)
        r.raise_for_status()
        data = r.json()
        subs = set()
        for item in data.get("passive_dns", []):
            host = (item.get("hostname") or "").strip().lower()
            if host.endswith(f".{DOMINIO}") and PALABRA_CLAVE in host:
                subs.add(host)
        logger.info(f"OTX: {len(subs)} subdominios con '{PALABRA_CLAVE}'")
        return subs
    except Exception as e:
        logger.warning(f"OTX falló: {e}")
        return set()


def consultar_hackertarget():
    """HackerTarget hostsearch (texto CSV). Límite gratuito 50/día."""
    url = f"https://api.hackertarget.com/hostsearch/?q={DOMINIO}"
    try:
        r = requests.get(url, headers=HEADERS, timeout=30)
        if r.status_code == 429:
            logger.warning("HackerTarget: límite diario alcanzado (429)")
            return set()
        r.raise_for_status()
        text = r.text.strip()
        if text.lower().startswith("error") or "API count exceeded" in text:
            logger.warning(f"HackerTarget respondió: {text[:120]}")
            return set()
        subs = set()
        for line in text.splitlines():
            if "," not in line:
                continue
            host = line.split(",")[0].strip().lower()
            if host.endswith(f".{DOMINIO}") and PALABRA_CLAVE in host:
                subs.add(host)
        logger.info(f"HackerTarget: {len(subs)} subdominios con '{PALABRA_CLAVE}'")
        return subs
    except Exception as e:
        logger.warning(f"HackerTarget falló: {e}")
        return set()


def consultar_rapiddns():
    """RapidDNS (HTML, gratuito)."""
    url = f"https://rapiddns.io/subdomain/{DOMINIO}?full=1"
    try:
        r = requests.get(url, headers=HEADERS, timeout=30)
        r.raise_for_status()
        # Buscar cualquier dominio del estilo xxx.ticketmundo.com.ve en el HTML
        patron = rf"([a-zA-Z0-9._-]+\.{re.escape(DOMINIO)})"
        encontrados = set(m.lower() for m in re.findall(patron, r.text))
        subs = {s for s in encontrados if PALABRA_CLAVE in s}
        logger.info(f"RapidDNS: {len(subs)} subdominios con '{PALABRA_CLAVE}'")
        return subs
    except Exception as e:
        logger.warning(f"RapidDNS falló: {e}")
        return set()


# ---------------- FUENTE 2: CT LOGS ----------------
def consultar_crtsh():
    """crt.sh sin exclude=expired, con reintentos."""
    url = f"https://crt.sh/?q=%25.{DOMINIO}&output=json"
    for intento in range(1, 4):
        try:
            r = requests.get(url, headers=HEADERS, timeout=45)
            r.raise_for_status()
            data = r.json()
            subs = {}
            for entry in data:
                nombres = []
                nv = entry.get("name_value") or ""
                cn = entry.get("common_name") or ""
                if nv:
                    nombres.extend(nv.split("\n"))
                if cn:
                    nombres.append(cn)
                fecha = entry.get("entry_timestamp") or entry.get("not_before") or ""
                for nombre in nombres:
                    nombre = nombre.strip().lower()
                    if nombre.startswith("*."):
                        nombre = nombre[2:]
                    if (
                        nombre.endswith(f".{DOMINIO}")
                        and PALABRA_CLAVE in nombre
                    ):
                        if nombre not in subs or (fecha and fecha < subs[nombre]):
                            subs[nombre] = fecha
            logger.info(f"crt.sh: {len(subs)} subdominios con '{PALABRA_CLAVE}'")
            return subs
        except Exception as e:
            logger.warning(f"crt.sh intento {intento}/3 falló: {e}")
    return {}


# ---------------- FUENTE 3: SONDEO DNS ACTIVO (DoH) ----------------
def generar_candidatos():
    """
    Genera combinaciones típicas basadas en los patrones observados en el dominio:
    rawayana2027, preventa-rawayana27, rawayana-ve, etc.
    """
    años_4 = range(2024, 2036)
    años_2 = [str(y)[2:] for y in años_4]
    candidatos = set()
    for y4, y2 in zip(años_4, años_2):
        candidatos.update([
            f"rawayana{y4}.{DOMINIO}",
            f"rawayana{y2}.{DOMINIO}",
            f"preventa-rawayana{y2}.{DOMINIO}",
            f"preventa-rawayana{y4}.{DOMINIO}",
            f"rawayana-{y2}.{DOMINIO}",
            f"rawayana{y4}-ve.{DOMINIO}",
            f"rawayana{y2}-ve.{DOMINIO}",
            f"rawayana{y4}-int.{DOMINIO}",
            f"rawayana{y2}-int.{DOMINIO}",
        ])
    candidatos.update([
        f"rawayana.{DOMINIO}",
        f"www.rawayana.{DOMINIO}",
        f"rawayana-ve.{DOMINIO}",
        f"rawayana-int.{DOMINIO}",
        f"preventa-rawayana.{DOMINIO}",
        f"preventa.rawayana.{DOMINIO}",
        f"api.rawayana.{DOMINIO}",
    ])
    return candidatos


def _resolver_doh(subdominio):
    """Consulta Cloudflare DoH; devuelve el subdominio si resuelve (activo)."""
    url = "https://cloudflare-dns.com/dns-query"
    params = {"name": subdominio, "type": "A"}
    h = {"Accept": "application/dns-json", "User-Agent": HEADERS["User-Agent"]}
    try:
        r = requests.get(url, params=params, headers=h, timeout=10)
        if r.status_code == 200:
            data = r.json()
            if data.get("Status") == 0 and data.get("Answer"):
                return subdominio
    except Exception:
        pass
    return None


def consultar_dns_activo():
    candidatos = generar_candidatos()
    activos = set()
    with ThreadPoolExecutor(max_workers=20) as ex:
        for res in ex.map(_resolver_doh, candidatos):
            if res:
                activos.add(res)
    logger.info(f"DNS activo (DoH): {len(activos)} subdominios con '{PALABRA_CLAVE}'")
    return activos


# ---------------- LÍNEA BASE Y CORREO ----------------
def cargar_linea_base():
    try:
        with open(BASELINE_FILE, "r", encoding="utf-8") as f:
            return {
                line.strip().lower()
                for line in f
                if line.strip() and not line.strip().startswith("#")
            }
    except FileNotFoundError:
        logger.info("Línea base no encontrada. Se creará.")
        return set()


def guardar_linea_base(subdominios):
    with open(BASELINE_FILE, "w", encoding="utf-8") as f:
        f.write("# Subdominios conocidos con 'rawayana'\n")
        f.write("# Un subdominio por línea\n")
        for sub in sorted(subdominios):
            f.write(sub + "\n")
    logger.info(f"Línea base actualizada ({len(subdominios)} subdominios).")


def enviar_correo(nuevos, todos):
    if not nuevos:
        return
    if not SMTP_USERNAME or not SMTP_PASSWORD:
        logger.error("Faltan credenciales SMTP (SMTP_USERNAME/SMTP_PASSWORD).")
        return
    if not DESTINATARIOS:
        logger.error("No hay destinatarios (EMAIL_RECIPIENTS).")
        return

    lista_nuevos = sorted(nuevos)
    asunto = f"[Alerta] Nuevo subdominio con '{PALABRA_CLAVE}': {', '.join(lista_nuevos)}"
    lineas_nuevos = "\n".join(f"- {s}" for s in lista_nuevos)
    lineas_conocidos = "\n".join(f"- {s}" for s in sorted(todos))
    cuerpo = f"""Se ha detectado un nuevo subdominio con '{PALABRA_CLAVE}':

{lineas_nuevos}

Fecha de detección: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

---
Listado de subdominios ya disponibles con '{PALABRA_CLAVE}' (línea base):
{lineas_conocidos}
"""
    msg = MIMEMultipart()
    msg["From"] = SMTP_USERNAME
    msg["To"] = ", ".join(DESTINATARIOS)
    msg["Subject"] = asunto
    msg.attach(MIMEText(cuerpo, "plain", "utf-8"))

    try:
        with smtplib.SMTP(SMTP_SERVER, SMTP_PORT) as server:
            server.starttls()
            server.login(SMTP_USERNAME, SMTP_PASSWORD)
            server.send_message(msg)
        logger.info(f"Correo enviado a: {', '.join(DESTINATARIOS)}")
    except Exception as e:
        logger.error(f"Error al enviar correo: {e}")


# ---------------- MAIN ----------------
def main():
    logger.info("Iniciando ciclo de monitoreo...")

    detectados = set()
    detectados |= consultar_otx()
    detectados |= consultar_hackertarget()
    detectados |= consultar_rapiddns()

    crtsh = consultar_crtsh()
    detectados |= set(crtsh.keys())

    detectados |= consultar_dns_activo()

    logger.info(f"Total subdominios detectados con '{PALABRA_CLAVE}': {len(detectados)}")

    linea_base = cargar_linea_base()
    nuevos = detectados - linea_base

    # Actualizar línea base con la unión
    todos = linea_base | detectados
    guardar_linea_base(todos)

    if nuevos:
        logger.info(f"NUEVOS detectados: {sorted(nuevos)}")
        enviar_correo(nuevos, todos)
    else:
        logger.info("Sin subdominios nuevos. No se envía correo.")

    logger.info("Ciclo finalizado.")


if __name__ == "__main__":
    main()