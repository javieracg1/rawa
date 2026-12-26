#!/usr/bin/env python3
"""
Monitor de subdominios para ticketmundo.com.ve
Busca nuevos subdominios que contengan 'rawayana' usando crt.sh
Guarda una línea base en SQLite y envía un correo con los nuevos hallazgos.
"""

import sqlite3
import smtplib
import json
import logging
import os
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import requests

# ---------------- CONFIGURACIÓN ----------------
DOMINIO = "ticketmundo.com.ve"
PALABRA_CLAVE = "rawayana"

# Lista de destinatarios (pueden ser varios)
DESTINATARIOS = [
    "tu_correo@gmail.com",
    # "otro_correo@ejemplo.com",
]

# Configuración de Gmail (obligatorio en PythonAnywhere gratuito)
REMITENTE = "tu_correo@gmail.com"
PASSWORD_APP = "tu_contraseña_de_aplicacion_de_gmail"  # No es tu contraseña normal

# Ruta de la base de datos SQLite (se crea automáticamente)
DB_PATH = os.path.join(os.path.dirname(__file__), "subdominios.db")

# URL de la API de crt.sh
CRTSH_URL = f"https://crt.sh/?q=%25.{DOMINIO}&output=json"

# ---------------- LOGGING ----------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger(__name__)


def init_db():
    """Crea la tabla de subdominios si no existe."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS subdominios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre TEXT UNIQUE NOT NULL,
            fecha_publicacion TEXT,
            fecha_deteccion TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def obtener_subdominios_actuales():
    """
    Consulta crt.sh y devuelve un conjunto de subdominios únicos
    que coinciden con el dominio y la palabra clave.
    """
    try:
        logger.info("Consultando crt.sh...")
        response = requests.get(CRTSH_URL, timeout=30)
        response.raise_for_status()
        data = response.json()

        subdominios = set()
        for entry in data:
            # crt.sh devuelve nombres que pueden incluir comodines y múltiples dominios
            nombre = entry.get("name_value", "").lower()
            # Filtrar por el dominio y la palabra clave
            if PALABRA_CLAVE in nombre and DOMINIO in nombre:
                # Limpiar el nombre (quitar comodines, espacios, etc.)
                for sub in nombre.split("\n"):
                    sub = sub.strip().lstrip("*.").lower()
                    if sub.endswith(f".{DOMINIO}") and PALABRA_CLAVE in sub:
                        subdominios.add(sub)

        logger.info(f"Se encontraron {len(subdominios)} subdominios con '{PALABRA_CLAVE}'.")
        return subdominios

    except requests.exceptions.RequestException as e:
        logger.error(f"Error al consultar crt.sh: {e}")
        return None
    except json.JSONDecodeError as e:
        logger.error(f"Error al decodificar la respuesta JSON: {e}")
        return None


def cargar_linea_base():
    """Devuelve un conjunto con los subdominios ya conocidos."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT nombre FROM subdominios")
    existentes = {row[0] for row in cursor.fetchall()}
    conn.close()
    return existentes


def guardar_nuevos(nuevos_subdominios):
    """Inserta los nuevos subdominios en la base de datos."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    fecha_deteccion = datetime.now().isoformat()

    for sub in nuevos_subdominios:
        # La fecha de publicación no viene directamente de crt.sh de forma fiable,
        # así que usamos la fecha de detección como aproximación.
        cursor.execute(
            """
            INSERT OR IGNORE INTO subdominios (nombre, fecha_publicacion, fecha_deteccion)
            VALUES (?, ?, ?)
            """,
            (sub, fecha_deteccion, fecha_deteccion),
        )
    conn.commit()
    conn.close()
    logger.info(f"Se guardaron {len(nuevos_subdominios)} nuevos subdominios.")


def enviar_correo(nuevos, todos_conocidos):
    """Envía un correo electrónico con los nuevos subdominios."""
    if not nuevos:
        return

    asunto = f"Nuevo subdominio con '{PALABRA_CLAVE}': {', '.join(nuevos)}"

    # Cuerpo del correo
    cuerpo = f"""
    Se ha detectado un nuevo subdominio que contiene la palabra '{PALABRA_CLAVE}':

    {chr(10).join(f'- {sub}' for sub in nuevos)}

    Fecha de detección: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

    ---
    Listado de subdominios ya conocidos con '{PALABRA_CLAVE}' (para evitar falsos positivos):
    {chr(10).join(f'- {sub}' for sub in sorted(todos_conocidos))}
    """

    msg = MIMEMultipart()
    msg["From"] = REMITENTE
    msg["To"] = ", ".join(DESTINATARIOS)
    msg["Subject"] = asunto
    msg.attach(MIMEText(cuerpo, "plain", "utf-8"))

    try:
        # En PythonAnywhere gratuito, solo funciona con Gmail en el puerto 587
        with smtplib.SMTP("smtp.gmail.com", 587) as server:
            server.starttls()
            server.login(REMITENTE, PASSWORD_APP)
            server.send_message(msg)
        logger.info("Correo enviado correctamente.")
    except Exception as e:
        logger.error(f"Error al enviar el correo: {e}")


def main():
    init_db()

    # 1. Obtener subdominios actuales desde crt.sh
    actuales = obtener_subdominios_actuales()
    if actuales is None:
        logger.error("No se pudo obtener la lista de subdominios. Abortando.")
        return

    # 2. Cargar la línea base (subdominios ya conocidos)
    linea_base = cargar_linea_base()

    # 3. Calcular diferencias: subdominios nuevos que no estaban en la línea base
    nuevos = actuales - linea_base

    # 4. Guardar los nuevos en la base de datos
    if nuevos:
        guardar_nuevos(nuevos)

    # 5. Enviar correo solo si hay nuevos
    #    (Usamos 'actuales' como "todos conocidos" para el listado de contexto)
    enviar_correo(nuevos, actuales)

    logger.info("Ciclo de monitoreo finalizado.")


if __name__ == "__main__":
    main()