import requests
import json

DOMINIO = "ticketmundo.com.ve"
PALABRA = "rawayana"

for etiqueta, url in [
    ("SIN exclude", f"https://crt.sh/?q=%25.{DOMINIO}&output=json"),
    ("CON exclude=expired", f"https://crt.sh/?q=%25.{DOMINIO}&output=json&exclude=expired"),
]:
    print("=" * 70)
    print(f"Probando: {etiqueta}")
    try:
        r = requests.get(url, timeout=60)
        print(f"HTTP status: {r.status_code}")
        if r.status_code != 200:
            print(f"Body: {r.text[:300]}")
            continue
        data = r.json()
        print(f"Total de certificados devueltos: {len(data)}")

        # Contar subdominios únicos (sin filtrar por palabra)
        todos_subs = set()
        for entry in data:
            for sub in (entry.get("name_value") or "").split("\n"):
                sub = sub.strip().lower().lstrip("*.")
                if sub.endswith(f".{DOMINIO}"):
                    todos_subs.add(sub)

        print(f"Subdominios únicos (sin filtro de palabra): {len(todos_subs)}")
        print(f"Primeros 20 subdominios:")
        for s in sorted(todos_subs)[:20]:
            print(f"  - {s}")

        # Buscar 'rawayana' en cualquier campo de name_value
        con_palabra = [s for s in todos_subs if PALABRA in s]
        print(f"Subdominios que contienen '{PALABRA}': {len(con_palabra)}")
        for s in sorted(con_palabra):
            print(f"  ✓ {s}")

        # Buscar la palabra en TODO el JSON (por si está en otro campo)
        texto_completo = json.dumps(data).lower()
        print(f"¿La palabra '{PALABRA}' aparece en algún lugar del JSON? "
              f"{'SÍ' if PALABRA in texto_completo else 'NO'}")

    except Exception as e:
        print(f"Error: {e}")