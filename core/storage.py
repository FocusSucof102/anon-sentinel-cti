"""Atomowy zapis JSON oraz deduplikacja wpisow po skrocie SHA-256."""
import os, json, hashlib

def make_hash(source: str, title: str, url: str) -> str:
    """Generuje unikalny identyfikator SHA-256 dla wpisu OSINT."""
    raw = f"{source}|{title}|{url}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

def load_json(path: str, default):
    """Bezpiecznie wczytuje plik JSON lub zwraca wartosc domyslna."""
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default

def save_json_atomic(path: str, data) -> None:
    """Zapisuje dane atomowo przez plik tymczasowy .tmp."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)
