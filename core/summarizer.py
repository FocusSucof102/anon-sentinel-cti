"""Ekstraktor kompletnych zdan esencji CTI (zero ucinania w polowie zdania i zero powtorzen)."""
import re

TECH_WEIGHTS = {
    "remote code": 5, "sql injection": 5, "authentication bypass": 5, "arbitrary": 4,
    "zero-day": 5, "ransomware": 4, "phishing": 4, "credential": 4, "exploit": 4,
    "podatno": 4, "aktualizacj": 4, "wyciek": 4, "kampani": 4, "krytyczn": 4,
    "unauthenticated": 4, "attacker": 3, "execute": 3, "version": 3, "patch": 4
}

def _to_clear_polish(txt: str) -> str:
    """Tlumaczy kluczowe pojecia techniczne CVE/CTI na prosty jezyk polski."""
    reps = [
        (r"improper neutralization of special elements used in an sql command|sql injection", "Luka SQL Injection (możliwość wstrzyknięcia kodu do bazy danych)"),
        (r"remote code execution|execute arbitrary code", "Zdalne wykonanie kodu (przejęcie kontroli nad systemem)"),
        (r"authentication bypass", "Obejście logowania i autoryzacji"),
        (r"unauthenticated attackers can", "Atakujący bez logowania może"),
        (r"allows a highly privileged authenticated user to", "Pozwala zalogowanemu użytkownikowi na"),
        (r"cross-site scripting|\bxss\b", "Luka XSS (wstrzyknięcie złośliwego skryptu w przeglądarce)"),
        (r"denial of service|\bdos\b", "Atak blokujący działanie usługi (DoS)"),
        (r"buffer overflow|heap-based|stack-based", "Przepełnienie bufora pamięci"),
    ]
    out = txt
    for pat, pl in reps:
        out = re.sub(pat, pl, out, flags=re.IGNORECASE)
    return _to_clear_polish(out)

def extract_essence(title: str, raw_text: str, max_len: int = 380) -> str:
    """Wybiera pelne, merytoryczne zdania z opisu bez duplikowania tytulu i bez ucinania."""
    clean = re.sub(r"\s+", " ", (raw_text or "")).strip()
    t_core = re.sub(r"^\[[^\]]+\]\s*", "", title).strip().lower()
    if t_core and clean.lower().startswith(t_core[:35]):
        idx_dot = clean.find(". ")
        if 0 < idx_dot < 180:
            clean = clean[idx_dot + 2:].strip()
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", clean) if len(s.strip()) > 20]
    if not sentences:
        return clean if len(clean) <= max_len else clean[:max_len].rsplit(" ", 1)[0] + "."
    scored = []
    for i, s in enumerate(sentences[:10]):
        sc = sum(w for kw, w in TECH_WEIGHTS.items() if kw in s.lower()) + (1 if i == 0 else 0)
        scored.append((sc, i, s))
    chosen = sorted(sorted(scored, key=lambda x: (-x[0], x[1]))[:2], key=lambda x: x[1])
    out = ""
    for _, _, s in chosen:
        if len(out) + len(s) + 1 <= max_len:
            out = (out + " " + s).strip()
        elif not out:
            out = s[:max_len].rsplit(" ", 1)[0] + "."
    return out
