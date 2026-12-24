"""Inteligentny ekstraktor esencji technicznej CTI (wybiera kluczowe zdania zamiast ucinac tekst)."""
import re

TECH_WEIGHTS = {
    "cve-": 5, "remote code": 5, "sql injection": 5, "authentication bypass": 5,
    "zero-day": 5, "ransomware": 4, "phishing": 4, "credential": 4, "exploit": 4,
    "podatno": 4, "aktualizacj": 4, "wyciek": 4, "kampani": 4, "krytyczn": 4,
    "allow": 3, "attacker": 3, "execute": 3, "arbitrary": 3, "version": 3,
    "wersj": 3, "atakuj": 3, "przeję": 3, "dostęp": 3, "patch": 4, "fix": 3
}

def extract_essence(title: str, raw_text: str, max_len: int = 290) -> str:
    """Wybiera 2 najbardziej tresciwe zdania z opisu i konczy je pelna kropka."""
    clean = re.sub(r"\s+", " ", (raw_text or "")).strip()
    if clean.lower().startswith(title.lower()[:30]):
        clean = clean[len(title):].lstrip(" .:-—")
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", clean) if len(s.strip()) > 25]
    if not sentences:
        return clean[:max_len].rsplit(" ", 1)[0] + "." if len(clean) > max_len else clean

    scored = []
    for idx, sent in enumerate(sentences[:8]):
        low = sent.lower()
        score = sum(w for kw, w in TECH_WEIGHTS.items() if kw in low)
        if idx == 0:
            score += 1
        scored.append((score, idx, sent))

    top = sorted(scored, key=lambda x: (-x[0], x[1]))[:2]
    top.sort(key=lambda x: x[1])
    result = " ".join(s for _, _, s in top)
    if len(result) > max_len:
        cut = result[:max_len].rsplit(" ", 1)[0].rstrip(",;:-")
        result = cut + "."
    return result
