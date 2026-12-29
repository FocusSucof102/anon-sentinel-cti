from core.summarizer import extract_essence
"""Korelator CTI oparty o twarde encje (CVE, grupy APT/ransomware, botnety C2) i domeny."""
import re
from itertools import zip_longest

APT_AND_THREATS = {"killnet", "noname057", "lockbit", "apt28", "apt29", "lazarus", "sandworm", "clop", "blackcat", "alphv", "emotet", "qakbot", "pikabot", "dridex", "ransomware", "zero-day", "0day", "ddos", "breach", "exploit"}
DOMAIN_RULES = {
    "POLAND_CYBER": {"cert", "polska", "polski", "polsce", "poland", "warszawa", "blik", "mbank", "pko", "ing", "gov.pl", "orlen", "pkp"},
    "CRYPTO": {"crypto", "bitcoin", "btc", "eth", "usdt", "binance", "bybit", "bitget", "wallet", "defi", "token", "gielda", "ledger", "metamask"},
    "TRAVEL_INFRA": {"airport", "flight", "airline", "lotnisko", "loty", "strajk", "strike", "border", "granica", "rail", "kolej", "aviation"},
    "GLOBAL_MACRO": {"sanctions", "federal", "central bank", "swift", "oil", "energy", "grid", "infrastruktura", "nato", "cisco", "fortinet", "microsoft", "ivanti", "palo alto"}
}

def _extract_entities(text: str) -> set[str]:
    """Wydobywa numery CVE-YYYY-NNNN oraz znane nazwy grup APT / malware."""
    low = text.lower()
    cves = set(re.findall(r"cve-\d{4}-\d{4,7}", low))
    tokens = set(re.findall(r"[a-z0-9_-]{3,}", low))
    return cves | (tokens & APT_AND_THREATS)

def _classify_domain(text: str) -> list[str]:
    """Przypisuje alert do domen ekosystemu na podstawie calych slow."""
    tokens = set(re.findall(r"[a-zA-Z0-9ąćęłńóśźżĄĆĘŁŃÓŚŹŻ.]{2,}", text.lower()))
    tags = [dom for dom, keys in DOMAIN_RULES.items() if tokens & keys]
    return tags if tags else ["GENERAL_SEC"]

def correlate(items: list[dict]) -> list[dict]:
    """Laczy sygnaly (CLAIM) z twardymi bazami CTI (CISA KEV, Abuse.ch, CERT_PL) po encjach."""
    claims = [i for i in items if i.get("role") == "CLAIM"]
    evidences = [i for i in items if i.get("role") == "EVIDENCE"]
    reports = []
    for cl in claims:
        ent_c = _extract_entities(cl["text"])
        if not ent_c:
            continue
        matches = sorted(set(ev["source"] for ev in evidences if (ent_c & _extract_entities(ev["text"]))))
        if matches:
            reports.append({"source": cl["source"], "title": cl["title"], "summary": f"Wspólne wskaźniki: {', '.join(sorted(ent_c))} | {cl.get('summary', cl['text'][:150])}", "url": cl.get("url", ""), "status": "CONFIRMED", "admiralty": "B2 (Korelacja CTI)", "confirmed_by": matches, "domains": _classify_domain(cl["text"])})
        else:
            reports.append({"source": cl["source"], "title": cl["title"], "summary": f"Wykryte wskaźniki: {', '.join(sorted(ent_c))} | {cl.get('summary', cl['text'][:150])}", "url": cl.get("url", ""), "status": "UNVERIFIED_NOISE", "admiralty": "E5 (Sygnał Bluesky)", "confirmed_by": [], "domains": _classify_domain(cl["text"])})
    by_src = {}
    for ev in evidences:
        by_src.setdefault(ev["source"], []).append(ev)
    mixed_ev = [e for grp in zip_longest(*by_src.values()) for e in grp if e is not None]
    for ev in mixed_ev[:24]:
        doms = _classify_domain(ev["text"])
        is_noise_rw = (ev.get("source") == "Ransomware_Live" and doms == ["GENERAL_SEC"] and "(PL)" not in ev.get("title","") and "(EU)" not in ev.get("title","") and "(DE)" not in ev.get("title",""))
        st_lbl = "ARCHIVE_ONLY" if is_noise_rw else "DIRECT_EVIDENCE"
        reports.append({"source": ev["source"], "title": ev["title"], "summary": extract_essence(ev["title"], ev.get("summary") or ev["text"]), "url": ev.get("url", ""), "status": st_lbl, "admiralty": "A1 (Archiwum 100Y)" if is_noise_rw else "A1 (Zweryfikowane CTI)", "confirmed_by": [ev["source"]], "domains": doms})
    reports.sort(key=lambda r: {"CONFIRMED": 0, "DIRECT_EVIDENCE": 1, "UNVERIFIED_NOISE": 2}.get(r["status"], 9))
    return reports
