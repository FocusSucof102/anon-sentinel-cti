"""Profesjonalne kanaly CTI (CISA KEV JSON oraz Abuse.ch Botnet C2) bez szumu publicystycznego."""
import json, urllib.request
from datetime import datetime, timezone

def fetch_cti(cfg: dict) -> list[dict]:
    """Pobiera ustrukturyzowane dane o aktywnie wykorzystywanych lukach lub serwerach C2."""
    req = urllib.request.Request(cfg["url"], headers={"User-Agent": "AnonSentinel-CTI/3.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        data = json.loads(r.read().decode("utf-8"))
    out = []
    if cfg.get("subtype") == "cisa_kev":
        vulns = sorted(data.get("vulnerabilities", []), key=lambda x: x.get("dateAdded", ""), reverse=True)[:8]
        for v in vulns:
            cve = v.get("cveID", "")
            prod = f"{v.get('vendorProject', '')} {v.get('product', '')}".strip()
            desc = v.get("shortDescription", "")
            out.append({"source": cfg["name"], "role": "EVIDENCE", "weight": cfg["weight"], "title": f"[{cve}] {prod}: {v.get('vulnerabilityName', '')}"[:95], "summary": f"Dodano: {v.get('dateAdded')} | {desc}"[:220], "url": f"https://nist.gov{cve}", "text": f"{cve} {prod} {desc}", "ts": datetime.now(timezone.utc).isoformat()})
    elif cfg.get("subtype") == "feodo_c2":
        items = data if isinstance(data, list) else []
        for it in items[:6]:
            ip = it.get("ip_address", "")
            mal = it.get("malware", "Botnet C2")
            country = it.get("country", "??")
            out.append({"source": cfg["name"], "role": "EVIDENCE", "weight": cfg["weight"], "title": f"Aktywny C2 [{mal}]: {ip} ({country})", "summary": f"Port: {it.get('port')} | Status: {it.get('status')} | Ostatnio: {it.get('last_online')}", "url": "https://abuse.ch", "text": f"malware c2 botnet {mal} {ip} {country}", "ts": datetime.now(timezone.utc).isoformat()})
    return out
