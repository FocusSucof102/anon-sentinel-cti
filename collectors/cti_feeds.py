"""Profesjonalne kanaly CTI (CISA KEV, Abuse.ch, NVD, Ransomware.live, OpenPhish)."""
import json, urllib.request
from datetime import datetime, timezone

def fetch_cti(cfg: dict) -> list[dict]:
    """Pobiera ustrukturyzowane dane o lukach, C2, URLhaus, ransomware i phishingu."""
    url = cfg["url"]
    if cfg.get("subtype") == "nvd_crit":
        from datetime import timedelta
        s_dt = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT00:00:00.000")
        e_dt = datetime.now(timezone.utc).strftime("%Y-%m-%dT23:59:59.000")
        url += f"&pubStartDate={s_dt}&pubEndDate={e_dt}"
    req = urllib.request.Request(url, headers={"User-Agent": "AnonSentinel-CTI/3.3"})
    with urllib.request.urlopen(req, timeout=20) as r:
        raw = r.read().decode("utf-8", errors="ignore")
    out, st = [], cfg.get("subtype")
    if st == "threatfox_csv":
        for ln in [l for l in raw.splitlines() if l and not l.startswith("#")][:6]:
            cols = [c.strip("\"") for c in ln.split(",")]
            if len(cols) >= 7:
                u, threat, tags = cols[2], cols[5], cols[6]
                out.append({"source": cfg["name"], "role": "EVIDENCE", "weight": cfg["weight"], "title": f"Malware URL [{threat}]: {u[:60]}", "summary": f"Status: {cols[3]} | Tagi: {tags or 'brak'}", "url": cols[7] if len(cols) > 7 else "https://abuse.ch", "text": f"malware urlhaus {threat} {tags} {u}", "ts": datetime.now(timezone.utc).isoformat()})
        return out
    if st == "openphish":
        for u in [ln.strip() for ln in raw.splitlines() if ln.strip().startswith("http")][:6]:
            out.append({"source": cfg["name"], "role": "EVIDENCE", "weight": cfg["weight"], "title": f"Aktywny Phishing: {u[:75]}", "summary": f"Zweryfikowany adres phishingowy OpenPhish: {u[:160]}", "url": "https://openphish.com", "text": f"phishing scam credential {u}", "ts": datetime.now(timezone.utc).isoformat()})
        return out
    data = json.loads(raw)
    if st == "cisa_kev":
        for v in sorted(data.get("vulnerabilities", []), key=lambda x: x.get("dateAdded", ""), reverse=True)[:8]:
            cve = v.get("cveID", "")
            prod = f"{v.get('vendorProject', '')} {v.get('product', '')}".strip()
            desc = v.get("shortDescription", "")
            out.append({"source": cfg["name"], "role": "EVIDENCE", "weight": cfg["weight"], "title": f"[{cve}] {prod}: {v.get('vulnerabilityName', '')}"[:95], "summary": f"Dodano: {v.get('dateAdded')} | {desc}"[:1200], "url": f"https://nvd.nist.gov/vuln/detail/{cve}", "text": f"{cve} {prod} {desc}", "ts": datetime.now(timezone.utc).isoformat()})
    elif st == "feodo_c2":
        for it in (data if isinstance(data, list) else [])[:6]:
            ip, mal, ctry = it.get("ip_address", ""), it.get("malware", "Botnet C2"), it.get("country", "??")
            out.append({"source": cfg["name"], "role": "EVIDENCE", "weight": cfg["weight"], "title": f"Aktywny C2 [{mal}]: {ip} ({ctry})", "summary": f"Port: {it.get('port')} | Status: {it.get('status')} | Ostatnio: {it.get('last_online')}", "url": "https://abuse.ch", "text": f"malware c2 botnet {mal} {ip} {ctry}", "ts": datetime.now(timezone.utc).isoformat()})
    elif st == "urlhaus":
        for it in (data.get("urls") or [])[:6]:
            u, threat = it.get("url", ""), it.get("threat", "malware")
            tags = ", ".join(it.get("tags") or [])
            out.append({"source": cfg["name"], "role": "EVIDENCE", "weight": cfg["weight"], "title": f"Malware URL [{threat}]: {u[:65]}", "summary": f"Status: {it.get('url_status')} | Tagi: {tags or 'brak'}", "url": it.get("urlhaus_reference", "https://abuse.ch"), "text": f"malware urlhaus {threat} {tags} {u}", "ts": datetime.now(timezone.utc).isoformat()})
    elif st == "nvd_crit":
        for item in (data.get("vulnerabilities") or [])[:6]:
            c = item.get("cve", {})
            cid = c.get("id", "")
            descs = [d.get("value", "") for d in c.get("descriptions", []) if d.get("lang") == "en"]
            desc = descs[0] if descs else ""
            out.append({"source": cfg["name"], "role": "EVIDENCE", "weight": cfg["weight"], "title": f"[CRITICAL] {cid}: {desc[:75]}", "summary": desc[:1200], "url": f"https://nvd.nist.gov/vuln/detail/{cid}", "text": f"{cid} critical vulnerability {desc}", "ts": datetime.now(timezone.utc).isoformat()})
    elif st == "ransomware":
        for it in (data if isinstance(data, list) else [])[:6]:
            grp = it.get("group_name", "Ransomware")
            victim = it.get("victim") or it.get("post_title") or "Nieujawniony cel"
            ctry = it.get("country", "??")
            out.append({"source": cfg["name"], "role": "EVIDENCE", "weight": cfg["weight"], "title": f"Ransomware [{grp}]: {victim[:65]} ({ctry})", "summary": f"Opublikowano: {(it.get('discovered') or it.get('published') or 'dzisiaj')[:16]} | Kraj: {ctry}", "url": "https://ransomware.live", "text": f"ransomware breach leak {grp} {victim} {ctry}", "ts": datetime.now(timezone.utc).isoformat()})
    return out
