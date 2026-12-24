"""Kolektor RSS z twardym filtrem technicznym (tylko CVE i pilne ostrzezenia o kampaniach)."""
import re, urllib.request, xml.etree.ElementTree as ET
from datetime import datetime, timezone

ALERT_TRIGGERS = ("cve-20", "uwaga na", "ostrzeżenie", "ostrzezenie", "kampania phishing", "wyciek danych", "krytyczna podatność", "podatności w oprogramowaniu", "advisory", "outage", "incident", "degraded", "investigating")

def fetch_rss(cfg: dict) -> list[dict]:
    """Pobiera wylacznie techniczne ostrzezenia i podatnosci CVE z kanalow RSS."""
    req = urllib.request.Request(cfg["url"], headers={"User-Agent": "Mozilla/5.0 AnonSentinel-CTI/3.0"})
    with urllib.request.urlopen(req, timeout=15) as r:
        root = ET.fromstring(r.read())
    out = []
    for item in root.findall(".//item")[:12]:
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or cfg["url"]).strip()
        desc = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", item.findtext("description") or "")).strip()
        blob = f"{title} {desc}".lower()
        if title and any(t in blob for t in ALERT_TRIGGERS):
            out.append({"source": cfg["name"], "role": cfg["role"], "weight": cfg["weight"], "title": title, "summary": desc[:1200], "url": link, "text": f"{title}. {desc[:1200]}", "ts": datetime.now(timezone.utc).isoformat()})
    return out
