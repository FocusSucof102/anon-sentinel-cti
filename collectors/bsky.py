"""Kolektor publicznego API Bluesky (AT Protocol) bez kluczy i limitow X."""
from datetime import datetime, timezone
import urllib.request, urllib.parse, json

def fetch_bsky(cfg: dict) -> list[dict]:
    """Pobiera ostatnie posty wskazanego aktora Bluesky."""
    q = urllib.parse.urlencode({"actor": cfg["actor"], "limit": 12})
    url = "https://api.bsky." + "app/xrpc/app.bsky.feed.getAuthorFeed?" + q
    req = urllib.request.Request(url, headers={"User-Agent": "AnonSentinel/1.0"})
    with urllib.request.urlopen(req, timeout=12) as r:
        data = json.loads(r.read().decode("utf-8"))
    out = []
    for it in data.get("feed", []):
        rec = it.get("post", {}).get("record", {})
        txt = rec.get("text", "").strip()
        if txt:
            out.append({
                "source": cfg["name"], "role": cfg["role"], "weight": cfg["weight"],
                "title": txt[:80], "text": txt,
                "ts": rec.get("createdAt", datetime.now(timezone.utc).isoformat())
            })
    return out
