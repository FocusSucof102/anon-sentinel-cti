"""Wtyczka publikujaca alerty OSINT do szyny ~/.ecosystem/ oraz kokpitu NEXUS."""
import os, json
from datetime import datetime, timezone

def _append_nexus_feed(eco_dir: str, top_alerts: list[dict]) -> None:
    """Dopisuje najnowsze alerty A1/B2 do wspoldzielonego strumienia NEXUS."""
    if not top_alerts:
        return
    feed_path = os.path.join(eco_dir, "nexus_alerts_feed.json")
    rows = json.load(open(feed_path, encoding="utf-8")) if os.path.exists(feed_path) else []
    seen = {r.get("title", "") for r in rows}
    ts_str = datetime.now().strftime("%d.%m %H:%M")
    for al in top_alerts[:4]:
        title = f"[{al.get('status')}] {al.get('source')}: {al.get('title', '')}"[:120]
        if title not in seen:
            rows.append({"ts": ts_str, "project": "ANON_SENTINEL", "title": title, "detail": f"Admiralty: {al.get('admiralty')} | Domeny: {', '.join(al.get('domains', []))}"[:220], "level": "WARN" if al.get("status") == "CONFIRMED" else "INFO"})
    tmp = feed_path + ".tmp"
    json.dump(rows[-30:], open(tmp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    os.replace(tmp, feed_path)

def on_report_ready(reports: list[dict]) -> str:
    """Zapisuje podsumowanie domenowe dla GENESIS, MERCURIUS, VIATOR oraz NEXUS."""
    eco_dir = os.path.join(os.path.expanduser("~"), ".ecosystem")
    os.makedirs(eco_dir, exist_ok=True)
    actionable = [r for r in reports if r.get("status") in ("CONFIRMED", "DIRECT_EVIDENCE")]
    by_dom = {d: len([r for r in actionable if d in r.get("domains", [])]) for d in ("CRYPTO", "TRAVEL_INFRA", "POLAND_CYBER", "GLOBAL_MACRO")}
    out = {"producer": "anon_sentinel", "updated_at_utc": datetime.now(timezone.utc).isoformat(), "total_items": len(reports), "actionable_count": len(actionable), "by_domain": by_dom, "alerts": actionable[:15]}
    tmp = os.path.join(eco_dir, "osint_threat_bridge.json.tmp")
    json.dump(out, open(tmp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    os.replace(tmp, os.path.join(eco_dir, "osint_threat_bridge.json"))
    _append_nexus_feed(eco_dir, actionable)
    return f"Ecosystem bridge updated ({len(actionable)} actionable)"
