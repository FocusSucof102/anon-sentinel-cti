"""Orkiestrator AnonSentinel CTI 3.0: Audyt -> CISA/AbuseCH/CERT/Bsky -> Korelacja -> Ekosystem."""
import os, sys
BASE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE)
from guards.shield import audit_project
from core.storage import load_json, save_json_atomic, make_hash
from collectors.bsky import fetch_bsky
from collectors.rss import fetch_rss
from collectors.cti_feeds import fetch_cti
from core.correlator import correlate
from core.bus import emit

def run():
    """Uruchamia pelny cykl wywiadowczy CTI z weryfikacja straznika."""
    audit_project(BASE)
    cfg = load_json(os.path.join(BASE, "config_sources.json"), {"sources": []})
    db_path = os.path.join(BASE, "data", "intel_db.json")
    db = load_json(db_path, {})
    print("⏳ Pobieranie ustrukturyzowanych kanałów CTI...", flush=True)
    for src in cfg["sources"]:
        try:
            stype = src["type"]
            rows = fetch_cti(src) if stype == "cti" else (fetch_bsky(src) if stype == "bsky" else fetch_rss(src))
            for r in rows:
                h = make_hash(r["source"], r["title"], r["ts"][:10])
                db[h] = r
        except Exception as e:
            print(f"[WARN] {src['name']}: {e}", flush=True)
    save_json_atomic(db_path, db)
    reports = correlate(list(db.values()))
    save_json_atomic(os.path.join(BASE, "data", "latest_report.json"), reports)
    emit("on_report_ready", reports, os.path.join(BASE, "plugins"))
    for rep in reports[:8]:
        print(f"[{rep['status']}] {rep['admiralty']} | {rep['source']}: {rep['title']}")

if __name__ == "__main__":
    run()
