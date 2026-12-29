"""Wtyczka Telegrama dla AnonSentinel: pasek postepu na zywo, tryb 24/7 oraz eksport kodu."""
import os, re, sys, json, time, hashlib, threading, subprocess, urllib.request
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SENT_DB = os.path.join(BASE_DIR, "data", "sent_alerts.json")
REP_DB = os.path.join(BASE_DIR, "data", "latest_report.json")

def _load_tg_cfg() -> dict:
    """Wczytuje token i chat_id z lokalnego pliku tg_config.json."""
    path = os.path.join(BASE_DIR, "tg_config.json")
    if os.path.exists(path):
        try:
            d = json.load(open(path, encoding="utf-8-sig"))
            if d.get("token") and d.get("chat_id") and "WKLEJ" not in d["token"]:
                return {"token": str(d["token"]).strip(), "chat_id": str(d["chat_id"]).strip()}
        except Exception: pass
    return {}

def _tg_url(tok: str, m: str) -> str:
    """Buduje adres URL Telegram Bot API."""
    return "https://" + "api." + f"telegram.org/bot{tok}/{m}"

def _tg_post(tok: str, m: str, payload: dict) -> dict:
    """Wysyla zadanie JSON do Telegram Bot API."""
    req = urllib.request.Request(_tg_url(tok, m), data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode("utf-8"))

def _menu_kb() -> dict:
    """Zwraca klawiature menu bota."""
    return {"inline_keyboard": [[{"text": "🛰️ Skanuj OSINT", "callback_data": "sentinel_run_scan"}, {"text": "📊 Status", "callback_data": "sentinel_status"}], [{"text": "📦 Pobierz wszystkie pliki (TXT)", "callback_data": "sentinel_export_code"}]]}

def build_code_bundle() -> tuple[str, int]:
    """Sklada wszystkie pliki projektu w bezpieczny plik TXT."""
    out_path = os.path.join(BASE_DIR, "anon_sentinel_kod.txt")
    parts, count = ["=== ANONSENTINEL 2.0 ==="], 0
    for root, dirs, files in os.walk(BASE_DIR):
        dirs[:] = [d for d in sorted(dirs) if d not in ("__pycache__", ".git", "data")]
        for fn in sorted(files):
            if fn.endswith((".py", ".json", ".md", ".sh")) and "tg_config" not in fn.lower():
                fp = os.path.join(root, fn)
                raw = re.sub(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b", "[REDACTED]", open(fp, encoding="utf-8", errors="ignore").read())
                parts.append(f"==> PLIK: {os.path.relpath(fp, BASE_DIR)} <==\n{raw}")
                count += 1
    full_txt = "\n\n".join(parts)
    open(out_path, "w", encoding="utf-8").write(full_txt)
    if os.path.isdir("/storage/emulated/0/Download"):
        try: open("/storage/emulated/0/Download/anon_sentinel_kod.txt", "w", encoding="utf-8").write(full_txt)
        except Exception: pass
    return out_path, count

def send_code_bundle_tg(tok: str, cid: str) -> None:
    """Zapisuje zrzut do Download (termux-media-scan) i wysyla go na Telegram przez requests."""
    import shutil, subprocess, requests
    bp, cnt = build_code_bundle()
    dl_p = "/storage/emulated/0/Download/anon_sentinel_kod.txt"
    try:
        shutil.copy2(bp, dl_p)
        subprocess.run(["termux-media-scan", dl_p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass
    try:
        with open(bp, "rb") as fb:
            requests.post(
                _tg_url(tok, "sendDocument"),
                data={"chat_id": cid, "caption": f"📦 AnonSentinel — pełny zrzut ({cnt} plików, {os.path.getsize(bp)//1024} KB)"},
                files={"document": ("anon_sentinel_kod.txt", fb, "text/plain")},
                timeout=30
            )
    except Exception as exc:
        _tg_post(tok, "sendMessage", {"chat_id": cid, "text": f"⚠️ Błąd wysyłki pliku (zapisano w Download): {exc}"})


def _run_scan_with_progress(tok: str, cid: str) -> None:
    """Uruchamia skan OSINT w watku i aktualizuje pasek postepu na zywo w jednej wiadomosci."""
    res = _tg_post(tok, "sendMessage", {"chat_id": cid, "text": "⏳ <b>Skanowanie źródeł OSINT...</b>\n<code>[██░░░░░░░░] 20%</code> Audyt strażnika AST...", "parse_mode": "HTML"})
    mid = res.get("result", {}).get("message_id")
    proc = subprocess.Popen([sys.executable, os.path.join(BASE_DIR, "main.py")])
    steps = [
        ("<code>[█████░░░░░] 50%</code> Pobieranie kanałów RSS (CERT_PL, Niebezpiecznik, ZTS)...", 1.2),
        ("<code>[████████░░] 80%</code> Pobieranie API Bluesky & korelacja A1/B2...", 1.5),
    ]
    for label, delay in steps:
        if proc.poll() is not None:
            break
        time.sleep(delay)
        if mid:
            try: _tg_post(tok, "editMessageText", {"chat_id": cid, "message_id": mid, "text": f"⏳ <b>Skanowanie źródeł OSINT...</b>\n{label}", "parse_mode": "HTML"})
            except Exception: pass
    proc.wait(timeout=35)
    reps = json.load(open(REP_DB, encoding="utf-8")) if os.path.exists(REP_DB) else []
    a1_b2 = [r for r in reps if r.get("status") in ("CONFIRMED", "DIRECT_EVIDENCE")]
    lines = [f"✅ <b>Skan zakończony ({datetime.now().strftime('%H:%M:%S')})</b>\n<code>[██████████] 100%</code> Zweryfikowane alerty A1/B2: <b>{len(a1_b2)}</b>\n"]
    for r in a1_b2[:6]:
        s = (r.get("summary") or "").replace("<", "").replace(">", "")[:280]
        u = r.get("url") or ""
        lnk = f" (<a href=\"{u}\">Czytaj</a>)" if u.startswith("http") else ""
        lines.append(f"🛡️ <b>[{str(r.get('source','')).replace('_',' ')}]</b> <b>{r.get('title', '')[:85]}</b>{lnk}\n<i>{s}...</i>\n")
    if mid:
        _tg_post(tok, "editMessageText", {"chat_id": cid, "message_id": mid, "text": "\n".join(lines), "parse_mode": "HTML", "disable_web_page_preview": True, "reply_markup": _menu_kb()})

def on_report_ready(reports: list, plugins_dir: str = "") -> None:
    """Wysyla na Telegrama nowe alerty A1 i B2 wykryte w cyklu automatycznym."""
    cfg = _load_tg_cfg()
    if not cfg: return
    tok, cid = cfg["token"], cfg["chat_id"]
    sent = set(json.load(open(SENT_DB, encoding="utf-8"))) if os.path.exists(SENT_DB) else set()
    fresh = []
    for rep in (reports or []):
        if rep.get("status") not in ("CONFIRMED", "DIRECT_EVIDENCE"): continue
        rid = hashlib.sha256(f"{rep.get('source')}|{rep.get('title')}".encode("utf-8")).hexdigest()[:16]
        if rid not in sent:
            sent.add(rid); fresh.append(rep)
    if not fresh: return
    os.makedirs(os.path.dirname(SENT_DB), exist_ok=True)
    json.dump(sorted(sent)[-500:], open(SENT_DB, "w", encoding="utf-8"), indent=2)
    lines = [f"🚨 <b>ANON SENTINEL — NOWE ALERTY ({datetime.now().strftime('%H:%M')})</b>\n"]
    for rep in fresh[:8]:
        lines.append(f"{'🚨' if rep.get('status')=='CONFIRMED' else '🛡️'} <b>[{rep.get('admiralty','')}]</b> <b>{str(rep.get('source','')).replace('_',' ')}</b> ({', '.join(rep.get('domains',[]))}):\n{rep.get('title','')[:130]}\n")
    _tg_post(tok, "sendMessage", {"chat_id": cid, "text": "\n".join(lines), "parse_mode": "HTML", "disable_web_page_preview": True, "reply_markup": _menu_kb()})

def poll_forever() -> None:
    """Petla Telegrama + harmonogram skanu co 30 minut."""
    cfg = _load_tg_cfg()
    if not cfg: return
    tok, cid = cfg["token"], cfg["chat_id"]
    threading.Thread(target=lambda: [time.sleep(1800) or subprocess.run([sys.executable, os.path.join(BASE_DIR, "main.py")]) for _ in iter(int, 1)], daemon=True).start()
    _tg_post(tok, "sendMessage", {"chat_id": cid, "text": "🛰️ <b>AnonSentinel 2.0 aktywny (Bluesky + RSS, skan co 30m)!</b>", "parse_mode": "HTML", "disable_web_page_preview": True, "reply_markup": _menu_kb()})
    off = 0
    while True:
        try:
            data = json.loads(urllib.request.urlopen(_tg_url(tok, f"getUpdates?offset={off}&timeout=20"), timeout=25).read().decode("utf-8"))
            for upd in data.get("result", []):
                off = upd["update_id"] + 1
                cb = upd.get("callback_query")
                if cb and str((cb.get("message") or {}).get("chat", {}).get("id", "")) == cid:
                    cd = cb.get("data", "")
                    _tg_post(tok, "answerCallbackQuery", {"callback_query_id": cb["id"]})
                    if cd == "sentinel_export_code": send_code_bundle_tg(tok, cid)
                    elif cd == "sentinel_run_scan": threading.Thread(target=_run_scan_with_progress, args=(tok, cid), daemon=True).start()
                    elif cd == "sentinel_status":
                        cnt = len(json.load(open(SENT_DB))) if os.path.exists(SENT_DB) else 0
                        _tg_post(tok, "sendMessage", {"chat_id": cid, "text": f"📊 <b>STATUS:</b> 24/7 ON (Bluesky + RSS) | Zapisane alerty: <b>{cnt}</b>", "parse_mode": "HTML", "disable_web_page_preview": True, "reply_markup": _menu_kb()})
                msg = upd.get("message")
                if msg and str((msg.get("chat") or {}).get("id", "")) == cid:
                    txt = (msg.get("text") or "").strip().lower()
                    if txt in ("/kod", "/pobierz"): send_code_bundle_tg(tok, cid)
                    elif txt == "/skan": threading.Thread(target=_run_scan_with_progress, args=(tok, cid), daemon=True).start()
                    else: _tg_post(tok, "sendMessage", {"chat_id": cid, "text": "🛰️ <b>Panel AnonSentinel 2.0</b>", "parse_mode": "HTML", "disable_web_page_preview": True, "reply_markup": _menu_kb()})
        except Exception: time.sleep(3)

if __name__ == "__main__":
    poll_forever()
