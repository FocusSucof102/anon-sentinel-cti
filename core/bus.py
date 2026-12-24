"""Izolowana szyna zdarzen (Event Bus) dla wtyczek OSINT."""
import os, glob, importlib.util

def emit(event_name: str, payload, plugins_dir: str = "plugins") -> list:
    """Uruchamia hook we wszystkich wtyczkach; blad jednej nie zatrzymuje reszty."""
    results = []
    if not os.path.isdir(plugins_dir):
        return results
    for fp in sorted(glob.glob(os.path.join(plugins_dir, "*.py"))):
        if os.path.basename(fp).startswith("_"):
            continue
        try:
            spec = importlib.util.spec_from_file_location("plg_" + os.path.basename(fp)[:-3], fp)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            fn = getattr(mod, event_name, None)
            if callable(fn):
                res = fn(payload)
                if res is not None:
                    results.append(res)
        except Exception as err:
            print(f"[BUS_ERR] {os.path.basename(fp)}: {err}", flush=True)
    return results
