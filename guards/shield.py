"""Niezalezny audytor AST, Docstring-Guard oraz SecOps dla projektu AnonSentinel."""
import os, re, ast, glob, py_compile

def audit_project(root_dir: str) -> bool:
    """Weryfikuje skladnie, docstringi oraz brak wyciekow tokenow w calym projekcie."""
    py_files = sorted(glob.glob(os.path.join(root_dir, "**", "*.py"), recursive=True))
    secret_pats = [r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b", r"\bghp_[A-Za-z0-9]{36}\b"]
    for fp in py_files:
        py_compile.compile(fp, doraise=True)
        src = open(fp, encoding="utf-8").read()
        for pat in secret_pats:
            if re.search(pat, src):
                raise RuntimeError(f"SECURITY LEAK w {os.path.basename(fp)}")
        tree = ast.parse(src, filename=fp)
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and ast.get_docstring(node) is None:
                raise RuntimeError(f"Brak docstringa: {os.path.basename(fp)}:{node.lineno} ({node.name})")
    print(f"✅ SHIELD PASS: {len(py_files)} modułów czystych (AST + Docstring + SecOps).")
    return True

if __name__ == "__main__":
    audit_project(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
