#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
eval2put.py — Deobfuscator otomatis (metode eval -> file_put_contents)

Perintah:
  python3 eval2put.py list  [folder]              # daftar file yang masih ada eval()
  python3 eval2put.py decode <file|folder> [out]  # decode per file, per layer

Keamanan:
  - Yang dieksekusi HANYA versi yang eval()-nya sudah dinetralkan.
  - PHP dijalankan dengan: tanpa php.ini, tanpa network, fungsi berbahaya dimatikan, timeout.
"""

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PHP_BIN   = "php"
MAX_LAYER = 15          # batas maksimal kedalaman layer
TIMEOUT   = 15          # detik per eksekusi

# Hardening saat menjalankan PHP
PHP_FLAGS = [
    "-n",
    "-d", "display_errors=0",
    "-d", "error_reporting=0",
    "-d", "allow_url_fopen=0",          # blokir akses jaringan via file_get_contents dll
    "-d", "disable_functions="
          "exec,passthru,shell_exec,system,popen,proc_open,pcntl_exec,"
          "mail,dl,symlink,link,"
          "curl_exec,curl_multi_exec,"
          "socket_create,fsockopen,pfsockopen,stream_socket_client",
]

EVAL_RE      = re.compile(r"eval\s*\(")                       # deteksi umum
EVAL_VAR_RE  = re.compile(r"eval\s*\(\s*(\$[A-Za-z0-9_]+)\s*\)\s*;")   # eval($var);
EVAL_ANY_RE  = re.compile(r"eval\s*\((.+?)\)\s*;", re.DOTALL)          # eval(expr);


def php_quote(s: str) -> str:
    """Bungkus string jadi PHP single-quote yang aman."""
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def has_eval(code: str) -> bool:
    return bool(EVAL_RE.search(code))


def neutralize(code: str, next_path: str):
    """
    Ganti semua eval(...) menjadi file_put_contents(next_path, "<?php\n" . ...).
    Return None jika tidak ada eval yang bisa dinetralkan.
    """
    target = php_quote(next_path)
    changed = False

    # Pola 1: eval($variabel);  -> paling umum di kit ini
    while True:
        new = EVAL_VAR_RE.sub(
            lambda m: f'file_put_contents({target}, "<?php\\n" . {m.group(1)});',
            code, count=1,
        )
        if new == code:
            break
        code, changed = new, True

    # Pola 2: eval(gzinflate(base64_decode($x))); atau ekspresi lain
    while True:
        m = EVAL_ANY_RE.search(code)
        if not m:
            break
        expr = m.group(1).strip()
        code = (
            code[: m.start()]
            + f'file_put_contents({target}, "<?php\\n" . ({expr}));'
            + code[m.end():]
        )
        changed = True

    return code if changed else None


def run_php(file_path: Path, cwd: Path):
    """Jalankan PHP yang sudah dinetralkan dengan hardening."""
    try:
        subprocess.run(
            [PHP_BIN] + PHP_FLAGS + [str(file_path)],
            capture_output=True,
            timeout=TIMEOUT,
            cwd=str(cwd),
        )
        return True
    except subprocess.TimeoutExpired:
        return False
    except FileNotFoundError:
        print("[!] PHP CLI tidak ditemukan. Install dulu: sudo apt install php-cli")
        sys.exit(1)


def decode_one(src: Path, outdir: Path) -> str:
    """Decode satu file, layer demi layer. Return status."""
    try:
        code = src.read_text(encoding="utf-8", errors="ignore")
    except Exception as e:
        return f"GAGAL BACA: {e}"

    if not has_eval(code):
        return "SKIP (tidak ada eval)"

    outdir.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="dump_"))

    layer = 0
    try:
        while has_eval(code) and layer < MAX_LAYER:
            layer += 1
            next_php = tmp / "next.php"
            if next_php.exists():
                next_php.unlink()

            modified = neutralize(code, str(next_php))
            if modified is None:
                print(f"      [!] layer {layer}: tidak ada pola eval yang dikenal")
                break

            run_file = tmp / "run.php"
            run_file.write_text(modified, encoding="utf-8")

            if not run_php(run_file, tmp):
                print(f"      [!] layer {layer}: timeout eksekusi")
                break

            if not next_php.exists() or next_php.stat().st_size == 0:
                print(f"      [!] layer {layer}: tidak menghasilkan output "
                      f"(kemungkinan exit/die sebelum dump)")
                break

            code = next_php.read_text(encoding="utf-8", errors="ignore")
            (outdir / f"layer{layer}.php").write_text(code, encoding="utf-8")
            print(f"      [+] layer {layer} OK ({len(code):,} byte)")

        # Simpan hasil akhir
        if not has_eval(code):
            (outdir / "FINAL_CLEAN.php").write_text(code, encoding="utf-8")
            return f"BERSIH total ({layer} layer)"
        else:
            (outdir / "PARTIAL_last.php").write_text(code, encoding="utf-8")
            return f"PARTIAL (mandek di layer {layer}, masih ada eval)"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ============================ MODE: LIST ============================

def cmd_list(root: Path):
    files = sorted(p for p in root.rglob("*.php") if p.is_file())
    hits = []

    for p in files:
        try:
            code = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        n = len(EVAL_RE.findall(code))
        if n:
            hits.append((p, n, len(code)))

    print(f"[*] Total file PHP dipindai : {len(files)}")
    print(f"[*] File yang mengandung eval: {len(hits)}")
    print("-" * 70)

    if not hits:
        print("[+] Tidak ada file dengan eval. Sudah bersih semua.")
        return

    print(f"{'FILE':<50} {'EVAL':>5} {'UKURAN':>10}")
    print("-" * 70)
    for p, n, size in hits:
        rel = p.relative_to(root) if root.is_dir() else p.name
        print(f"{str(rel):<50} {n:>5} {size:>9,} B")
    print("-" * 70)


# ============================ MODE: DECODE ============================

def cmd_decode(target: Path, outdir: Path):
    if target.is_file():
        print(f"[*] Decode file: {target}")
        dest = outdir / (target.stem + "_dump")
        status = decode_one(target, dest)
        print(f"[=] Hasil : {status}")
        print(f"[=] Folder: {dest}")
        return

    # Mode folder: hanya proses file yang ada eval-nya
    files = sorted(p for p in target.rglob("*.php") if p.is_file())
    queue = []
    for p in files:
        try:
            if has_eval(p.read_text(encoding="utf-8", errors="ignore")):
                queue.append(p)
        except Exception:
            pass

    print(f"[*] Total file PHP     : {len(files)}")
    print(f"[*] File yang di-decode: {len(queue)}")
    print("=" * 70)

    stats = {"bersih": 0, "partial": 0, "gagal": 0}

    for i, p in enumerate(queue, 1):
        rel = p.relative_to(target)
        dest = outdir / (str(rel).replace(".php", "_dump"))
        print(f"[{i}/{len(queue)}] {rel}")
        status = decode_one(p, dest)
        print(f"      [=] {status}")

        if status.startswith("BERSIH"):
            stats["bersih"] += 1
        elif status.startswith("PARTIAL"):
            stats["partial"] += 1
        else:
            stats["gagal"] += 1

    print("=" * 70)
    print("SELESAI!")
    print(f"  Bersih total : {stats['bersih']}")
    print(f"  Partial      : {stats['partial']}")
    print(f"  Gagal/skip   : {stats['gagal']}")
    print(f"  Output di    : {outdir.resolve()}")


# ============================ MAIN ============================

def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    mode = sys.argv[1].lower()

    if mode == "list":
        root = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(".")
        if not root.exists():
            print(f"[!] Path tidak ditemukan: {root}")
            sys.exit(1)
        cmd_list(root)

    elif mode == "decode":
        if len(sys.argv) < 3:
            print("Cara pakai: python3 auto_dump.py decode <file|folder> [output]")
            sys.exit(1)
        target = Path(sys.argv[2])
        outdir = Path(sys.argv[3]) if len(sys.argv) > 3 else Path("./hasil_dump")
        if not target.exists():
            print(f"[!] Path tidak ditemukan: {target}")
            sys.exit(1)
        cmd_decode(target, outdir)

    else:
        print(f"[!] Mode tidak dikenal: {mode}")
        print("Gunakan: list | decode")
        sys.exit(1)


if __name__ == "__main__":
    main()