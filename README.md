# eval2put

Automated multi-layer PHP `eval()` deobfuscator that intercepts unpacked payloads at runtime by rewriting `eval(...)` into `file_put_contents(...)` under hardened PHP CLI execution.

## Features
- **Layer-by-layer unpacking:** Iteratively rewrites `eval(...)` calls and captures each decoded layer up to `MAX_LAYER` (default: `15`).
- **Batch & single-file modes:** Scan folders for `eval()` usage with `list`, or deobfuscate a single file / entire directory with `decode`.
- **Hardened PHP CLI execution:** Runs modified scripts in an isolated temporary directory using `php -n` (no `php.ini`), `allow_url_fopen=0`, disabled dangerous/network functions, and a per-execution timeout.

## Requirements
- Python 3
- PHP CLI (`php`) installed on the system (e.g., `sudo apt install php-cli`)

## Usage

```bash
# List PHP files containing eval()
python3 eval2put.py list [folder]

# Decode a single file or an entire folder
python3 eval2put.py decode <file|folder> [output_dir]
