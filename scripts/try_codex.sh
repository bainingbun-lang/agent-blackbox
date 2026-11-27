#!/bin/sh
# Prueba BlackBox con Codex (o con otro agente: CODEX_CMD="gemini -p").
# Uso:  sh scripts/try_codex.sh
HERE=$(cd "$(dirname "$0")/.." && pwd)
export PYTHONPATH="$HERE"
AGENT="${CODEX_CMD:-codex exec --skip-git-repo-check}"
PROMPT="${CODEX_PROMPT:-Crea un archivo llamado hola.txt con el texto hola}"
WORK=$(mktemp -d)
TRACE="$HERE/codex-test.jsonl"
REPORT="$HERE/codex-test-report.md"

command -v python3 >/dev/null || { echo "Falta python3 (pkg install python)"; exit 2; }
command -v "${AGENT%% *}" >/dev/null || { echo "No encuentro '${AGENT%% *}' en el PATH"; exit 2; }

DEEP=""
if command -v strace >/dev/null; then
  DEEP="--deep"
else
  echo "Aviso: no hay strace (pkg install strace). Se prueba sin --deep."
fi

echo "== Ejecutando: $AGENT \"$PROMPT\"  (carpeta de trabajo: $WORK)"
# shellcheck disable=SC2086
python3 -m blackbox run --capture $DEEP -t "$TRACE" -d "$WORK" -- $AGENT "$PROMPT"
echo "== Codigo de salida del agente: $?"

echo; echo "== Verificacion de la traza"
python3 -m blackbox verify "$TRACE"

echo; echo "== Que vio BlackBox (primeras 40 lineas)"
python3 -m blackbox replay "$TRACE" | cut -c1-110 | head -40

echo; echo "== Politica de ejemplo (examples/codex-policy.json)"
python3 -m blackbox check "$TRACE" "$HERE/examples/codex-policy.json"

echo; echo "== Resumen"
python3 - "$TRACE" <<'PY'
import collections, json, sys
events = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
counts = collections.Counter(e["type"] for e in events)
print(dict(counts))
for e in events:
    if e["type"] == "command" and "stdout" in e["data"]:
        d = e["data"]
        for name in ("stdout", "stderr"):
            tail = d[name].get("tail", "").strip()
            if tail:
                print(f"--- {name} del agente (final) ---")
                print(tail[-1500:])
if "capture_warning" in counts:
    print("AVISO: strace no capturo nada (ptrace bloqueado en este sistema).")
PY

echo; echo "== Archivos creados en $WORK"
ls -la "$WORK"
python3 -m blackbox report "$TRACE" -o "$REPORT" && echo "Informe: $REPORT"
