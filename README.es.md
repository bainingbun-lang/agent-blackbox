# BlackBox

[English](README.md)

Una herramienta pequeña que registra lo que hace un agente de programación con IA
en tu máquina y te deja comprobar después que el registro no fue alterado.
También puede impedir que Claude Code haga cosas que tu política prohíbe.

```console
$ blackbox run --deep -t session.jsonl -- python agent.py
$ blackbox verify session.jsonl
valid: 13 events, complete, signatures not verified
$ blackbox check session.jsonl examples/policy.json
event 4: [write_roots] /root/.bb_demo_leak is outside ['src', 'tests']
event 7: [deny_commands] 'rm -rf build' matches '^rm -rf'
2 violation(s)
```

La escribí porque los agentes ya ejecutan comandos y editan archivos por su
cuenta, y cuando algo sale mal casi nunca hay un registro en el que se pueda
confiar. Cada evento de una traza de BlackBox lleva el hash del anterior, así que
editar o borrar algo en medio rompe la cadena y `verify` lo avisa.

## Qué se ha probado de verdad

**Claude Code es el único agente con el que esto se ha probado bien.**

- Claude Code (2.1.332), mediante hooks, en una sesión real: las llamadas
  permitidas pasaron, un `rm -rf` y una escritura fuera de la carpeta permitida
  se bloquearon antes de ejecutarse, el agente recibió el motivo y los archivos
  en disco coincidían con la traza. Fue una sola sesión corta, así que léelo como
  "funciona", no como "probado a fondo".
- Codex (0.172.0, en Android/Termux): se ejecutó una vez con `blackbox run --deep`
  en su modo de solo lectura. BlackBox registró toda la sesión y la traza se
  verificó. No se bloqueó nada y no he probado Codex con permiso de escritura.
- Gemini CLI, Aider y cualquier otro: sin probar. El wrapper debería funcionar con
  cualquier programa de línea de comandos, pero no lo he ejecutado con ellos.

El bloqueo solo existe para Claude Code. En el resto, BlackBox registra e informa
después.

## Cómo funciona

Python 3.10 o superior, sin dependencias.

- `run` ejecuta un comando y registra su código de salida, la duración, un hash y
  el final de su salida, y qué archivos del directorio de trabajo se crearon,
  cambiaron o borraron.
- `run --deep` registra además, mediante `strace` (Linux), cada programa que lanza
  el comando, cada archivo que escribe o borra en cualquier parte del sistema y
  cada intento de conexión IPv4/IPv6. Así detecta cosas que una comparación de
  antes y después no ve, como un archivo creado y borrado dentro de la misma
  ejecución.
- `hook` sirve para los hooks de Claude Code. Registra cada llamada a una
  herramienta y, si le pasas una política, bloquea las que la incumplen.
  `hook-config` imprime la configuración.
- `start`, `event` y `end` construyen una sesión a mano, para eventos que
  BlackBox no puede ver por sí solo.
- `verify`, `check`, `replay` y `report` leen una traza.

El formato de traza es JSON Lines y está descrito en `spec/TRACE_FORMAT.md`, así
que otras herramientas pueden leerlo o escribirlo.

## Uso

```console
$ python -m blackbox run -t session.jsonl -d ./project -- ./agent.sh
$ python -m blackbox run --deep -t session.jsonl -- ./agent.sh
$ BLACKBOX_KEY=secret python -m blackbox run -t signed.jsonl -- ./agent.sh
$ BLACKBOX_KEY=secret python -m blackbox verify signed.jsonl
$ python -m blackbox report session.jsonl -p examples/policy.json -o report.md
```

Cuando la salida estándar es una terminal, `run` no captura la salida, para que
los agentes interactivos sigan funcionando. `--capture` y `--no-capture` lo
cambian.

`run` registra un solo comando y cierra la traza. Para una sesión más larga,
ábrela y ciérrala tú:

```console
$ python -m blackbox start session.jsonl --note "nightly agent"
$ python -m blackbox event session.jsonl net '{"host": "api.example.com"}'
$ python -m blackbox end session.jsonl
```

Códigos de salida: `run` devuelve el del propio comando, `verify` devuelve 1 si la
traza no es válida, `check` devuelve 1 si se viola una política y 2 significa
entrada incorrecta.

Para Claude Code y el resto de agentes, mira `docs/integrations.md` (en inglés).

### Política

```json
{
  "deny_commands": ["^rm -rf", "curl .*\\| *sh"],
  "write_roots": ["src", "tests"],
  "deny_paths": [".env", "*.pem"],
  "allow_hosts": ["api.example.com"]
}
```

Todas las claves son opcionales. `deny_commands` son expresiones regulares que se
aplican a la línea de comandos. `write_roots` limita dónde pueden cambiar los
archivos (`"."` significa solo el directorio de trabajo, y `~` funciona).
`deny_paths` son patrones glob. `allow_hosts` limita las conexiones de red; con
`--deep` debe listar direcciones IP, porque es lo único que ve `strace`.

## Límites

- Observa, no hace cumplir nada, salvo en los hooks de Claude Code.
- `--deep` necesita `strace` y permiso para usar ptrace. Algunos contenedores y
  sandboxes lo bloquean. Además ralentiza el comando, se detiene en 5000 eventos
  por ejecución, ignora rutas relativas a un descriptor de directorio, y un
  proceso que esquive ptrace no se verá.
- Sin `--deep`, los cambios salen de comparar instantáneas del directorio antes y
  después, así que lo que ocurre en medio se pierde. Se omiten `.git`,
  `node_modules`, `.venv` y `__pycache__`.
- Una política con expresiones regulares sobre comandos es un cinturón de
  seguridad, no un sandbox. `^rm -rf` no detecta `cd x && rm -rf y`.
- Las firmas usan un secreto compartido (HMAC), no claves públicas. Que a una
  traza le recorten eventos del final no se puede demostrar, solo se ve como una
  traza incompleta.

## Hoja de ruta

Cosas que me gustaría hacer después, sin un orden firme: bloqueo para más agentes
que Claude Code, captura sin la sobrecarga de strace, nombres de host en lugar de
IPs, firmas con clave pública y un visor de trazas.

Si lo pruebas con otro agente, me gustaría saber qué pasó. Los cambios al formato
de traza también son bienvenidos.

## Desarrollo

```console
$ python -m unittest discover -s tests
```

## Licencia

MIT
