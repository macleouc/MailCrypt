"""`python -m mailcrypt`: con argumentos ejecuta la CLI; sin ellos abre la interfaz gráfica."""

import sys


def _run() -> int:
    if len(sys.argv) > 1:
        from .cli import main

        return main()
    from .gui import main as gui_main

    gui_main()
    return 0


if __name__ == "__main__":
    raise SystemExit(_run())
