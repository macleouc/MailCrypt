#!/usr/bin/env bash
# Genera dist/mailcrypt_<versión>_all.deb y su huella SHA-256.
set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "Error: 'dpkg-deb' no está instalado. En Debian/Ubuntu: sudo apt install dpkg" >&2
    exit 1
fi

# Versión: argumento > mailcrypt/__init__.py
RAW_VERSION="${1:-}"
if [[ -z "$RAW_VERSION" ]]; then
    RAW_VERSION="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$ROOT_DIR/mailcrypt/__init__.py")"
fi
VERSION="${RAW_VERSION#v}"
if [[ ! "$VERSION" =~ ^[0-9][A-Za-z0-9.+~-]*$ ]]; then
    echo "Error: versión inválida para paquete Debian: '$VERSION'" >&2
    exit 1
fi

PKG_NAME="mailcrypt"
ARCH="all"
STAGE_DIR="$ROOT_DIR/build/deb/${PKG_NAME}_${VERSION}_${ARCH}"
DIST_DIR="$ROOT_DIR/dist"
OUT_DEB="$DIST_DIR/${PKG_NAME}_${VERSION}_${ARCH}.deb"

for req in mailcrypt/__init__.py mailcrypt/core.py mailcrypt/p2p.py mailcrypt/cli.py mailcrypt/gui.py \
           mailcrypt/passwords.py mailcrypt/tor_net.py mailcrypt/tailscale_net.py mailcrypt/spell.py mailcrypt/sound.py mailcrypt/softstyle.py mailcrypt/__main__.py mailcrypt/data/wordlist_es.txt README.md LICENSE; do
    if [[ ! -f "$ROOT_DIR/$req" ]]; then
        echo "Error: falta el archivo requerido '$req' en $ROOT_DIR" >&2
        [[ "$req" == "LICENSE" ]] && echo "       Copia aquí el archivo LICENSE (GPL v3) del proyecto original." >&2
        exit 1
    fi
done

rm -rf "$STAGE_DIR"
mkdir -p \
    "$STAGE_DIR/DEBIAN" \
    "$STAGE_DIR/usr/share/mailcrypt/mailcrypt/data" \
    "$STAGE_DIR/usr/bin" \
    "$STAGE_DIR/usr/share/applications" \
    "$STAGE_DIR/usr/share/icons/hicolor/256x256/apps" \
    "$STAGE_DIR/usr/share/doc/mailcrypt" \
    "$DIST_DIR"

for f in __init__ __main__ core p2p tor_net tailscale_net spell sound softstyle cli gui passwords; do
    install -m 0644 "$ROOT_DIR/mailcrypt/$f.py" "$STAGE_DIR/usr/share/mailcrypt/mailcrypt/$f.py"
done
install -m 0644 "$ROOT_DIR/mailcrypt/data/wordlist_es.txt" "$STAGE_DIR/usr/share/mailcrypt/mailcrypt/data/wordlist_es.txt"
install -m 0644 "$ROOT_DIR/README.md" "$STAGE_DIR/usr/share/doc/mailcrypt/README.md"
[[ -f "$ROOT_DIR/SECURITY.md" ]] && install -m 0644 "$ROOT_DIR/SECURITY.md" "$STAGE_DIR/usr/share/doc/mailcrypt/SECURITY.md"
install -m 0644 "$ROOT_DIR/LICENSE" "$STAGE_DIR/usr/share/doc/mailcrypt/copyright"
# Iconos: se busca en la raíz, assets/, icons/ y mailcrypt/data/ (mailcrypt.png / mailcrypt.svg).
find_asset() {
    local name="$1" d
    for d in "" assets/ icons/ mailcrypt/data/; do
        [[ -f "$ROOT_DIR/${d}${name}" ]] && { echo "$ROOT_DIR/${d}${name}"; return 0; }
    done
    return 1
}
HAS_ICON=0
if ICON_PNG="$(find_asset mailcrypt.png)"; then
    install -m 0644 "$ICON_PNG" "$STAGE_DIR/usr/share/icons/hicolor/256x256/apps/mailcrypt.png"
    # también junto al código, para el icono de la ventana de la GUI
    install -m 0644 "$ICON_PNG" "$STAGE_DIR/usr/share/mailcrypt/mailcrypt/data/mailcrypt.png"
    # copia de 48x48 para listas pequeñas (si hay ImageMagick o Pillow)
    SMALL_DIR="$STAGE_DIR/usr/share/icons/hicolor/48x48/apps"
    mkdir -p "$SMALL_DIR"
    if command -v convert >/dev/null 2>&1; then
        convert "$ICON_PNG" -resize 48x48 "$SMALL_DIR/mailcrypt.png" 2>/dev/null || true
    elif python3 -c 'import PIL' 2>/dev/null; then
        python3 -c 'import sys; from PIL import Image; Image.open(sys.argv[1]).convert("RGBA").resize((48, 48), Image.LANCZOS).save(sys.argv[2])' \
            "$ICON_PNG" "$SMALL_DIR/mailcrypt.png" 2>/dev/null || true
    fi
    [[ -f "$SMALL_DIR/mailcrypt.png" ]] || rm -rf "$STAGE_DIR/usr/share/icons/hicolor/48x48"
    HAS_ICON=1
    echo "Icono incluido: $ICON_PNG"
else
    echo "AVISO: no se encontró mailcrypt.png (raíz, assets/, icons/); el menú usará un icono genérico." >&2
fi
if ICON_SVG="$(find_asset mailcrypt.svg)"; then
    mkdir -p "$STAGE_DIR/usr/share/icons/hicolor/scalable/apps"
    install -m 0644 "$ICON_SVG" "$STAGE_DIR/usr/share/icons/hicolor/scalable/apps/mailcrypt.svg"
    HAS_ICON=1
fi

cat > "$STAGE_DIR/usr/bin/mailcrypt" << 'EOF'
#!/bin/sh
PYTHONPATH=/usr/share/mailcrypt${PYTHONPATH:+:$PYTHONPATH} exec python3 -m mailcrypt.cli "$@"
EOF
cat > "$STAGE_DIR/usr/bin/mailcrypt-gui" << 'EOF'
#!/bin/sh
PYTHONPATH=/usr/share/mailcrypt${PYTHONPATH:+:$PYTHONPATH} exec python3 -m mailcrypt.gui "$@"
EOF
chmod 0755 "$STAGE_DIR/usr/bin/mailcrypt" "$STAGE_DIR/usr/bin/mailcrypt-gui"

cat > "$STAGE_DIR/usr/share/applications/mailcrypt.desktop" << EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=MailCrypt
GenericName=Cifrado de correo y documentos
Comment=Cifra mensajes y documentos y los envía por P2P directo, sin servidor
Exec=mailcrypt-gui
$([[ $HAS_ICON -eq 1 ]] && echo "Icon=mailcrypt")
Terminal=false
StartupWMClass=mailcrypt
Categories=Utility;Security;
StartupNotify=true
EOF
chmod 0644 "$STAGE_DIR/usr/share/applications/mailcrypt.desktop"

INSTALLED_SIZE="$(du -ks "$STAGE_DIR/usr" | cut -f1)"

cat > "$STAGE_DIR/DEBIAN/control" << EOF
Package: $PKG_NAME
Version: $VERSION
Section: utils
Priority: optional
Architecture: $ARCH
Installed-Size: $INSTALLED_SIZE
Maintainer: ${MAILCRYPT_MAINTAINER:-Raul Martinez Perera <macleouc@gmail.com>}
Depends: python3 (>= 3.9), python3-tk, python3-cryptography (>= 3.4.8), tor
Recommends: pkexec | policykit-1, hunspell, hunspell-es, hunspell-en-us, sound-theme-freedesktop, pulseaudio-utils
Description: Cifrado seguro de texto y documentos, con envío P2P directo
 MailCrypt v3 cifra mensajes y documentos (AES-256-GCM, scrypt) y permite
 enviar los archivos cifrados directamente entre dos equipos mediante una
 invitación de un solo uso, sin servidor intermedio. Con Tor (servicio onion)
 no hace falta abrir puertos en el router. Incluye interfaz gráfica (Tkinter) y
 herramienta de línea de comandos (mailcrypt).
EOF
chmod 0644 "$STAGE_DIR/DEBIAN/control"

# Refresca la caché de iconos y el menú al instalar/desinstalar
for script in postinst postrm; do
    cat > "$STAGE_DIR/DEBIAN/$script" << 'HOOK'
#!/bin/sh
set -e
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor 2>/dev/null || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications 2>/dev/null || true
fi
exit 0
HOOK
    chmod 0755 "$STAGE_DIR/DEBIAN/$script"
done
chmod 0755 "$STAGE_DIR/DEBIAN"

dpkg-deb --build --root-owner-group "$STAGE_DIR" "$OUT_DEB"

if command -v sha256sum >/dev/null 2>&1; then
    (cd "$DIST_DIR" && sha256sum "$(basename "$OUT_DEB")" > "$(basename "$OUT_DEB").sha256")
fi

echo "Paquete generado correctamente: $OUT_DEB"
echo "Instálalo con: sudo apt install ./dist/$(basename "$OUT_DEB")"
