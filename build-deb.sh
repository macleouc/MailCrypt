#!/usr/bin/env bash
set -euo pipefail
umask 022

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v dpkg-deb >/dev/null 2>&1; then
    echo "Error: 'dpkg-deb' no está instalado. Instálalo en Debian/Ubuntu con: sudo apt install dpkg" >&2
    exit 1
fi

RAW_VERSION="${1:-}"
if [[ -z "$RAW_VERSION" ]]; then
    if command -v git >/dev/null 2>&1 && git -C "$ROOT_DIR" rev-parse --git-dir >/dev/null 2>&1; then
        RAW_VERSION="$(git -C "$ROOT_DIR" describe --tags --abbrev=0 2>/dev/null || echo "2.0.0")"
    else
        RAW_VERSION="2.0.0"
    fi
fi

# Normaliza etiquetas tipo v2.0.0 -> 2.0.0 y valida formato Debian básico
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

for req in crypto_mail_core.py mailcrypt_cli.py mailcrypt_gui.py mailcrypt.png LICENSE README.md; do
    if [[ ! -f "$ROOT_DIR/$req" ]]; then
        echo "Error: falta el archivo requerido '$req' en $ROOT_DIR" >&2
        exit 1
    fi
done

rm -rf "$STAGE_DIR"
mkdir -p \
    "$STAGE_DIR/DEBIAN" \
    "$STAGE_DIR/usr/share/mailcrypt" \
    "$STAGE_DIR/usr/bin" \
    "$STAGE_DIR/usr/share/applications" \
    "$STAGE_DIR/usr/share/icons/hicolor/256x256/apps" \
    "$STAGE_DIR/usr/share/doc/mailcrypt" \
    "$DIST_DIR"

install -m 0644 "$ROOT_DIR/crypto_mail_core.py" "$STAGE_DIR/usr/share/mailcrypt/crypto_mail_core.py"
install -m 0755 "$ROOT_DIR/mailcrypt_cli.py" "$STAGE_DIR/usr/share/mailcrypt/mailcrypt_cli.py"
install -m 0755 "$ROOT_DIR/mailcrypt_gui.py" "$STAGE_DIR/usr/share/mailcrypt/mailcrypt_gui.py"
install -m 0644 "$ROOT_DIR/mailcrypt.png" "$STAGE_DIR/usr/share/icons/hicolor/256x256/apps/mailcrypt.png"
install -m 0644 "$ROOT_DIR/README.md" "$STAGE_DIR/usr/share/doc/mailcrypt/README.md"
install -m 0644 "$ROOT_DIR/LICENSE" "$STAGE_DIR/usr/share/doc/mailcrypt/copyright"

cat > "$STAGE_DIR/usr/bin/mailcrypt" << 'EOF'
#!/bin/sh
exec python3 /usr/share/mailcrypt/mailcrypt_cli.py "$@"
EOF
chmod 0755 "$STAGE_DIR/usr/bin/mailcrypt"

cat > "$STAGE_DIR/usr/bin/mailcrypt-gui" << 'EOF'
#!/bin/sh
exec python3 /usr/share/mailcrypt/mailcrypt_gui.py "$@"
EOF
chmod 0755 "$STAGE_DIR/usr/bin/mailcrypt-gui"

cat > "$STAGE_DIR/usr/share/applications/mailcrypt.desktop" << 'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=MailCrypt
GenericName=Cifrado de correo y documentos
Comment=Cifra y descifra mensajes de correo y documentos (.mcrypt) con AES-256-GCM
Exec=mailcrypt-gui
Icon=mailcrypt
Terminal=false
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
Maintainer: MailCrypt Contributors <noreply@github.com>
Depends: python3 (>= 3.9), python3-tk, python3-cryptography
Description: Cifrado seguro de texto y documentos para correo electrónico
 MailCrypt v2 permite cifrar y descifrar mensajes de texto (bloques ASCII
 para correo) y archivos binarios (.mcrypt) mediante AES-256-GCM y
 derivación de clave PBKDF2-HMAC-SHA256. Incluye interfaz gráfica (Tkinter)
 y herramienta de línea de comandos (mailcrypt).
EOF
chmod 0644 "$STAGE_DIR/DEBIAN/control"
chmod 0755 "$STAGE_DIR/DEBIAN"

dpkg-deb --build --root-owner-group "$STAGE_DIR" "$OUT_DEB"

if command -v sha256sum >/dev/null 2>&1; then
    (
        cd "$DIST_DIR"
        sha256sum "$(basename "$OUT_DEB")" > "$(basename "$OUT_DEB").sha256"
    )
fi

echo "Paquete generado correctamente: $OUT_DEB"
echo "Instálalo con: sudo apt install ./$(realpath --relative-to="$ROOT_DIR" "$OUT_DEB")"
