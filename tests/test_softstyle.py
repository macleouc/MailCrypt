"""Pruebas del dibujo de las imágenes del estilo suave (sin necesidad de pantalla)."""

import struct
import unittest
import zlib

from mailcrypt import softstyle as ss


def decode(png: bytes):
    """Decodifica los PNG RGBA 8 bits sin filtro que genera softstyle → (ancho, alto, filas de píxeles)."""
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    pos, idat, w = 8, b"", 0
    while pos < len(png):
        n, kind = struct.unpack(">I4s", png[pos:pos + 8])
        data = png[pos + 8:pos + 8 + n]
        crc = struct.unpack(">I", png[pos + 8 + n:pos + 12 + n])[0]
        assert crc == zlib.crc32(kind + data) & 0xFFFFFFFF
        if kind == b"IHDR":
            w, h, depth, ctype = struct.unpack(">IIBB", data[:10])
            assert (depth, ctype) == (8, 6)
        elif kind == b"IDAT":
            idat += data
        pos += 12 + n
    raw = zlib.decompress(idat)
    stride = 1 + w * 4
    rows = []
    for y in range(h):
        line = raw[y * stride:(y + 1) * stride]
        assert line[0] == 0
        rows.append([tuple(line[1 + x * 4:5 + x * 4]) for x in range(w)])
    return w, h, rows


class RenderTests(unittest.TestCase):
    def test_rounded_corners_are_transparent_and_centre_is_filled(self):
        w, h, rows = decode(ss.render_png(18, 18, ss.rounded(18, 18, 7.5, "#2f5bea", "#2f5bea")))
        self.assertEqual((w, h), (18, 18))
        self.assertEqual(rows[0][0][3], 0)        # esquina transparente
        self.assertEqual(rows[17][17][3], 0)
        self.assertEqual(rows[9][9], (0x2f, 0x5b, 0xea, 255))  # centro opaco con el color pedido
        self.assertEqual(rows[0][9][3], 255)      # el borde recto sí se pinta

    def test_border_and_fill_differ(self):
        _w, _h, rows = decode(ss.render_png(18, 18, ss.rounded(18, 18, 6, "#ffffff", "#d5d9e0", 1.0)))
        self.assertEqual(rows[9][0][:3], (0xd5, 0xd9, 0xe0))
        self.assertEqual(rows[9][9][:3], (0xff, 0xff, 0xff))

    def test_fully_transparent_image(self):
        _w, _h, rows = decode(ss.render_png(8, 8, ss.rounded(8, 8, 4, None, None)))
        self.assertTrue(all(p[3] == 0 for r in rows for p in r))

    def test_checkbox_tick_is_white_on_accent(self):
        _w, _h, rows = decode(ss.render_png(18, 18, ss.checkbox(18, "#2f5bea", "#2f5bea", "#ffffff")))
        whites = sum(1 for r in rows for p in r if p[:3] == (255, 255, 255) and p[3] == 255)
        self.assertGreater(whites, 8)  # hay marca
        _w, _h, empty = decode(ss.render_png(18, 18, ss.checkbox(18, "#ffffff", "#b4bbc8", None)))
        self.assertEqual(empty[9][9][:3], (255, 255, 255))

    def test_png_has_valid_structure_for_tk(self):
        data = ss.render_png(10, 28, ss.rounded(10, 28, 5, "#cdd2dc", None))
        decode(data)  # comprueba firma, CRC y formato


if __name__ == "__main__":
    unittest.main()
