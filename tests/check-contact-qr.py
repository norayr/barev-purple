#!/usr/bin/env python3
"""Check contact URI fixtures and QR symbols against an independent encoder."""
import argparse
import ctypes
import io
from pathlib import Path
import random
from urllib.parse import quote

from PIL import Image
import qrcode
from qrcode.util import MODE_8BIT_BYTE, QRData

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("plugin")
parser.add_argument("--decode", action="store_true", help="also decode images with zxing-cpp")
args = parser.parse_args()
if args.decode:
    import zxingcpp

plugin = ctypes.CDLL(str(Path(args.plugin).resolve()))
plugin.barev_contact_payload.argtypes = [ctypes.c_char_p, ctypes.c_uint, ctypes.c_char_p]
plugin.barev_contact_payload.restype = ctypes.c_void_p
plugin.barev_contact_qr_png.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)]
plugin.barev_contact_qr_png.restype = ctypes.c_void_p
plugin.g_free.argtypes = [ctypes.c_void_p]
checks = 0


def check(value):
    global checks
    checks += 1
    assert value, f"QR check {checks} failed"


def payload(address, port, key):
    pointer = plugin.barev_contact_payload(address, port, key)
    if not pointer:
        return None
    try:
        return ctypes.string_at(pointer).decode()
    finally:
        plugin.g_free(pointer)


def png(text):
    length = ctypes.c_size_t(999)
    pointer = plugin.barev_contact_qr_png(text, ctypes.byref(length))
    if not pointer:
        check(length.value == 0)
        return None
    try:
        return ctypes.string_at(pointer, length.value)
    finally:
        plugin.g_free(pointer)


def reference(address, port, key):
    return f"barev://contact/v1/{quote(address, safe='-._~')}?port={port}&key={key.lower()}"


def symbol(text):
    data = png(text.encode())
    check(data is not None and data.startswith(b"\x89PNG\r\n\x1a\n"))
    image = Image.open(io.BytesIO(data)).convert("RGB")
    width, height = image.size
    check(width == height and width % 4 == 0)
    # Every QR module is a solid 4x4 square; all RGB channels are equal.
    pixels = image.load()
    grid = []
    for y in range(0, height, 4):
        row = []
        for x in range(0, width, 4):
            color = pixels[x, y]
            check(color in ((0, 0, 0), (255, 255, 255)))
            check(all(pixels[x+dx, y+dy] == color for dy in range(4) for dx in range(4)))
            row.append(color == (0, 0, 0))
        grid.append(row)
    check(not any(any(row) for row in grid[:4]+grid[-4:]))
    check(not any(any(row[:4]+row[-4:]) for row in grid))
    version = (width//4-8-17)//4
    check(1 <= version <= 40 and width//4 == 17+4*version+8)
    matches = []
    for mask in range(8):
        qr = qrcode.QRCode(version=version, error_correction=qrcode.constants.ERROR_CORRECT_M,
                           box_size=4, border=4, mask_pattern=mask)
        qr.add_data(QRData(text.encode(), mode=MODE_8BIT_BYTE), optimize=0)
        qr.make(fit=False)
        if qr.get_matrix() == grid:
            matches.append(mask)
    check(len(matches) == 1)
    if args.decode:
        for scanned in (image, image.rotate(90)):
            result = zxingcpp.read_barcode(scanned)
            check(result is not None and result.bytes == text.encode())


key = "0b50f1e88b450d98bffff0ade310db612e9cc66596fc6f1fbe5e33d8bc8800c6"
address = "noch@201:af82:9f2f:7809:be0c:360a:1587:6be7"
expected = ("barev://contact/v1/noch%40201%3Aaf82%3A9f2f%3A7809%3Abe0c%3A360a"
            "%3A1587%3A6be7?port=1337&key=" + key)
check(payload(address.encode(), 1337, key.encode()) == expected)
fixtures = [(address, address, 1337),
            ("Alice@AI-E.BAREV.V6.ALT.", "Alice@200::1", 1444),
            ("Անի😀@0300:0:0:0:0:0:0:1", "Անի😀@300::1", 65535),
            ('A+%?&#"<>é😀-._~@200::2', 'A+%?&#"<>é😀-._~@200::2', 1),
            ("x"*256+"@200::1", "x"*256+"@200::1", 1337),
            ("é"*128+"@200::1", "é"*128+"@200::1", 1337)]
for input_address, numeric, port in fixtures:
    text = payload(input_address.encode(), port, key.upper().encode())
    check(text == reference(numeric, port, key))
    symbol(text)

rng = random.Random(1337)
for _ in range(256):
    nick = "".join(rng.choice("abcXYZ09+%?&#<>éԱ😀-._~") for _ in range(rng.randrange(1, 25)))
    port = rng.randrange(1, 65536)
    check(payload((nick+"@200::1").encode(), port, key.encode()) ==
          reference(nick+"@200::1", port, key))

for invalid in (None, b"", b"nick", b"@200::1", b"nick@@200::1", b"nick@::1",
                b"a b@200::1", b"nick/part@200::1", b"\xff@200::1",
                b"a"*257+b"@200::1", b"nick@ai-f.barev.v6.alt"):
    check(payload(invalid, 1337, key.encode()) is None)
for port in (0, 65536, 2**32-1):
    check(payload(address.encode(), port, key.encode()) is None)
for invalid in (None, b"", b"0"*63, b"0"*65, b"x"*64, b"0"*63+b"\xff"):
    check(payload(address.encode(), 1337, invalid) is None)
for invalid in (None, b"", b"x"*1025, b"\xff"):
    check(png(invalid) is None)
check(not plugin.barev_contact_qr_png(b"text", None))
symbol("a"*1024)
print(f"Barev C contact QR checks passed: {checks}")
