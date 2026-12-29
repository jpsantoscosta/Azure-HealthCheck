"""Copies out of a picture file only what is needed to show it.

A picture can also hold its author, the path it was saved under, a comment, a small copy of what it
showed before it was edited, and anything that someone wrote after its end.
"""
import re
import zlib

_PNG = b"\x89PNG\r\n\x1a\n"
_JPEG_MARKERS = {*range(0xC0, 0xC8), *range(0xC9, 0xD0), 0xDA, 0xDB, 0xDC, 0xDD}  # the drawing and its tables
_PNG_CHUNKS = (b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"pHYS", b"iCCP")


def picture_format(data: bytes) -> str:
    """What kind of picture this is, by its content."""
    if data.startswith(_PNG):
        return "PNG"
    if data.startswith(b"\xff\xd8"):
        return "JPEG"
    if data.startswith(b"GIF8"):
        return "GIF"
    if data.startswith((b"II*\0", b"MM\0*")):
        return "TIFF"
    if data.startswith(b"BM"):
        return "BMP"
    if data[:4] == b"\x01\0\0\0" and data[40:44] == b" EMF":
        return "EMF"
    if data.startswith((b"\xd7\xcd\xc6\x9a", b"\x01\0\x09\0", b"\x02\0\x09\0")):
        return "WMF"
    return "unknown"


def clean_picture(data: bytes) -> bytes:
    """The picture without its small print. Raises ValueError when a PNG or JPEG is damaged. Other
    formats come back unchanged, because their names and texts cannot be told from the drawing."""
    kind = picture_format(data)
    return _clean_png(data) if kind == "PNG" else _clean_jpeg(data) if kind == "JPEG" else data


def _clean_png(data: bytes) -> bytes:
    out, at = [_PNG], len(_PNG)
    while at + 12 <= len(data):
        end = at + 12 + int.from_bytes(data[at:at + 4], "big")
        name, chunk = data[at + 4:at + 8], data[at:end]
        if end > len(data):
            break
        if name == b"iCCP":  # the colour profile starts with a free name
            body = b"iCCP" + b"ICC" + data[data.index(b"\0", at + 8, end):end - 4]
            chunk = (len(body) - 4).to_bytes(4, "big") + body + zlib.crc32(body).to_bytes(4, "big")
        if name in _PNG_CHUNKS:
            out.append(chunk)
        if name == b"IEND":
            return b"".join(out)
        at = end
    raise ValueError("the PNG is cut off")


def _clean_jpeg(data: bytes) -> bytes:
    out, at, shown = [b"\xff\xd8"], 2, False
    while at + 2 <= len(data) and data[at] == 0xFF:
        marker = data[at + 1]
        if marker == 0xFF:  # a fill byte
            at += 1
            continue
        if marker == 0xD9:
            return b"".join([*out, b"\xff\xd9"])
        end = at + 2 + int.from_bytes(data[at + 2:at + 4], "big")
        body = data[at + 4:end]
        if end > len(data) or end < at + 4:
            break
        if marker == 0xE0 and body.startswith(b"JFIF\0") and len(body) >= 14:
            out.append(b"\xff\xe0\x00\x10" + body[:12] + b"\0\0")  # without its small copy of the picture
        elif marker == 0xEE and body.startswith(b"Adobe") and len(body) >= 12:
            out.append(b"\xff\xee\x00\x0e" + body[:12])  # says how the colours are stored
        elif marker == 0xE2 and body.startswith(b"ICC_PROFILE\0") or marker in _JPEG_MARKERS:
            out.append(data[at:end])
        at = end
        if marker == 0xDA:  # the picture itself, up to the next marker that is not part of it
            following = re.compile(rb"\xff[^\x00\xd0-\xd7\xff]", re.S).search(data, at)
            if not following:
                out.append(data[at:].rstrip(b"\xff"))
                shown = shown or bool(out[-1])
                break
            out.append(data[at:following.start()].rstrip(b"\xff"))
            at = following.start()
            shown = True
    if shown:  # some cameras and programs leave out the end mark, and every program shows the picture
        return b"".join([*out, b"\xff\xd9"])
    raise ValueError("the JPEG is cut off or damaged")
