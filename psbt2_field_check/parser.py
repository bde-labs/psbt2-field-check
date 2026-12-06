import base64
import binascii
import re


MapEntry = tuple[bytes, int, bytes, bytes]
PSBTMap = list[MapEntry]


class ParseError(ValueError):
    pass


def compact(data: bytes, pos: int = 0) -> tuple[int, int]:
    if pos >= len(data):
        raise ParseError('truncated CompactSize')
    first = data[pos]
    pos += 1
    if first < 253:
        return first, pos
    size, minimum = {253: (2, 253), 254: (4, 65536), 255: (8, 4294967296)}[first]
    if len(data) - pos < size:
        raise ParseError('truncated CompactSize')
    value = int.from_bytes(data[pos:pos + size], 'little')
    if value < minimum:
        raise ParseError('non-minimal CompactSize')
    return value, pos + size


def decode(raw: bytes) -> tuple[bytes, str]:
    if b'\0' in raw:
        raise ParseError('NUL byte in text')
    try:
        text = raw.decode('utf-8').strip(' \t\r\n\v\f')
    except UnicodeDecodeError as exc:
        raise ParseError('invalid UTF-8') from exc
    # Whitespace is allowed throughout encoded text.
    text = re.sub(r'[ \t\r\n\v\f]+', '', text)
    if not text:
        raise ParseError('empty text')
    if re.fullmatch(r'[0-9a-fA-F]+', text):
        try:
            return bytes.fromhex(text), 'hex'
        except ValueError as exc:
            raise ParseError('invalid hex') from exc
    if len(text) % 4 == 0 and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', text):
        try:
            return base64.b64decode(text, validate=True), 'base64'
        except (ValueError, binascii.Error):
            pass
    raise ParseError('invalid hex or base64')


def read_map(data: bytes, pos: int) -> tuple[PSBTMap, int]:
    entries: PSBTMap = []
    while True:
        length, pos = compact(data, pos)
        if not length:
            return entries, pos
        if length > len(data) - pos:
            raise ParseError('truncated key')
        key = data[pos:pos + length]
        pos += length
        keytype, offset = compact(key)
        length, pos = compact(data, pos)
        if length > len(data) - pos:
            raise ParseError('truncated value')
        entries.append((key, keytype, key[offset:], data[pos:pos + length]))
        pos += length
