import struct
from .models import Result
from .parser import PSBTMap, ParseError, compact, decode, read_map


def evaluate(raw: bytes, filename: str) -> Result:
    result = Result(filename)
    try:
        data, result.encoding = decode(raw)
        if not data.startswith(b'psbt\xff'):
            raise ParseError('wrong or truncated PSBT magic (expected 70736274ff)')
        global_map, pos = read_map(data, 5)
        # Version determines whether the rest of the file is parsed.
        seen_keys = set()
        first_entries = []
        for entry in global_map:
            if entry[0] not in seen_keys:
                first_entries.append(entry)
                seen_keys.add(entry[0])
        versions = [e for e in first_entries if e[1] == 251]
        canonical = next((e for e in versions if not e[2] and len(e[3]) == 4), None)
        result.version = int.from_bytes(canonical[3], 'little') if canonical else (None if versions else 0)
        maps = []
        if result.version == 2:
            while pos < len(data):
                entries, pos = read_map(data, pos)
                maps.append(entries)
            result.maps_read = True
        check_rules(result, global_map, maps)
    except ParseError as exc:
        result.version = None
        result.inputs = result.outputs = None
        result.maps_read = False
        result.fatal = True
        result.findings = []
        result.add('global', 'parse', 'error', str(exc))
    return result


def check_rules(r: Result, glob: PSBTMap, maps: list[PSBTMap]) -> None:
    def unique(entries: PSBTMap, loc: str) -> PSBTMap:
        seen = set()
        kept = []
        for entry in entries:
            if entry[0] in seen:
                r.add(loc, 'value-bounds', 'error', 'duplicate raw key')
            else:
                seen.add(entry[0])
                kept.append(entry)
        return kept

    for _, typ, kd, val in glob:
        if typ == 251 and (kd or len(val) != 4):
            r.add('global', 'value-bounds', 'error', 'PSBT_GLOBAL_VERSION must have no keydata and a 4-byte value')
    glob = unique(glob, 'global')
    if r.version is None:
        return
    if r.version not in (0, 2):
        r.add('global', 'version-fields', 'error', f'unsupported PSBT version {r.version}')
        return
    if r.version == 0:
        for typ in range(2, 7):
            if any(e[1] == typ for e in glob):
                r.add('global', 'version-fields', 'error', f'global key type 0x{typ:02x} is forbidden in version 0')
        unsigned = [e for e in glob if e[1] == 0]
        for e in unsigned:
            if e[2]:
                r.add('global', 'value-bounds', 'error', 'PSBT_GLOBAL_UNSIGNED_TX must have no keydata')
        if not any(not e[2] for e in unsigned):
            r.add('global', 'version-fields', 'error', 'missing PSBT_GLOBAL_UNSIGNED_TX')
        return
    if any(e[1] == 0 for e in glob):
        r.add('global', 'version-fields', 'error', 'PSBT_GLOBAL_UNSIGNED_TX is forbidden in version 2')

    def field(entries: PSBTMap, loc: str, typ: int, name: str, size: int | None, required: bool = False, count: bool = False) -> tuple[bytes | int | None, bool]:
        matches = [e for e in entries if e[1] == typ]
        bad = False
        for e in matches:
            if e[2]:
                r.add(loc, 'value-bounds', 'error', f'{name} must have no keydata')
                bad = True
        entry = next((e for e in matches if not e[2]), None)
        if entry is None:
            if required:
                r.add(loc, 'version-fields', 'error', f'missing {name}')
            return None, bad
        val = entry[3]
        if count:
            try:
                value, end = compact(val)
                if end != len(val):
                    raise ParseError('trailing bytes')
                return value, bad
            except ParseError:
                r.add(loc, 'value-bounds', 'error', f'{name} must contain one minimal CompactSize')
                return None, True
        if size is not None and len(val) != size:
            r.add(loc, 'value-bounds', 'error', f'{name} must be {size} bytes')
            return None, True
        return val, bad

    tx, _ = field(glob, 'global', 2, 'PSBT_GLOBAL_TX_VERSION', 4, True)
    fallback, fallback_bad = field(glob, 'global', 3, 'PSBT_GLOBAL_FALLBACK_LOCKTIME', 4)
    if fallback is None and not fallback_bad:
        r.add('global', 'creator-rules', 'warning', 'PSBT_GLOBAL_FALLBACK_LOCKTIME (0x03) is absent; default is 0')
    r.inputs, _ = field(glob, 'global', 4, 'PSBT_GLOBAL_INPUT_COUNT', None, True, True)
    r.outputs, _ = field(glob, 'global', 5, 'PSBT_GLOBAL_OUTPUT_COUNT', None, True, True)
    flags, _ = field(glob, 'global', 6, 'PSBT_GLOBAL_TX_MODIFIABLE', 1)
    if flags is not None:
        flag = flags[0]
        if flag & 4 and not flag & 3:
            r.add('global', 'value-bounds', 'info', 'SIGHASH_SINGLE bit set without modifiable inputs or outputs')
        if flag & 3 and tx is not None and struct.unpack('<i', tx)[0] < 2:
            r.add('global', 'creator-rules', 'error', 'modifiable inputs or outputs require PSBT_GLOBAL_TX_VERSION >= 2')
    # Duplicates must be reported even when the declared partition is invalid.
    partition = r.inputs is not None and r.outputs is not None and len(maps) == r.inputs + r.outputs
    cleaned = []
    for i, entries in enumerate(maps):
        loc = (f'in{i}' if r.inputs is None or i < r.inputs else f'out{i-r.inputs}')
        cleaned.append(unique(entries, loc))
    if r.inputs is None or r.outputs is None:
        return
    if not partition:
        r.add('global', 'value-bounds', 'error', 'map count does not match input and output counts')
        return
    constraints = []
    lock_bad = False
    for i, entries in enumerate(cleaned[:r.inputs]):
        loc = f'in{i}'
        field(entries, loc, 14, 'PSBT_IN_PREVIOUS_TXID', 32, True)
        field(entries, loc, 15, 'PSBT_IN_OUTPUT_INDEX', 4, True)
        field(entries, loc, 16, 'PSBT_IN_SEQUENCE', 4)
        values = []
        for typ, name in ((17, 'PSBT_IN_REQUIRED_TIME_LOCKTIME'), (18, 'PSBT_IN_REQUIRED_HEIGHT_LOCKTIME')):
            value, bad = field(entries, loc, typ, name, 4)
            lock_bad |= bad
            number = int.from_bytes(value, 'little') if value is not None else None
            if number is not None and (number < 500000000 if typ == 17 else not 0 < number < 500000000):
                r.add(loc, 'value-bounds', 'error', f'{name} is out of range')
                lock_bad = True
            values.append(number)
        if any(v is not None for v in values):
            constraints.append(values)
    for i, entries in enumerate(cleaned[r.inputs:]):
        field(entries, f'out{i}', 3, 'PSBT_OUT_AMOUNT', 8, True)
        field(entries, f'out{i}', 4, 'PSBT_OUT_SCRIPT', None, True)
    if lock_bad:
        return
    if not constraints:
        if fallback_bad:
            return
        value, kind = (int.from_bytes(fallback, 'little') if fallback is not None else 0), 'fallback'
    elif all(pair[1] is not None for pair in constraints):
        value, kind = max(pair[1] for pair in constraints), 'height'
    elif all(pair[0] is not None for pair in constraints):
        value, kind = max(pair[0] for pair in constraints), 'time'
    else:
        r.locktime_status = 'cannot-be-computed'
        r.add('global', 'locktime', 'error', 'locktime cannot be computed: inputs require incompatible locktime types (height and time)')
        return
    r.locktime = dict(value=value, kind=kind)
    r.locktime_status = 'computed'
