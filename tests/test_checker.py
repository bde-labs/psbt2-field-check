import base64
import json
import io
from contextlib import redirect_stdout
from unittest.mock import patch
import subprocess
import unittest
from pathlib import Path
from psbt2_field_check.rules import evaluate
from psbt2_field_check.cli import main


def pair(t, v, kd=b''):
    key = bytes([t]) + kd
    return bytes([len(key)]) + key + bytes([len(v)]) + v


def num(n):
    return n.to_bytes(4, 'little')


def make(g=None, ins=None, outs=None):
    if ins is None:
        ins = [[pair(14, b'\x11' * 32), pair(15, num(0))]]
    if outs is None:
        outs = [[pair(3, b'\0' * 8), pair(4, b'')]]
    if g is None:
        g = [pair(2, num(2)), pair(3, num(0)), pair(4, bytes([len(ins)])), pair(5, bytes([len(outs)])), pair(251, num(2))]
    return b'psbt\xff' + b''.join(g) + b'\0' + b''.join(b''.join(m) + b'\0' for m in ins + outs)


def check(data):
    return evaluate(data.hex().encode(), 'memory')


def cli(*args):
    return subprocess.run(['python3', '-B', '-m', 'psbt2_field_check', *args], capture_output=True, text=True)


class CheckerTests(unittest.TestCase):
    def ids(self, r):
        return [f['check_id'] for f in r.findings]

    def assert_outcome(self, raw, check_id, severity, status, location=None):
        result = evaluate(raw, 'memory')
        self.assertTrue(any(f['check_id'] == check_id and f['severity'] == severity
                            and (location is None or f['map'] == location)
                            for f in result.findings), result.findings)
        with patch('builtins.open', return_value=io.BytesIO(raw)), redirect_stdout(io.StringIO()):
            self.assertEqual(main(['memory']), status)
        return result

    def assert_status(self, raw, status):
        with patch('builtins.open', return_value=io.BytesIO(raw)), redirect_stdout(io.StringIO()):
            self.assertEqual(main(['memory']), status)

    def test_cli_missing_file_argument_exits_2(self):
        p = cli(); self.assertEqual(p.returncode, 2); self.assertIn('usage:', p.stderr)

    def test_cli_unknown_flag_exits_2(self):
        for option in ('--bogus', '--js'):
            p = cli(option, 'samples/v2-clean.b64'); self.assertEqual(p.returncode, 2); self.assertIn('usage:', p.stderr)

    def test_cli_missing_file_on_disk_exits_2(self):
        for args in [('absent-file',), ('--json', 'absent-file')]:
            p = cli(*args); self.assertEqual(p.returncode, 2); self.assertIn('parse', p.stdout)

    def test_sample_v2_minimal_hex(self):
        p = cli('samples/v2-minimal.hex'); self.assertEqual(p.returncode, 0); self.assertIn('creator-rules warning', p.stdout); self.assertIn('0 (fallback)', p.stdout)

    def test_sample_v2_all_flags_hex(self):
        p = cli('samples/v2-all-flags.hex'); self.assertEqual(p.returncode, 0); self.assertEqual(len(p.stdout.splitlines()), 1)

    def test_sample_v2_clean_base64_and_whitespace(self):
        text = Path('samples/v2-clean.b64').read_bytes().strip()
        self.assertEqual(evaluate(b' \n' + text[:20] + b'\n' + text[20:] + b'\t', 'memory').locktime['value'], 77)
        p = cli('samples/v2-clean.b64'); self.assertEqual(p.returncode, 0); self.assertIn('77 (fallback)', p.stdout)
        self.assert_status(b' \n' + text[:20] + b'\n' + text[20:] + b'\t', 0)

    def test_sample_v0_global_only(self):
        p = cli('samples/v0-global-only.hex'); self.assertEqual(p.returncode, 0); self.assertIn('v0 input/output maps not read', p.stdout)

    def test_v2_forbidden_unsigned_tx(self):
        r = self.assert_outcome(make(g=[pair(251, num(2)), pair(0, b'')]).hex().encode(), 'version-fields', 'error', 1, 'global'); self.assertIn('version-fields', self.ids(r))

    def test_v2_missing_required_global_fields(self):
        r = self.assert_outcome(make(g=[pair(251, num(2))]).hex().encode(), 'version-fields', 'error', 1, 'global'); self.assertEqual(sum(f['check_id'] == 'version-fields' and f['severity'] == 'error' for f in r.findings), 3)

    def test_v2_missing_required_input_fields(self):
        r = self.assert_outcome(make(ins=[[]]).hex().encode(), 'version-fields', 'error', 1, 'in0'); self.assertEqual(sum(f['map'] == 'in0' and f['check_id'] == 'version-fields' and f['severity'] == 'error' for f in r.findings), 2)

    def test_v2_missing_required_output_fields(self):
        r = self.assert_outcome(make(outs=[[]]).hex().encode(), 'version-fields', 'error', 1, 'out0'); self.assertEqual(sum(f['map'] == 'out0' and f['check_id'] == 'version-fields' and f['severity'] == 'error' for f in r.findings), 2)

    def test_v0_forbidden_v2_global_keys_and_missing_unsigned_tx(self):
        r = self.assert_outcome(make(g=[pair(i, b'') for i in range(2, 7)], ins=[], outs=[]).hex().encode(), 'version-fields', 'error', 1, 'global'); self.assertEqual(sum(f['check_id'] == 'version-fields' and f['severity'] == 'error' for f in r.findings), 6)
        self.assert_outcome(make(g=[], ins=[], outs=[]).hex().encode(), 'version-fields', 'error', 1, 'global')

    def test_unsupported_versions_1_and_3(self):
        for version in (1, 3):
            r = self.assert_outcome(make(g=[pair(251, num(version))]).hex().encode(), 'version-fields', 'error', 1, 'global'); self.assertIn('unsupported', r.findings[0]['message'])

    def test_malformed_global_version_field(self):
        for entry in (pair(251, b'xx'), pair(251, num(2), b'x')):
            r = self.assert_outcome(make(g=[entry]).hex().encode(), 'value-bounds', 'error', 1, 'global'); self.assertIsNone(r.version); self.assertIn('value-bounds', self.ids(r))
        r = self.assert_outcome(make(g=[pair(251, num(2)), pair(251, num(2), b'x')]).hex().encode(), 'value-bounds', 'error', 1, 'global'); self.assertEqual(r.version, 2); self.assertIn('value-bounds', self.ids(r))
        r = check(make(g=[pair(251, num(2)), pair(251, b'xx')])); self.assertEqual(r.version, 2)
        self.assertTrue(any('PSBT_GLOBAL_VERSION' in f['message'] for f in r.findings))
        self.assertTrue(any('duplicate raw key' in f['message'] for f in r.findings))

    def test_value_lengths_and_compact_size_counts(self):
        for typ, value in ((2, b'x'), (3, b'x'), (4, b'\xfd\x01\x00'), (4, b'\x01\x00'), (6, b'xx')):
            r = self.assert_outcome(make(g=[pair(251, num(2)), pair(typ, value)]).hex().encode(), 'value-bounds', 'error', 1, 'global'); self.assertIn('value-bounds', self.ids(r))
        r = self.assert_outcome(make(ins=[[pair(14, b'x'), pair(15, b'x'), pair(16, b'x')]], outs=[[pair(3, b'x'), pair(4, b'')]]).hex().encode(), 'value-bounds', 'error', 1); self.assertEqual(sum(f['check_id'] == 'value-bounds' and f['severity'] == 'error' for f in r.findings), 4)

    def test_locktime_value_bounds(self):
        for typ, value in ((17, 499999999), (18, 500000000), (18, 0)):
            r = self.assert_outcome(make(ins=[[pair(14, b'x'*32), pair(15, num(0)), pair(typ, num(value))]]).hex().encode(), 'value-bounds', 'error', 1, 'in0'); self.assertIn('value-bounds', self.ids(r)); self.assertEqual(r.locktime_status, 'not-computed')

    def test_non_empty_keydata_on_no_keydata_key(self):
        r = self.assert_outcome(make(g=[pair(251, num(2)), pair(2, num(2), b'x')]).hex().encode(), 'value-bounds', 'error', 1, 'global'); self.assertIn('value-bounds', self.ids(r))
        r = self.assert_outcome(make(ins=[[pair(14, b'x'*32, b'x')]]).hex().encode(), 'value-bounds', 'error', 1, 'in0'); self.assertIn('value-bounds', self.ids(r))

    def test_duplicate_raw_key_in_map(self):
        r = self.assert_outcome(make(g=[pair(251, num(2)), pair(2, num(2)), pair(2, num(2)), pair(4, b'\1'), pair(5, b'\1')], ins=[[pair(14, b'x'*32)]*2], outs=[[pair(3, b'\0'*8)]*2]).hex().encode(), 'value-bounds', 'error', 1); self.assertEqual({f['map'] for f in r.findings if f['check_id'] == 'value-bounds' and f['severity'] == 'error'}, {'global', 'in0', 'out0'})

    def test_map_count_mismatch(self):
        r = self.assert_outcome(make(g=[pair(251, num(2)), pair(2, num(2)), pair(4, b'\2'), pair(5, b'\1')]).hex().encode(), 'value-bounds', 'error', 1, 'global'); self.assertIn('value-bounds', self.ids(r)); self.assertEqual(r.locktime_status, 'not-computed')

    def test_modifiable_undefined_bits_and_sighash_single_info(self):
        for flag, count in ((8, 0), (4, 1)):
            r = check(make(g=[pair(251, num(2)), pair(2, num(2)), pair(3, num(0)), pair(4, b'\0'), pair(5, b'\0'), pair(6, bytes([flag]))], ins=[], outs=[])); self.assertEqual(len(r.findings), count)
            if flag == 4:
                self.assertEqual((r.findings[0]['check_id'], r.findings[0]['severity']), ('value-bounds', 'info'))
            self.assert_status(make(g=[pair(251, num(2)), pair(2, num(2)), pair(3, num(0)), pair(4, b'\0'), pair(5, b'\0'), pair(6, bytes([flag]))], ins=[], outs=[]).hex().encode(), 0)

    def test_creator_rules_modifiable_with_tx_version_lt_2(self):
        for tx, flag in ((1, 1), (0xffffffff, 2)):
            r = self.assert_outcome(make(g=[pair(251, num(2)), pair(2, num(tx)), pair(3, num(0)), pair(4, b'\0'), pair(5, b'\0'), pair(6, bytes([flag]))], ins=[], outs=[]).hex().encode(), 'creator-rules', 'error', 1, 'global')

    def test_locktime_resolution_matrix(self):
        def inp(h=None, t=None):
            return [pair(14, b'x'*32), pair(15, num(0))] + ([pair(18, num(h))] if h is not None else []) + ([pair(17, num(t))] if t is not None else [])
        g = [pair(2, num(2)), pair(4, b'\1'), pair(5, b'\1'), pair(251, num(2))]
        self.assert_status(make(g=g, ins=[inp()]).hex().encode(), 0)
        r = check(make(g=g, ins=[inp()])); self.assertEqual(r.locktime, {'value': 0, 'kind': 'fallback'}); self.assertIn('creator-rules', self.ids(r))
        for ins, expected in (([inp()], (0, 'fallback')), ([inp(10000), inp()], (10000, 'height')), ([inp(10000), inp(9000)], (10000, 'height')), ([inp(10000, 1657048459), inp(t=1657048460)], (1657048460, 'time')), ([inp(10000, 1657048459), inp(10000)], (10000, 'height')), ([inp(10000, 1657048459), inp(9000, 1657048460)], (10000, 'height'))):
            self.assert_status(make(ins=ins).hex().encode(), 0)
            r = check(make(ins=ins)); self.assertEqual((r.locktime['value'], r.locktime['kind']), expected)
        r = self.assert_outcome(make(ins=[inp(10000), inp(t=1657048460)]).hex().encode(), 'locktime', 'error', 1, 'global'); self.assertEqual(r.locktime_status, 'cannot-be-computed'); self.assertIn('locktime cannot be computed', next(f['message'] for f in r.findings if f['check_id'] == 'locktime'))
        self.assertEqual(evaluate(Path('samples/v2-clean.b64').read_bytes(), 'memory').locktime['value'], 77)
        self.assert_status(Path('samples/v2-clean.b64').read_bytes(), 0)

    def test_fatal_parse_errors_exit_2(self):
        for data in (b'\0', b'\xff', b' \n', b'abc', b'abc!', b'ab=c', b'70736274fe00', b'70736274ff01', b'70736274ff0102', b'70736274ff010201', b'70736274fffd0000', b'70736274ff03fd010000', b'70736274ff0102fd0100', b'70736274ff'):
            r = self.assert_outcome(data, 'parse', 'error', 2, 'global'); self.assertTrue(r.fatal, data)
        p = cli('samples/bad-magic.hex'); self.assertEqual(p.returncode, 2); self.assertIn(':global parse error:', p.stdout)

    def test_json_output_and_multifile_exit_precedence(self):
        clean, conflict, bad = 'samples/v2-clean.b64', 'samples/v2-locktime-conflict.hex', 'samples/bad-magic.hex'
        def finding(filename, check_id, message):
            return dict(file=filename, map='global', check_id=check_id, severity='error', message=message)
        expected = {
            clean: dict(file=clean, encoding='base64', version=2, inputs=1, outputs=1, maps_read=True, locktime={'value': 77, 'kind': 'fallback'}, locktime_status='computed', fatal=False, findings=[]),
            conflict: dict(file=conflict, encoding='hex', version=2, inputs=2, outputs=1, maps_read=True, locktime=None, locktime_status='cannot-be-computed', fatal=False, findings=[finding(conflict, 'locktime', 'locktime cannot be computed: inputs require incompatible locktime types (height and time)')]),
            bad: dict(file=bad, encoding='hex', version=None, inputs=None, outputs=None, maps_read=False, locktime=None, locktime_status='not-computed', fatal=True, findings=[finding(bad, 'parse', 'wrong or truncated PSBT magic (expected 70736274ff)')]),
        }
        for filenames, code in (((clean,), 0), ((conflict,), 1), ((bad,), 2), ((clean, conflict, bad), 2)):
            p = cli('--json', *filenames); self.assertEqual(p.returncode, code); self.assertEqual(p.stderr, '')
            errors = sum(len(expected[name]['findings']) for name in filenames)
            self.assertEqual(json.loads(p.stdout), {'files': [expected[name] for name in filenames], 'summary': {'errors': errors, 'warnings': 0, 'infos': 0, 'exit_code': code}})
