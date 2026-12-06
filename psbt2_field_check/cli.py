import argparse
from dataclasses import asdict
import json
from .models import Result
from .rules import evaluate


def summary(r: Result) -> str:
    prefix = f'summary: {r.file}'
    if r.version is None:
        return f'{prefix} version=unknown inputs=not-read outputs=not-read locktime = not-computed'
    if r.version == 0:
        return f'{prefix} version=0 inputs=not-read outputs=not-read locktime = not-computed (v0 input/output maps not read)'
    if r.version != 2:
        return f'{prefix} version={r.version} inputs=not-read outputs=not-read locktime = not-computed (unsupported version)'
    ins = r.inputs if r.inputs is not None else 'unknown'
    outs = r.outputs if r.outputs is not None else 'unknown'
    lock = r.locktime_status
    if r.locktime is not None:
        lock = f"{r.locktime['value']} ({r.locktime['kind']})"
    return f'{prefix} version=2 inputs={ins} outputs={outs} locktime = {lock}'


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Check PSBT version 2 fields', allow_abbrev=False)
    parser.add_argument('--json', action='store_true')
    parser.add_argument('files', nargs='+', metavar='FILE')
    args = parser.parse_args(argv)
    results = []
    for filename in args.files:
        try:
            with open(filename, 'rb') as source:
                results.append(evaluate(source.read(), filename))
        except OSError as exc:
            result = Result(filename, fatal=True)
            result.add('global', 'parse', 'error', f'cannot read file: {exc.strerror}')
            results.append(result)
    findings = [f for r in results for f in r.findings]
    counts = {s: sum(f['severity'] == s for f in findings) for s in ('error', 'warning', 'info')}
    status = 2 if any(r.fatal for r in results) else 1 if counts['error'] else 0
    if args.json:
        print(json.dumps(dict(files=[asdict(r) for r in results], summary=dict(errors=counts['error'], warnings=counts['warning'], infos=counts['info'], exit_code=status))))
    else:
        for r in results:
            for f in r.findings:
                print(f"{f['file']}:{f['map']} {f['check_id']} {f['severity']}: {f['message']}")
            print(summary(r))
    return status
