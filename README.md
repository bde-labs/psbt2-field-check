# psbt2-field-check

Offline validator for BIP-370 PSBT version 2 structure, required and forbidden fields, value bounds, and locktime rules.

[![Checks](https://github.com/bde-labs/psbt2-field-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/psbt2-field-check/actions/workflows/checks.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.10+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/psbt2-field-check psbt2-field-check path/to/tx.psbt.b64

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/psbt2-field-check
psbt2-field-check --json path/to/tx.psbt.b64

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/psbt2-field-check.git && cd psbt2-field-check
python3 -B -m psbt2_field_check samples/v2-clean.b64
```

The bundled synthetic PSBT v2 sample exits 0:

```
summary: samples/v2-clean.b64 version=2 inputs=1 outputs=1 locktime = 77 (fallback)
```

## Overview

Run `python3 -B -m psbt2_field_check [--json] FILE...` on text files containing hex or base64 PSBTs. The tool processes files in order. Exit 0 means no errors, 1 means field errors, and 2 means a usage, file, or parse error. The highest exit code wins.

Findings use `parse` for unreadable or malformed input, `version-fields` for version and required or forbidden fields, `value-bounds` for duplicate keys and invalid values, `creator-rules` for creator guidance, and `locktime` for conflicting requirements.

For version 2 locktime, first collect inputs with required locktimes. If none have one, use the fallback or zero. Otherwise use the maximum height if all constrained inputs allow height, or the maximum time if all allow time. Height wins when both are possible. If neither is possible, locktime cannot be computed.

The `creator-rules` reading applies `PSBT_GLOBAL_TX_VERSION >= 2` to every file whose Inputs or Outputs Modifiable bit is set.

The BIP-370 Constructor text has four name slips: `PSBT_OUT_VALUE`, `PSBT_OUT_OUTPUT_SCRIPT`, `PSBT_IN_REQUIRED_TIME_TIMELOCK`, and `PSBT_IN_REQUIRED_HEIGHT_TIMELOCK`. This tool uses the canonical BIP-370 tables and Bitcoin Core names: `PSBT_OUT_AMOUNT`, `PSBT_OUT_SCRIPT`, `PSBT_IN_REQUIRED_TIME_LOCKTIME`, and `PSBT_IN_REQUIRED_HEIGHT_LOCKTIME`.

This tool checks file structure and BIP-370 field rules only. It is not a wallet. It does not validate scripts, signatures, fees, or whether any transaction is valid or safe to broadcast.

## Contributing

Bug reports, edge cases, and pull requests are welcome via [GitHub Issues](https://github.com/bde-labs/psbt2-field-check/issues) and [Discussions](https://github.com/bde-labs/psbt2-field-check/discussions). Run `bash check` before submitting changes.
