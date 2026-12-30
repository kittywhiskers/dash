#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
'''
Check that executables do not link the Dash Platform SDK.

dash-sdk-cxx, its binding (-DENABLE_PLATFORM_GUI=ON), is for dash-qt, test_dash
and test_dash-qt only; dashd, the command-line tools, bench_dash and the fuzz
binary must not contain any of it. They may contain other Rust code: that of
dash-pkc, whose C interface has no cxx bridge.
A binary fails if its symbol table has cxx bridge symbols, or has no symbols at
all (a stripped binary cannot be checked).

Example usage:

    contrib/devtools/check-no-platform-sdk.py build/src/dashd build/src/dash-cli build/src/dash-tx build/src/dash-util build/src/dash-wallet build/src/bench/bench_dash build/src/test/fuzz/fuzz
'''
import re
import subprocess
import sys

from utils import determine_wellknown_cmd

SDK_SYMBOL = re.compile(r'cxxbridge1\$')


def sdk_symbols(nm, path):
    result = subprocess.run(nm + [path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
    if result.returncode != 0:
        sys.exit(f'{path}: {result.stderr.strip()}')
    lines = result.stdout.splitlines()
    if not lines:
        sys.exit(f'{path}: no symbols, so it cannot be checked (stripped?)')
    return [line for line in lines if SDK_SYMBOL.search(line)]


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    nm = determine_wellknown_cmd('NM', 'nm')
    failed = False
    for path in sys.argv[1:]:
        found = sdk_symbols(nm, path)
        if found:
            failed = True
            print(f'{path}: links the Platform SDK, for example:')
            for line in found[:5]:
                print(f'    {line}')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
