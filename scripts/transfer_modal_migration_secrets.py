#!/usr/bin/env python3
"""Retired workspace migration entrypoint; Denali remains in transilience.

Historical implementation and reviews are retained in Git history. This stub
refuses before reading credentials, arguments, files or remote metadata.
"""

import sys


def main(arguments=None):
    print("Workspace migration was cancelled; this operator is retired.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
