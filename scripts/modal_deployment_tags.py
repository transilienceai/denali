#!/usr/bin/env python3
"""Compact, reversible Modal deployment tags retaining the complete reviewed SHA."""

from __future__ import annotations

import argparse
import re

# Modal's deployment tag validator permits at most 50 ASCII name characters.
# Five prefix characters plus the complete 40-character SHA use 45 characters.
MODE_CODES = {"active": "a", "standby": "s", "draining": "d", "canary": "c"}
MAX_TAG_LENGTH = 50
_TAG = re.compile(r"dn-([asdc])-([0-9a-f]{40})")


def deployment_tag(mode: str, revision: str) -> str:
    if not isinstance(mode, str) or mode not in MODE_CODES or not isinstance(revision, str) \
            or re.fullmatch(r"[0-9a-f]{40}", revision) is None:
        raise ValueError("deployment tag requires a reviewed mode and full revision")
    tag = f"dn-{MODE_CODES[mode]}-{revision}"
    if len(tag) > MAX_TAG_LENGTH:
        raise ValueError("deployment tag exceeds Modal's deployment limit")
    return tag


def parse_deployment_tag(tag: str) -> tuple[str, str]:
    match = _TAG.fullmatch(tag) if isinstance(tag, str) else None
    if match is None:
        raise ValueError("deployment tag does not contain an exact reviewed identity")
    mode = next(mode for mode, code in MODE_CODES.items() if code == match.group(1))
    return mode, match.group(2)


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=tuple(MODE_CODES), required=True)
    parser.add_argument("--revision", required=True)
    options = parser.parse_args(arguments)
    try:
        print(deployment_tag(options.mode, options.revision))
        return 0
    except ValueError as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
