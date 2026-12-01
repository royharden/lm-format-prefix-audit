"""Synthetic fixed-label prefix inspection using lm-format-enforcer states."""
import json

from lmformatenforcer import StringParser, UnionParser

_MISSING = object()


def fresh_parser():
    return UnionParser([StringParser("accept"), StringParser("reject")])


def inspect_prefix(prefix=_MISSING):
    if not isinstance(prefix, str):
        return {"error": "invalid_input"}
    if len(prefix) > 16:
        return {"error": "input_too_long"}
    parser = fresh_parser()
    for character in prefix:
        if character not in parser.get_allowed_characters():
            return {"error": "invalid_prefix"}
        parser = parser.add_character(character)
    return {"prefix": prefix,
            "allowed_next": sorted(set(parser.get_allowed_characters())),
            "can_end": parser.can_end()}


def render(prefix=_MISSING):
    return json.dumps(inspect_prefix(prefix), separators=(",", ":"))
