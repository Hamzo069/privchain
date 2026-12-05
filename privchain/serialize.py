"""Deterministic serialization. Every hash and signature is computed over these bytes."""
import json


class SerializationError(ValueError):
    pass


def _check(obj):
    # Floats are not deterministic across platforms/languages -> forbidden in consensus data.
    if isinstance(obj, bool) or obj is None or isinstance(obj, (int, str)):
        return
    if isinstance(obj, float):
        raise SerializationError("Kommazahlen sind in Blockchain-Daten nicht erlaubt.")
    if isinstance(obj, list):
        for v in obj:
            _check(v)
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise SerializationError("Objekt-Schlüssel müssen Text sein.")
            _check(v)
        return
    raise SerializationError(f"Nicht unterstützter Typ {type(obj).__name__}")


def canonical(obj) -> bytes:
    """Sorted keys, no whitespace, UTF-8. Same object -> same bytes, always."""
    _check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _no_float(_):
    raise SerializationError("Kommazahl in Blockchain-Daten.")


def loads(raw: str):
    return json.loads(raw, parse_float=_no_float, parse_constant=_no_float)
