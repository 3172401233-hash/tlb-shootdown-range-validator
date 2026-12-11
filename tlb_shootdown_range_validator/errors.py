from __future__ import annotations


class TlbValidatorError(RuntimeError):
    """Base class for validator failures."""


class CapacityExceeded(TlbValidatorError):
    """A bounded registry or memory budget was exhausted."""


class ProtocolViolation(TlbValidatorError):
    """An event sequence violated the fail-closed shootdown protocol."""


class SafetyViolation(TlbValidatorError):
    """The memory-access oracle observed cross-generation interference."""
