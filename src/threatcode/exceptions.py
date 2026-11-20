"""ThreatCode exceptions."""

from __future__ import annotations


class ThreatCodeError(Exception):
    """Base exception for all ThreatCode errors."""


class ParseError(ThreatCodeError):
    """Raised when IaC input cannot be parsed."""


class UnsupportedFormatError(ParseError):
    """Raised when the input format is not recognized."""


class MalformedInputError(UnsupportedFormatError):
    """Raised when YAML or JSON input cannot be loaded.

    The text has a syntax error or uses a YAML tag that is not accepted, so no detector
    ever saw its content and its format is unknown. It is a subclass of
    ``UnsupportedFormatError`` because that is what such input raised before this class
    existed.

    Attributes:
        looks_like: The name of the parser whose input the raw text appears to be, or
            None when the text shows no sign of a supported format. ``detect_and_parse``
            sets it. ``threatcode fs`` reports an unloadable file as failed when it is
            set, and passes the file over when it is not.
    """

    def __init__(self, message: str, *, looks_like: str | None = None) -> None:
        super().__init__(message)
        self.looks_like = looks_like


class NoResourcesError(ParseError):
    """Raised when a recognized input holds no resources, so there is nothing to analyze."""


class RuleLoadError(ThreatCodeError):
    """Raised when a rule file cannot be loaded or is invalid."""


class ConfigError(ThreatCodeError):
    """Raised when configuration is invalid."""


class LLMError(ThreatCodeError):
    """Raised when LLM communication fails."""
