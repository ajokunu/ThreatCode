"""Tests for threatcode.exceptions."""

from __future__ import annotations

import threatcode
from threatcode.exceptions import (
    ConfigError,
    LLMError,
    MalformedInputError,
    NoResourcesError,
    ParseError,
    RuleLoadError,
    ThreatCodeError,
    UnsupportedFormatError,
)


class TestExceptionHierarchy:
    def test_base_is_exception(self) -> None:
        assert issubclass(ThreatCodeError, Exception)

    def test_parse_error_inherits_base(self) -> None:
        assert issubclass(ParseError, ThreatCodeError)

    def test_unsupported_format_inherits_parse_error(self) -> None:
        assert issubclass(UnsupportedFormatError, ParseError)

    def test_all_exceptions_carry_message(self) -> None:
        for cls in (
            ParseError,
            RuleLoadError,
            ConfigError,
            LLMError,
            NoResourcesError,
            MalformedInputError,
        ):
            err = cls("test message")
            assert str(err) == "test message"

    def test_no_resources_error_is_a_parse_error_of_its_own(self) -> None:
        """Callers that catch ParseError keep working; others can tell it apart."""
        assert issubclass(NoResourcesError, ParseError)
        assert not issubclass(NoResourcesError, UnsupportedFormatError)
        assert not issubclass(UnsupportedFormatError, NoResourcesError)

    def test_malformed_input_error_is_an_unsupported_format_error(self) -> None:
        """Invalid YAML and JSON raised UnsupportedFormatError before the class existed."""
        assert issubclass(MalformedInputError, UnsupportedFormatError)
        assert MalformedInputError("m").looks_like is None
        assert MalformedInputError("m", looks_like="cloudformation").looks_like == "cloudformation"

    def test_parse_errors_can_be_caught_from_the_package(self) -> None:
        assert threatcode.NoResourcesError is NoResourcesError
        assert threatcode.ParseError is ParseError
        assert threatcode.ThreatCodeError is ThreatCodeError
