"""
Unit tests - threat value validation and normalisation (no database, no HTTP).
Owner: Hayam Itani (Sprint 2)
"""
import pytest

from shared.errors import ValidationError
from threat_service.validators import validate_threat_value


@pytest.mark.parametrize("raw, expected", [
    ("203.0.113.45", "203.0.113.45"),
    ("  198.51.100.7  ", "198.51.100.7"),          # surrounding spaces removed
    ("2001:DB8:0:0:0:0:0:1", "2001:db8::1"),       # IPv6 written in its standard short form
])
def test_valid_ip_addresses_are_normalised(raw, expected):
    assert validate_threat_value("IP Address", raw) == expected


@pytest.mark.parametrize("raw", ["999.1.1.1", "10.0.0", "not-an-ip", "", "1.2.3.4/24"])
def test_invalid_ip_addresses_raise(raw):
    with pytest.raises(ValidationError, match="Invalid IP address"):
        validate_threat_value("IP Address", raw)


@pytest.mark.parametrize("raw, expected", [
    ("Login-Update.Example", "login-update.example"),   # lower case, so duplicates are detected
    ("mail.evil.example.", "mail.evil.example"),        # trailing dot removed
])
def test_valid_domains_are_normalised(raw, expected):
    assert validate_threat_value("Domain", raw) == expected


@pytest.mark.parametrize("raw", ["-bad.example", "bad-.example", "no_underscore.example", "a..b.example",
                                 "example.c0m", "localhost", ("a" * 64) + ".example"])
def test_invalid_domains_raise(raw):
    with pytest.raises(ValidationError, match="Invalid domain"):
        validate_threat_value("Domain", raw)


def test_domain_longer_than_253_characters_is_rejected():
    long_domain = ".".join(["a" * 60] * 5) + ".example"
    with pytest.raises(ValidationError):
        validate_threat_value("Domain", long_domain)


@pytest.mark.parametrize("length", [32, 40, 64])   # MD5, SHA-1, SHA-256
def test_hashes_of_the_three_supported_lengths_are_accepted(length):
    assert validate_threat_value("File Hash", "AB" * (length // 2)) == "ab" * (length // 2)


@pytest.mark.parametrize("raw", ["a" * 31, "a" * 33, "a" * 65, "g" * 32, "12345"])
def test_wrong_length_or_non_hex_hashes_raise(raw):
    with pytest.raises(ValidationError, match="Invalid file hash"):
        validate_threat_value("File Hash", raw)


@pytest.mark.parametrize("threat_type", ["Malware Signature", "Other"])
def test_free_text_types_are_cleaned(threat_type):
    assert validate_threat_value(threat_type, "  Emotet   loader  ") == "Emotet loader"


@pytest.mark.parametrize("raw", ["x", "<b>bad</b>", "a" * 256])
def test_free_text_limits_and_markup_are_enforced(raw):
    with pytest.raises(ValidationError):
        validate_threat_value("Other", raw)


@pytest.mark.parametrize("value", [123, None, ["1.2.3.4"]])
def test_non_string_values_are_rejected(value):
    with pytest.raises(ValidationError, match="must be a string"):
        validate_threat_value("IP Address", value)
