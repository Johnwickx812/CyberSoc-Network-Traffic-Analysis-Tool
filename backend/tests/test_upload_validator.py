"""Unit tests for upload validation."""

import pytest
from app.config import Settings
from app.core.security import is_safe_path, sanitize_filename
from app.core.upload_validator import UploadValidationError, validate_extension, validate_pcap_header


class TestSecurity:
    def test_sanitize_filename(self):
        assert sanitize_filename("test.pcap") == "test.pcap"
        assert sanitize_filename("../../etc/passwd") == "passwd"
        assert sanitize_filename("../../../test.pcap") == "test.pcap"

    def test_sanitize_invalid(self):
        with pytest.raises(ValueError):
            sanitize_filename("...")

    def test_is_safe_path(self, tmp_path):
        base = tmp_path / "uploads"
        base.mkdir()
        safe = base / "file.pcap"
        assert is_safe_path(base, safe) is True
        unsafe = tmp_path / "outside.pcap"
        assert is_safe_path(base, unsafe) is False


class TestUploadValidator:
    def test_valid_extension(self):
        settings = Settings()
        assert validate_extension("capture.pcap", settings) == ".pcap"
        assert validate_extension("capture.pcapng", settings) == ".pcapng"

    def test_invalid_extension(self):
        settings = Settings()
        with pytest.raises(UploadValidationError):
            validate_extension("file.exe", settings)

    def test_valid_pcap_header(self):
        validate_pcap_header(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)

    def test_valid_pcapng_header(self):
        validate_pcap_header(b"\x0a\x0d\x0d\x0a" + b"\x00" * 20)

    def test_invalid_header(self):
        with pytest.raises(UploadValidationError):
            validate_pcap_header(b"INVALID")

    def test_too_small(self):
        with pytest.raises(UploadValidationError):
            validate_pcap_header(b"\x00")
