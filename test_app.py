"""Unit tests for Grype Vulnerability Viewer."""

import json
import tempfile
from pathlib import Path
import pytest
import pandas as pd

from app import (
    parse_server_and_source,
    parse_vulnerability_record,
    parse_cyclonedx_record,
    load_grype_json,
    merge_with_responses_multi,
    response_csv_path,
)


class TestParseServerAndSource:
    """Test parse_server_and_source function."""

    def test_valid_filename(self):
        """Test parsing valid filename."""
        path = Path("grype_server1_20240101_1200.json")
        server, source_tag = parse_server_and_source(path)
        assert server == "server1"
        assert source_tag == "grype_server1_20240101_1200"

    def test_invalid_filename(self):
        """Test parsing invalid filename."""
        path = Path("invalid.json")
        server, source_tag = parse_server_and_source(path)
        assert server == "invalid"
        assert source_tag == "invalid"


class TestParseVulnerabilityRecord:
    """Test parse_vulnerability_record function."""

    def test_standard_record(self):
        """Test parsing standard Grype record."""
        match = {
            "vulnerability": {
                "id": "CVE-2023-1234",
                "severity": "HIGH",
                "description": "Test vulnerability",
                "cvss": [{"metrics": {"baseScore": 7.5}}],
                "urls": ["https://example.com"],
                "epss": [{"epss": 0.8}],
                "fix": {"state": "fixed", "versions": ["1.2.3"]}
            },
            "artifact": {
                "name": "test-package",
                "version": "1.0.0",
                "locations": [{"path": "/usr/bin/test"}]
            },
            "matchDetails": [{"fix": {"suggestedVersion": "1.2.4"}}]
        }
        result = parse_vulnerability_record(match)
        assert result["id"] == "CVE-2023-1234"
        assert result["severity"] == "High"
        assert result["cvss"] == 7.5
        assert result["package"] == "test-package"
        assert result["package_version"] == "1.0.0"
        assert result["file_path"] == "/usr/bin/test"


class TestParseCyclonedxRecord:
    """Test parse_cyclonedx_record function."""

    def test_cyclonedx_record(self):
        """Test parsing CycloneDX record."""
        vuln = {
            "id": "CVE-2023-5678",
            "severity": "MEDIUM",
            "description": "CycloneDX vulnerability",
            "cvss": [{"metrics": {"baseScore": 5.0}}],
            "urls": ["https://cyclonedx.example.com"]
        }
        result = parse_cyclonedx_record(vuln)
        assert result["id"] == "CVE-2023-5678"
        assert result["severity"] == "Medium"
        assert result["cvss"] == 5.0
        assert result["package"] == ""
        assert result["package_version"] == ""


class TestLoadGrypeJson:
    """Test load_grype_json function."""

    def test_grype_format(self):
        """Test loading Grype format JSON."""
        data = {
            "matches": [{
                "vulnerability": {
                    "id": "CVE-2023-9999",
                    "severity": "CRITICAL",
                    "description": "Critical vuln",
                    "cvss": [{"metrics": {"baseScore": 9.8}}],
                    "urls": ["https://test.com"]
                },
                "artifact": {
                    "name": "critical-package",
                    "version": "2.0.0"
                }
            }]
        }
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(data, f)
            temp_path = Path(f.name)

        try:
            df = load_grype_json(temp_path)
            assert len(df) == 1
            assert df.iloc[0]["id"] == "CVE-2023-9999"
            assert df.iloc[0]["severity"] == "Critical"
        finally:
            temp_path.unlink()

    def test_cyclonedx_format(self):
        """Test loading CycloneDX format JSON."""
        data = {
            "vulnerabilities": [{
                "id": "CVE-2023-8888",
                "severity": "LOW",
                "description": "Low vuln",
                "urls": ["https://cyclonedx.test.com"]
            }]
        }
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(data, f)
            temp_path = Path(f.name)

        try:
            df = load_grype_json(temp_path)
            assert len(df) == 1
            assert df.iloc[0]["id"] == "CVE-2023-8888"
            assert df.iloc[0]["severity"] == "Low"
        finally:
            temp_path.unlink()


class TestMergeWithResponsesMulti:
    """Test merge_with_responses_multi function."""

    def test_merge_with_responses(self):
        """Test merging vulnerability data with responses."""
        vuln_df = pd.DataFrame({
            "id": ["CVE-2023-1111", "CVE-2023-2222"],
            "package": ["pkg1", "pkg2"],
            "package_version": ["1.0", "2.0"],
            "file_path": ["/path1", "/path2"],
            "source_tag": ["tag1", "tag1"],
            "severity": ["High", "Medium"]
        })

        resp_df = pd.DataFrame({
            "id": ["CVE-2023-1111"],
            "package": ["pkg1"],
            "package_version": ["1.0"],
            "file_path": ["/path1"],
            "source_tag": ["tag1"],
            "response": ["パッチ適用"],
            "status": ["完了"],
            "memo": ["テストメモ"]
        })

        result = merge_with_responses_multi(vuln_df, resp_df)
        assert len(result) == 2
        assert result[result["id"] == "CVE-2023-1111"]["response"].iloc[0] == "パッチ適用"
        assert result[result["id"] == "CVE-2023-2222"]["response"].iloc[0] == ""


class TestResponseCsvPath:
    """Test response_csv_path function."""

    def test_csv_path(self):
        """Test CSV path generation."""
        path = response_csv_path("test_tag")
        assert str(path).endswith("responses_test_tag.csv")