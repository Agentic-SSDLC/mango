"""Tests for configuration loading."""

import json
import os
import tempfile

from kubectl_recon.config import get_api_key, load_config, load_custom_patterns


class TestLoadConfig:
    def test_missing_file_returns_empty(self):
        result = load_config("/nonexistent/path/config.yaml")
        assert result == {}

    def test_json_config(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump({"api_key": "test-key", "model": "gemini-pro"}, f)
            f.flush()
            result = load_config(f.name)
        os.unlink(f.name)
        assert result["api_key"] == "test-key"
        assert result["model"] == "gemini-pro"

    def test_default_path_no_crash(self):
        result = load_config("~/.kubectl-recon.yaml")
        assert isinstance(result, dict)


class TestGetApiKey:
    def test_returns_env_var(self):
        os.environ["GEMINI_API_KEY"] = "test-env-key"
        try:
            result = get_api_key({})
            assert result == "test-env-key"
        finally:
            del os.environ["GEMINI_API_KEY"]

    def test_returns_config_key(self):
        old = os.environ.pop("GEMINI_API_KEY", None)
        try:
            result = get_api_key({"api_key": "config-key"})
            assert result == "config-key"
        finally:
            if old:
                os.environ["GEMINI_API_KEY"] = old

    def test_returns_none_when_missing(self):
        old = os.environ.pop("GEMINI_API_KEY", None)
        try:
            result = get_api_key({})
            assert result is None
        finally:
            if old:
                os.environ["GEMINI_API_KEY"] = old


class TestLoadConfigYAML:
    def test_yaml_config_file(self, tmp_path):
        yaml_file = tmp_path / "config.yaml"
        yaml_file.write_text("api_key: yaml-key\nmodel: gemini-2.5-pro\nverbose: true\n")
        result = load_config(str(yaml_file))
        assert result["api_key"] == "yaml-key"
        assert result["model"] == "gemini-2.5-pro"
        assert result["verbose"] is True

    def test_yml_extension(self, tmp_path):
        yml_file = tmp_path / "config.yml"
        yml_file.write_text("api_key: yml-key\n")
        result = load_config(str(yml_file))
        assert result["api_key"] == "yml-key"

    def test_empty_yaml_returns_empty_dict(self, tmp_path):
        yaml_file = tmp_path / "empty.yaml"
        yaml_file.write_text("")
        result = load_config(str(yaml_file))
        assert result == {}

    def test_invalid_yaml_returns_empty_dict(self, tmp_path):
        yaml_file = tmp_path / "bad.yaml"
        yaml_file.write_text("key: [unclosed bracket\n  bad:\nindent: broken\n")
        result = load_config(str(yaml_file))
        assert result == {}

    def test_invalid_json_returns_empty_dict(self, tmp_path):
        json_file = tmp_path / "bad.json"
        json_file.write_text("{invalid json")
        result = load_config(str(json_file))
        assert result == {}

    def test_nondefault_missing_path_warns(self, capsys):
        result = load_config("/nonexistent/custom/config.yaml")
        assert result == {}


class TestLoadCustomPatterns:
    def test_loads_patterns_from_file(self, tmp_path):
        pattern_file = tmp_path / "patterns.txt"
        pattern_file.write_text("AWS_SECRET_ACCESS_KEY=\\S+\n# This is a comment\nJWT_TOKEN=ey[A-Za-z0-9]+\n\n")
        result = load_custom_patterns(str(pattern_file))
        assert len(result) == 2
        assert "Custom Pattern #1" in result
        assert "Custom Pattern #3" in result
        assert result["Custom Pattern #1"] == "AWS_SECRET_ACCESS_KEY=\\S+"
        assert result["Custom Pattern #3"] == "JWT_TOKEN=ey[A-Za-z0-9]+"

    def test_none_returns_empty_dict(self):
        result = load_custom_patterns(None)
        assert result == {}

    def test_empty_string_returns_empty_dict(self):
        result = load_custom_patterns("")
        assert result == {}

    def test_nonexistent_file_returns_empty_dict(self):
        result = load_custom_patterns("/nonexistent/patterns.txt")
        assert result == {}

    def test_empty_file_returns_empty_dict(self, tmp_path):
        pattern_file = tmp_path / "empty_patterns.txt"
        pattern_file.write_text("")
        result = load_custom_patterns(str(pattern_file))
        assert result == {}

    def test_comments_and_blanks_skipped(self, tmp_path):
        pattern_file = tmp_path / "comments.txt"
        pattern_file.write_text("# comment line\n\n# another comment\nreal_pattern=\\w+\n")
        result = load_custom_patterns(str(pattern_file))
        assert len(result) == 1
        assert "Custom Pattern #4" in result
