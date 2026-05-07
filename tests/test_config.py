"""Tests for configuration loading."""

import json
import os
import tempfile

from kubectl_recon.config import get_api_key, load_config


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
