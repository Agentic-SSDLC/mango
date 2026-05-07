"""Configuration loading and API key management."""

import json
import os
import sys

try:
    import yaml

    HAS_YAML = True
except ImportError:
    HAS_YAML = False

from kubectl_recon.constants import DEFAULT_CONFIG_PATH, ENV_API_KEY


def load_config(config_path):
    """Loads configuration from a YAML or JSON file."""
    expanded_path = os.path.expanduser(config_path)
    if not os.path.exists(expanded_path):
        if config_path != DEFAULT_CONFIG_PATH:
            print(f"⚠️ Warning: Config file not found at {expanded_path}", file=sys.stderr)
        return {}

    _, ext = os.path.splitext(expanded_path)
    is_yaml = ext.lower() in [".yaml", ".yml"]

    try:
        with open(expanded_path) as f:
            if is_yaml:
                if not HAS_YAML:
                    print("❌ Error: YAML config used but PyYAML not installed.", file=sys.stderr)
                    sys.exit(1)
                return yaml.safe_load(f) or {}
            else:
                return json.load(f)
    except Exception as e:
        print(f"⚠️ Warning: Error parsing config: {e}", file=sys.stderr)
        return {}


def get_api_key(config):
    """Retrieves API Key from environment variable or config file. Returns None if not found."""
    return os.environ.get(ENV_API_KEY) or config.get("api_key") or None


def load_custom_patterns(pattern_file):
    """Loads custom regex patterns from a file (one per line)."""
    patterns = {}
    if not pattern_file:
        return patterns

    try:
        with open(pattern_file) as f:
            for i, line in enumerate(f):
                line = line.strip()
                if line and not line.startswith("#"):
                    patterns[f"Custom Pattern #{i + 1}"] = line
        print(f"✅ Loaded {len(patterns)} custom log patterns.", file=sys.stderr)
    except Exception as e:
        print(f"⚠️ Warning: Could not load pattern file: {e}", file=sys.stderr)

    return patterns
