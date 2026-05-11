# Migration Guide: kubectl-gemini → mango

The project has been renamed from `kubectl-gemini` to `mango` to better reflect its purpose as a reconnaissance and security scanning tool for pentesters and security teams.

## Why the Change?

- **Pentester-friendly**: "recon" is immediately recognizable to security professionals
- **Tool-agnostic**: Not tied to a specific AI provider
- **Clear purpose**: Reflects reconnaissance and security scanning mission
- **Better alignment**: Works perfectly with the existing `--target-brief` mode

## What Changed

### File Names

| Old | New |
|-----|-----|
| `kubectl-gemini.py` | `mango.py` |
| `~/.kubectl-gemini.yaml` | `~/.mango.yaml` |

### Command Usage

All commands are the same, just replace `kubectl-gemini` or `kubectl gemini` with `mango` or `oc mango`:

**Before:**
```bash
kubectl gemini -n production -o audit.md
kubectl gemini -A --target-brief
```

**After:**
```bash
oc mango -n production -o audit.md
oc mango -A --target-brief
```

### Configuration File

**Before:**
```yaml
# ~/.kubectl-gemini.yaml
api_key: "your-api-key"
model: "gemini-2.5-pro"
```

**After:**
```yaml
# ~/.mango.yaml
api_key: "your-api-key"
model: "gemini-2.5-pro"
```

Note: The API is still Gemini - only the tool name changed!

## Migration Steps

### 1. For Manual Installations

```bash
# Rename the script
mv kubectl-gemini.py mango.py

# Rename config file (if you have one)
mv ~/.kubectl-gemini.yaml ~/.mango.yaml

# Update kubectl plugin (if installed)
sudo mv /usr/local/bin/kubectl-gemini /usr/local/bin/mango
# or
mv ~/.kube/plugins/kubectl-gemini ~/.kube/plugins/mango
```

### 2. For CI/CD Pipelines

Update your CI/CD scripts to use the new name:

**GitHub Actions:**
```yaml
# Before
- name: Download kubectl-gemini
  run: curl -O https://raw.githubusercontent.com/yourrepo/kubectl-gemini.py

# After
- name: Download mango
  run: curl -O https://raw.githubusercontent.com/yourrepo/mango.py
```

**GitLab CI:**
```yaml
# Before
- curl -O https://raw.githubusercontent.com/yourrepo/kubectl-gemini.py

# After
- curl -O https://raw.githubusercontent.com/yourrepo/mango.py
```

**Shell Scripts:**
```bash
# Before
python3 kubectl-gemini.py -n production --offline-only --format sarif -o results.sarif

# After
python3 mango.py -n production --offline-only --format sarif -o results.sarif
```

### 3. For Aliases and Wrappers

If you have shell aliases or wrapper scripts:

```bash
# Before
alias k8s-scan='kubectl gemini'

# After
alias k8s-scan='oc mango'
```

## What Didn't Change

✅ All command-line flags (same flags, same behavior)
✅ SARIF output format
✅ AI provider (still uses Gemini API)
✅ Environment variables (`GEMINI_API_KEY` is still the same)
✅ All scanning features and modes
✅ Output formats and reports

## Backwards Compatibility

**There is NO backwards compatibility** - you must rename the script and update your commands. This is a one-time breaking change.

However:
- Old config files work if renamed
- SARIF output is still valid (just shows "mango" as the tool name)
- All scan results have the same format

## Quick Migration Checklist

- [ ] Rename `kubectl-gemini.py` to `mango.py`
- [ ] Rename `~/.kubectl-gemini.yaml` to `~/.mango.yaml` (if exists)
- [ ] Update kubectl plugin installation (if installed as plugin)
- [ ] Update CI/CD pipelines to use new script name
- [ ] Update shell aliases/functions
- [ ] Update documentation/runbooks
- [ ] Notify team members of the name change

## Need Help?

If you encounter issues during migration:

1. Check that you renamed all files correctly
2. Verify your config file is at `~/.mango.yaml`
3. Test with: `python3 mango.py --help`
4. Open an issue at: https://github.com/anthropics/mango/issues

## Timeline

- **Old name deprecated**: Immediately (as of this commit)
- **Support for old name**: None (breaking change)
- **New name standard**: Now and forward

---

**TL;DR:** Rename `kubectl-gemini` to `mango` everywhere. Everything else works the same!
