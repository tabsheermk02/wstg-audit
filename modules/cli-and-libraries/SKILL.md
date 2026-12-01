# Module: CLI Tools & Libraries (`CLI-LIB`)

Load this module when `repo_profile.json` classifies the repo as `cli-tool`, `ml-library`, or `generic-library` (where web/HTTP checks are `NOT_APPLICABLE`).

## Priority Checks
1. **Command Injection (`CWE-78`):** Trace CLI arguments, config values, or file names into `subprocess.run(..., shell=True)`, `os.system`, `exec.Command("sh", "-c", ...)`, or `child_process.exec`.
2. **Unsafe Deserialization (`CWE-502`):** Flag `pickle.loads`, `torch.load(..., weights_only=False)`, `yaml.load` (without `SafeLoader`), or `marshal.loads` on untrusted model/config files.
3. **Path Traversal & Zip Slip (`CWE-22`):** Check archive extraction (`tarfile.extractall`, `zipfile.extractall`) and file write paths for missing `.resolve()` prefix validation.
4. **Insecure Temp Files:** Flag predictable `/tmp/...` paths instead of `tempfile.mkstemp` / `NamedTemporaryFile`.
