# Publishing Guide

There is no central marketplace and no upload step. You publish by
sharing the package file; users install it locally after reviewing
permissions. Repository-based distribution is a future design: a
signed index file listing package URLs + integrity hashes, verified
client-side before the same review flow — not built yet, and no
paid service will be required.

```bash
python3 tools/plugin-cli/safephone_plugin.py package my-plugin
python3 tools/plugin-cli/safephone_plugin.py keygen --out my-key.pem
python3 tools/plugin-cli/safephone_plugin.py sign \
  com.example.my-plugin-1.0.0.spplugin.json --key my-key.pem
python3 tools/plugin-cli/safephone_plugin.py inspect \
  com.example.my-plugin-1.0.0.spplugin.json
```

Signing uses OpenSSL Ed25519 (Python stdlib has no Ed25519). Keep
the private key out of repositories. Bump `version` for every
release; users update by installing the newer package file, and
permission changes require their fresh confirmation.
