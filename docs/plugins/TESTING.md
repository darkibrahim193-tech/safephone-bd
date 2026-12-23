# Testing Guide

```bash
python3 tools/plugin-cli/safephone_plugin.py validate my-plugin
python3 tools/plugin-cli/safephone_plugin.py test my-plugin
```

`test` checks the manifest, integrity and `run()` entry, then —
when Node.js is available — executes the plugin against
`fixture.json` in an isolated Node `vm` context (no require,
process, fs or network; 5 s script timeout) and validates the
output shape. Without Node it runs contract checks only and says
so. The Node harness is a development aid; production execution
uses the browser Worker sandbox, so also install your package in
the Plugins panel and run it there before publishing.

Host-side tests live in `web/test-tools.mjs` (manifest matrix,
permission gate, output validation, signature, lifecycle, worker
timeout/storage/network blocking via a Node worker_threads
harness) and `tools/plugin-cli/test_plugin_cli.py`.
