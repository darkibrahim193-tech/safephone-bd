# Getting Started

You need Python 3 (CLI) and, for executing tests, Node.js. No
packages to install; the CLI is standard-library only and runs on
Termux, Kali NetHunter, Kali Linux, Arch Linux and other terminals.

```bash
python3 tools/plugin-cli/safephone_plugin.py init my-plugin \
  --id com.example.my-plugin --name "My Plugin" --author "Your Name"
python3 tools/plugin-cli/safephone_plugin.py test my-plugin
python3 tools/plugin-cli/safephone_plugin.py package my-plugin
```

This creates `plugin.json` (manifest), `plugin.js` (your code),
`fixture.json` (test input) and a README. The package command
produces `com.example.my-plugin-1.0.0.spplugin.json`, which a user
installs from the Plugins panel after reviewing permissions.

A plugin is one async function:

```js
async function run(input, host) {
  return { findings: [ /* shared-schema findings */ ],
           details: { /* optional string map */ } };
}
```

You only receive input your manifest permissions declare. Network
APIs do not exist inside the sandbox.

## Phase 33: CLI access to plugins

First-party plugins can also be listed and run from the unified
CLI (local input only, same permission gating):

```
node tools/safephone-cli/safephone.mjs plugin list
node tools/safephone-cli/safephone.mjs plugin run bd.safephone.headers --input input.json
```

Third-party plugin development still uses
`tools/plugin-cli/safephone_plugin.py` (init/validate/test/build/
package/keygen/sign/inspect) and the browser Worker sandbox.
See `docs/CLI-REFERENCE.md`.
