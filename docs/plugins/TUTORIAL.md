# Example Tutorial: HTTP Link Checker

A complete example lives in
`tools/plugin-cli/examples/http-link-checker/` (scaffolded with the
CLI itself).

1. `plugin.json` declares `read-input-text`, `report-findings` and
   `log` — nothing else.
2. `plugin.js` defines `run(input, host)`: it scans `input.text`
   for plain `http://` URLs and returns one `EX-001` finding with
   Bengali/English explanation and remediation.
3. `fixture.json` contains `visit http://example.com/login`, so
   `safephone_plugin.py test` proves exactly one finding.
4. `safephone_plugin.py package` produces the installable file;
   install it from the Plugins panel, paste text, and run it — it
   executes in the sandbox worker, not in the page.

Try changing the fixture to an `https://` URL: the plugin returns
zero findings. That clean-input behavior is required of every
plugin: no evidence, no finding.
