## What changes

Short description of the rule or tooling change and why.

## Checklist

Items about rules do not apply to tooling-only changes; mark them as not applicable.

- [ ] The write-up states the hypothesis: which adversary behavior, and why it is visible in the chosen data source
- [ ] The rule has a unique `id`, a `level`, ATT&CK technique tags and a non-empty `falsepositives`
- [ ] Samples are added: at least one positive and one negative in `tests/samples/<rule-id>/`
- [ ] The write-up in `docs/detections/` is complete, including false positives and analyst actions
- [ ] The behavior was reproduced only in the lab VMs, never on the host or the server
- [ ] CI is green
- [ ] The change contains no secrets, keys, certificates, real hostnames or real IP addresses
