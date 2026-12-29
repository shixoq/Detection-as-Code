# Alert triage

The full analyst actions and known false positives are in each write-up. This page is the first step.

## For every alert

1. Note the time (UTC), host, user, rule id and the raw event.
2. Ask whether it is expected: an administrator task, an update, a test scenario.
3. Look at events of the same host a few minutes before and after.
4. If it is not explained, save the evidence before changing anything on the host, then contain it
   (disconnect the VM or block the source).
5. Record the decision. A repeated benign source is a reason to review the rule, not to ignore the alert.

## By rule

| Rule | Alert | First checks | Details |
|---|---|---|---|
| 150001, Sigma | Encoded PowerShell | Decode the Base64 (UTF-16LE), check parent and user | [write-up](../detections/powershell-encoded-command.md) |
| Sigma | Whoami | Look for other discovery commands from the same parent | [write-up](../detections/whoami-execution.md) |
| 150002, Sigma | Scheduled task | Read the action, account and trigger in the task XML | [write-up](../detections/scheduled-task-creation.md) |
| 60154, Sigma | Added to Administrators | Who added whom; is the account new (4720) | [write-up](../detections/user-added-to-local-administrators.md) |
| 150003, Sigma | Account ending in `$` | Creator and creating process; was it added to a group | [write-up](../detections/hidden-local-account-creation.md) |
| 150004, Sigma | LSASS memory read | Path, signature and parent of the source process; look for a dump file | [write-up](../detections/lsass-memory-read.md) |
| 151001, 151002 | SSH failures (then success) | Source address, user, authentication method, fail2ban action | [write-up](../detections/ssh-repeated-failed-logins.md) |
| 151003 | `authorized_keys` changed | `auid`, command, which key was added or removed | [write-up](../detections/authorized-keys-modification.md) |
| 151004 | sudoers changed | `auid`, file, `visudo -c`, compare with the approved configuration | [write-up](../detections/sudoers-modification.md) |
| 153001 | Long hex DNS label | Client, domain, frequency, process on the endpoint | [write-up](../detections/dns-long-hex-label.md) |
| 153002 | PE download over HTTP | Source, file hash and signature, process events on the client | [write-up](../detections/http-pe-download.md) |
