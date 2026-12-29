# Restore the server from the configuration backup

The backup is made by [backup-config.sh](../../infra/server/backup-config.sh). It holds configuration files, the list
of manually installed packages and the firewall state, not user data or Docker volumes. It contains the Wazuh agent
key, so it is never committed.

**Tested so far:** restoring a single file. A full rebuild from the archive has not been rehearsed.

## Keep the backup current

```bash
sudo ./backup-config.sh
sudo sh -c 'ls -lt /mnt/data/backups/config | head -n 3'
```

Run it after every change of the listed files. The archive lives on a disk of the same server, so copy it to another
machine as well.

## Rebuild

1. Install Ubuntu Server with the user `server`. Keep local console access until SSH is confirmed.
2. Unpack the archive into a separate directory and compare before copying anything into `/`:
   `sudo mkdir /root/restore && sudo tar xzf <archive> -C /root/restore`
3. Add third-party package repositories again with their signing keys (the keys are not in the backup), then install
   the needed packages from `packages-manual.txt`. Install the Wazuh agent in the same version as the manager.
4. Copy the files back in this order, checking each step:
   - `etc/fstab`: compare disk identifiers first; a wrong entry can stop the boot.
   - `etc/netplan`: check the interface name, then apply with `sudo netplan try`.
   - `home/server/.ssh/authorized_keys` (owner `server`, mode 600), then `etc/ssh/sshd_config.d`; check with
     `sudo sshd -t` and keep the current session open while testing a new login.
   - `etc/ufw`: allow SSH before enabling the firewall.
   - `etc/fail2ban/jail.local`, `etc/audit/rules.d` (`sudo augenrules --load`), the remaining files.
   - `var/ossec/etc/ossec.conf` and `client.keys`, then restart `wazuh-agent`.
5. Sign in to Tailscale again.

## Verify

```bash
sudo sshd -T | grep -i passwordauthentication
sudo ufw status
sudo auditctl -l
systemctl is-active ssh fail2ban auditd wazuh-agent
```

Then check on the manager that the agent is `Active` and that a harmless edit of a watched file raises its alert.
