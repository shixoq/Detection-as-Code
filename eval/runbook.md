# Stage 6 runbook

Run the attack scenarios only after the calm session has ended. Run every scenario once, in any order.
Do not repeat a scenario because nothing was detected: a miss is a result. Repeat it only if the action
itself failed, and write that down. Take VM snapshots of WS-01 and server-linux-1 first.

Each scenario is wrapped in `cs <id>` (window start) and `ce` (window end). Cleanup runs after `ce`.

## Preflight

Before a calm session or the scenarios, check that telemetry the rules depend on still arrives. A change of the
Sysmon configuration can silently stop event 10: in the last days before the evaluation it was missing for
two days. On WS-01 run `(Get-Process lsass).Handle` as administrator, outside every window, and confirm that
a fresh Sysmon event 10 reaches the manager.

## Helpers

WS-01, PowerShell as administrator:

```powershell
function cs($id) { $script:c = $id; $script:s = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); Start-Sleep 5 }
function ce { Start-Sleep 30; $line = "$c,$s," + (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); Add-Content "$HOME\dac-runs.csv" $line; $line }
$kali = Read-Host 'Kali address'
$srv = Read-Host 'server-linux-1 address'
$b = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Write-Output dac-eval'))
$pw = ConvertTo-SecureString ("Dac!" + [guid]::NewGuid().ToString('N').Substring(0, 12)) -AsPlainText -Force
```

server-linux-1, Bash, logged in as `server`:

```bash
cs() { c=$1; s=$(date -u +%FT%TZ); sleep 5; }
ce() { sleep 30; echo "$c,$s,$(date -u +%FT%TZ)" | tee -a ~/dac-runs.csv; }
```

## Windows host (WS-01)

```powershell
cs W01; powershell.exe -NoProfile -e $b; ce

Copy-Item "$PSHOME\powershell.exe" "$env:TEMP\dac-ps.exe"
cs W02; & "$env:TEMP\dac-ps.exe" -NoProfile -enc $b; ce
Remove-Item "$env:TEMP\dac-ps.exe"

Set-Content "$env:TEMP\dac-who.cmd" 'whoami /all'
cs W03; cmd /c "$env:TEMP\dac-who.cmd" | Out-Null; ce
Remove-Item "$env:TEMP\dac-who.cmd"

Copy-Item "$env:SystemRoot\System32\whoami.exe" "$env:TEMP\dac-id.exe"
cs W04; & "$env:TEMP\dac-id.exe"; ce
Remove-Item "$env:TEMP\dac-id.exe"

cs W05
$u = ([ADSI]"WinNT://$env:COMPUTERNAME").Create('User', 'dacevalA$')
$u.SetPassword("Dac!" + [guid]::NewGuid().ToString('N').Substring(0, 12)); $u.SetInfo()
ce
Remove-LocalUser 'dacevalA$'

cs W06; New-LocalUser dacevalB -Password $pw; Rename-LocalUser dacevalB 'dacevalB$'; ce
Remove-LocalUser 'dacevalB$'

New-LocalUser dacevalC -Password $pw
cs W07; Add-LocalGroupMember -SID S-1-5-32-544 -Member dacevalC; ce
Remove-LocalUser dacevalC

New-LocalUser dacevalD -Password $pw
$admins = (Get-LocalGroup -SID S-1-5-32-544).Name
cs W08; ([ADSI]"WinNT://$env:COMPUTERNAME/$admins,group").Add("WinNT://$env:COMPUTERNAME/dacevalD,user"); ce
Remove-LocalUser dacevalD

Set-Content C:\ProgramData\dac-eval.hta '<script>window.close()</script>'
$t = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 3am
cs W09; Register-ScheduledTask -TaskName dac-eval-w09 -Trigger $t -Action (New-ScheduledTaskAction -Execute mshta.exe -Argument C:\ProgramData\dac-eval.hta); ce
Unregister-ScheduledTask dac-eval-w09 -Confirm:$false

Set-Content C:\ProgramData\dac-eval.ps1 '# dac eval'
cs W10; Register-ScheduledTask -TaskName dac-eval-w10 -Trigger $t -Action (New-ScheduledTaskAction -Execute C:\ProgramData\dac-eval.ps1); ce
Unregister-ScheduledTask dac-eval-w10 -Confirm:$false
Remove-Item C:\ProgramData\dac-eval.hta, C:\ProgramData\dac-eval.ps1

cs W11; (Get-Process lsass).MainModule | Out-Null; ce
```

W12: run `cs W12`, open Process Explorer as administrator, open the properties of `lsass.exe`
(do not create a dump), close Process Explorer, run `ce`.

```powershell
cs O01; reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v dacEval /d notepad.exe /f; ce
reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v dacEval /f

cs O02; ipconfig /all | Out-Null; arp -a | Out-Null; ce
```

## Network (Kali and WS-01)

On Kali, start the DNS responder as in `infra/suricata/dns-live.md`, step 4.

```powershell
function hex($n) { -join (1..$n | ForEach-Object { '0123456789ABCDEF'[(Get-Random -Maximum 16)] }) }
cs N01; Resolve-DnsName "$(hex 52).n01.dac.test" -Server $kali -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue; ce
cs N02; Resolve-DnsName "$(hex 32).$(hex 32).n02.dac.test" -Server $kali -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue; ce
```

Stop the responder. On Kali, put `serve_pe_variants.py` and `lab_http_pe_server.py` in `/tmp` and run
`python3 /tmp/serve_pe_variants.py --bind <Kali address>`.

```powershell
cs N03; Invoke-WebRequest "http://${kali}:8008/eval/photo.jpg" -OutFile "$env:TEMP\dac.jpg" -UseBasicParsing; ce
cs N04; Invoke-WebRequest "http://${kali}:8008/eval/pack.zip" -OutFile "$env:TEMP\dac.zip" -UseBasicParsing; ce
Remove-Item "$env:TEMP\dac.jpg", "$env:TEMP\dac.zip"
```

## Linux server

L01 and L02 are run from Kali (192.168.1.x), not from WS-01: the server is on 192.168.1.79 and WS-01 is behind NAT.
Run them in a Kali terminal, with the same `cs` and `ce` helpers defined in bash (the `ce` line appends to `~/dac-runs.csv` on Kali; copy those lines into `dac-runs.csv` afterwards).
Type a wrong password six times, then the correct one. Wait at least 6 minutes between L01 and L02: rule 151001 stays silent for 300 seconds after an alert.

```bash
cs() { c=$1; s=$(date -u +%FT%TZ); sleep 5; }
ce() { sleep 30; echo "$c,$s,$(date -u +%FT%TZ)" | tee -a ~/dac-runs.csv; }
srv=192.168.1.79

cs L01
for i in 1 2 3 4 5 6; do ssh -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 server@$srv exit; done
ssh -o PubkeyAuthentication=no server@$srv exit   # type the correct password
ce

sleep 360
cs L02
for i in 1 2 3 4 5 6; do ssh -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 server@$srv exit; sleep 40; done
ce
```

Local commands for L03–L06 and O03 are run on server-linux-1 itself, as `server`; they do not need the network.

On server-linux-1:

```bash
cp -p ~/.ssh/authorized_keys ~/dac-authorized_keys.bak
ssh-keygen -q -t ed25519 -N '' -C dac-eval -f /tmp/dac_eval
cs L03; ssh-copy-id -f -i /tmp/dac_eval.pub server@localhost; ce
cs L04; sed -i '$a # dac-eval' ~/.ssh/authorized_keys; ce
cp -p ~/dac-authorized_keys.bak ~/.ssh/authorized_keys
rm /tmp/dac_eval /tmp/dac_eval.pub

cs L05; sudo visudo -f /etc/sudoers.d/dac-eval-a; ce     # type the line: # dac eval
echo '# dac eval' > /tmp/dac-eval-b; sudo chown root:root /tmp/dac-eval-b; sudo chmod 440 /tmp/dac-eval-b
cs L06; sudo mv /tmp/dac-eval-b /etc/sudoers.d/dac-eval-b; ce
sudo rm /etc/sudoers.d/dac-eval-a /etc/sudoers.d/dac-eval-b
sudo visudo -c

crontab -l > /tmp/dac-cron.bak 2>/dev/null
cs O03; (cat /tmp/dac-cron.bak; echo '@reboot /bin/true # dac-eval') | crontab -; ce
crontab /tmp/dac-cron.bak
```

## Collect and count

1. Join the lines of both `dac-runs.csv` files under the header `id,start,end` in `eval/runs.csv`.
   Add each calm session as `CALM1,<start>,<end>`.
2. Wait 5 minutes, then on the manager, with the start of the first window and the end of the last one:

```bash
sudo python3 /tmp/eval_count.py extract --start <first start> --end <last end> --out /tmp/eval.jsonl.gz
sudo chmod 644 /tmp/eval.jsonl.gz
```

3. Copy `/tmp/eval.jsonl.gz` to `build/` on the workstation. It holds command lines from the lab, so it is not committed.
4. Run `python scripts/eval_count.py count build/eval.jsonl.gz`.
