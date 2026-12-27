# Evaluation results

Rules: commit `9eb4925` (tag `v0.6-tests`). Scenarios were committed before the first run (PR #26).

## Detection

| Detection | Scenarios | Sigma hits | Wazuh / Suricata hits | Misses |
|---|---|---|---|---|

## Misses and why

## Calm sessions

| Hours | Archived events | Project alerts | Explanation of each alert |
|---|---|---|---|

## Limitations

- The scenarios were written by an assistant that had seen the rules; this can shift the results in either direction.
- One run per scenario, in one small lab.
- The calm data was planned as 3 days and shortened to sessions of a few hours. With no alerts in T hours the 95%
  upper bound is about 3/T alerts per hour; daily and weekly activity is not represented.
- Whoami and the local Administrators rule have no native Wazuh rule of this project; their Sigma form is evaluated
  on archived events (the Administrators change is also covered by built-in rule 60154).

## After fixes

Changes made after the first run are reported here separately and do not replace the numbers above.
