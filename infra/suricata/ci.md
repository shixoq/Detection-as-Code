# Suricata validation in CI

The first [GitHub Actions run](https://github.com/shixoq/Detection-as-Code/actions/runs/49304094471)
failed during `suricata -T`. After the permissions fix, [run 41](https://github.com/shixoq/Detection-as-Code/actions/runs/49307238719)
in PR #18 and [run 42](https://github.com/shixoq/Detection-as-Code/actions/runs/49307367322) on
`main` passed on 2026-12-14, including configuration validation and all three DNS replays.
The same runner and anonymized fixtures have passed on the lab's Suricata 8.0.8 installation.

The updated workflow also includes the HTTP PE fixture manifest and six HTTP EVE checker regression
tests. Native HTTP and DNS replays passed on GW with the extended runner; the
[preserved lab reports](../../tests/suricata/http-pe-download/README.md) are separate from CI.
With the expanded workflow, [run 43](https://github.com/shixoq/Detection-as-Code/actions/runs/49820394406) in PR #19 and [run 44](https://github.com/shixoq/Detection-as-Code/actions/runs/49820648456) on
`main` passed on 2026-12-16.

The `Validate and replay Suricata rules` job in [ci.yml](../../.github/workflows/ci.yml) uses
the community `jasonish/suricata` image, pinned to the Linux amd64 manifest digest:

```text
jasonish/suricata@sha256:a8277a84662969927de6bf6fd1848f64f353e47dd498d1b7d11f75b89096be1f
```

On 2026-12-12, Docker Hub metadata for tag `8.0.8` associated this digest with Linux amd64 and
reported a last push on 2026-10-29. The referenced registry manifest and image configuration were
also read: its install history includes Python 3, and its entrypoint is `/docker-entrypoint.sh`.
The job overrides that entrypoint with `python3` to run the project checker directly, without
the image's normal live-sensor initialization or update behavior.

## Container permissions

Run 40 confirmed Suricata 8.0.8, then failed before replay. The checkout owner's UID could not
read `/etc/suricata/classification.config`. In the pinned image, `classification.config` and
`reference.config` have mode `0600` and belong to `suricata`. The job uses that account and adds
the runner's group for write access to `build/suricata-ci/` (mode `0775`). The checkout is mounted
read-only with a separate writable mount for that directory.

## Checks and output

1. Pull the pinned image on an Ubuntu 24.04 hosted runner.
2. For each of the DNS and HTTP PE manifests, run [scripts/test_suricata.py](../../scripts/test_suricata.py)
   as `suricata` in `/work` and verify the engine reports version 8.0.8.
3. Validate the isolated configuration and corresponding project rule with `suricata -T`.
4. Replay each manifest's mixed, positive, and negative captured fixtures with checksums enabled.
5. Check exact DNS request/response names or HTTP method/URL/status/MIME/body-length metadata, then
   exact alert names/counts, SID, revision, endpoints and direction. Negative traffic must be parsed;
   an empty replay cannot pass. HTTP records may omit `app_proto`; alert protocol checks remain strict.
6. On failure, print the last 40 lines of each available `engine.log` in the job log.
7. Upload available reports, EVE output, and engine logs as `suricata-results`, including failed
   runs that produced output. Retain artifacts for 14 days.

Network access and Linux capabilities are disabled for the replay container; packet capture
capabilities are unnecessary when reading files. Image download occurs in the preceding step.
Output is under ignored `build/suricata-ci/`; raw lab data is not an input to this job.
Each detection has a separate subdirectory and `report.json`, with engine logs one level below it.
The existing validation job runs `tests/test_suricata_http.py` with standard-library `unittest`.

Add `Validate and replay Suricata rules` to the required status
checks of the `main` ruleset. A workflow job's existence alone does not make it a required merge check.
The existing Sigma validation job remains separate.

## Sources for the pin

- [Docker Hub tag metadata](https://hub.docker.com/v2/repositories/jasonish/suricata/tags/8.0.8/)
- [Image project](https://github.com/jasonish/docker-suricata)
- [Upload artifact v7.0.2 tag](https://github.com/actions/upload-artifact/releases/tag/v7.0.2)

The upload action is pinned to commit `cf430e030ddbb5b0abf93d22962f4752f3646cd9`, verified from
the tag reference. Its action metadata specifies Node 24.
