# nfcapd IPFIX template parser memory leak

https://github.com/phaag/nfdump/security/advisories/GHSA-68qf-3r5m-mmqg

One unauthenticated UDP datagram makes the nfdump collector leak 24 KiB of heap memory.
Flooding the collector exhausts its memory and kills it. Affected: 1.7.10 (Debian sid
package `nfdump` 1.7.10-1) and upstream master. Root cause and analysis:
[docs/report.md](docs/report.md), [docs/report-en.md](docs/report-en.md).

## Layout

| Path | Description |
| --- | --- |
| `docs/report.md` | 漏洞根因与利用分析 |
| `docs/report-en.md` | English version |
| `docs/advisory.md` | 上报内容：GitHub Security Advisory 表单的五个字段 |
| `poc/Dockerfile` | Debian sid target, installs `nfdump=1.7.10-1` |
| `poc/docker-compose.yml` | Single target container, 9995/udp, 64 MB memory limit |
| `poc/run.sh` | Build, start, send, report, tear down |
| `poc/exp/exp.py` | The trigger |

## Reproduction

Docker and Docker Compose are the only requirements on the host.

```sh
sh poc/run.sh
```

The script builds the image, starts the collector with a 64 MB memory limit, sends the
trigger datagrams from inside the collector container until the collector is killed by the
OOM killer, and tears everything down on exit.

```
=== nfcapd IPFIX template parser memory leak (CWE-401) ===
collector RSS before: 2580 kB
datagrams sent: 20000
nfcapd killed, container exit code 137 (137 = SIGKILL from the OOM killer)
nfdump-poc2-target  | Process_ipfix: [1] Not enough data for template elements! required: 4100, left: 4096
```

Without the memory limit the growth is linear and never plateaus: with 500000 datagrams the
collector of the official package grew from 2.4 MB to 1.5 GB, see `docs/report.md`.

The same reproduction as manual steps is in `docs/advisory.md`.

The trigger runs standalone against any reachable collector:

```sh
python3 poc/exp/exp.py <host> 9995 [count]
```
