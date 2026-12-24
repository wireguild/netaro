# Measurements from December 18, 2026

**English** · [Русский](results.ru.md)

Apple M4 Pro, OrbStack Linux 7.2.12-orbstack-00394-gbecdd6130068 aarch64, Docker Compose 5.5.0. Xray 26.11.9 (Go 1.27.4), kernel WireGuard with wireguard-tools 1.0.20260223 and nftables 1.1.6. The [Dockerfile](Dockerfile) pins Xray and Alpine by digest. Alpine packages are installed without version pins. The [Compose file](compose.yml) uses a local fixture image and a tagged nginx image. Rebuilding can change tool versions.

[Method and limitations](README.md). Each pair gives payload throughput in Mbit/s and p95 in microseconds. CPU percentages and memory in MiB cover the container group. The final pair under shared policy gives apply and revoke times in microseconds.

## First run

Baseline

- WG 4.873 / 226. CPU 0.02%, memory 20.41.
- VLESS 6.031 / 212. CPU 7.91%, memory 20.60.
- SS 5.594 / 208. CPU 12.90%, memory 20.89.
- Combined WG 3.998 / 322, VLESS 3.769 / 430, SS 3.448 / 450. CPU 19.67%, memory 22.58.

Shared policy

- WG 4.835 / 227. CPU 0.02%, memory 24.02. Apply and revoke 804 / 862.
- VLESS 5.261 / 216. CPU 10.38%, memory 23.43. Apply and revoke 1140 / 1281.
- SS 5.703 / 199. CPU 12.33%, memory 24.13. Apply and revoke 843 / 824.
- Combined WG 4.055 / 318, VLESS 3.774 / 427, SS 3.437 / 449. CPU 21.00%, memory 23.69. Apply and revoke 707 / 770.

## Second run

Baseline

- WG 4.777 / 227. CPU 0.03%, memory 21.03.
- VLESS 5.687 / 211. CPU 9.62%, memory 22.00.
- SS 5.462 / 208. CPU 11.82%, memory 23.50.
- Combined WG 4.018 / 320, VLESS 3.877 / 407, SS 3.503 / 441. CPU 20.24%, memory 23.74.

Shared policy

- WG 4.867 / 226. CPU 0.02%, memory 24.50. Apply and revoke 725 / 886.
- VLESS 5.218 / 213. CPU 9.76%, memory 23.41. Apply and revoke 1006 / 856.
- SS 5.626 / 200. CPU 12.74%, memory 23.55. Apply and revoke 1389 / 843.
- Combined WG 4.018 / 322, VLESS 3.751 / 432, SS 3.495 / 448. CPU 21.01%, memory 22.67. Apply and revoke 853 / 928.

## Acceptance thresholds

The benchmark prints measurements. Compare them manually against these thresholds. On the same machine, versions and short workload, compare each inbound against its baseline in the same run, separately and together. Apply the following thresholds with shared policy enabled.

- Throughput must reach both 80% of baseline and 3 Mbit/s per inbound. The lowest ratio across both runs was 87.2%.
- The p95 limit is 300 µs for one inbound and 600 µs for three. Observed maxima were 227 and 449 µs.
- The three containers together may use up to 30% of one core and 32 MiB. Maxima were 21.01% and 24.50 MiB.
- Applying and revoking a rule must each take at most 3 ms. Maxima were 1.389 and 1.281 ms.

The thresholds allow for variation between runs. If a limit is exceeded, repeat on an idle machine and retain both results. Re-establish the baseline after hardware or workload changes. For full master and agent snapshots, measure receipt-to-acknowledgment time, resource use and the effect of snapshot size on data transfer separately.
