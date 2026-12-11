# ARGUS — Isolated Security Laboratory

## 1. Purpose

The ARGUS laboratory provides an isolated environment for generating
and collecting authentication and HTTP logs, validating ingestion,
testing detection rules, and evaluating anomaly detection.

- Jira: ARG-58
- Requirements: FR-LAB-01, FR-LAB-07
- Acceptance test: AT-21

## 2. Laboratory architecture

| Component | Configuration |
|---|---|
| Host operating system | Windows |
| Hypervisor | VMware Workstation |
| Target VM | Ubuntu 22.04.5 LTS |
| Source VM | Kali Linux Rolling |
| Virtual network | VMnet1 (Host-only) |
| Subnet | 192.168.33.0/24 |
| Ubuntu IPv4 | 192.168.33.131 |
| Kali IPv4 | 192.168.33.130 |
| Address assignment | DHCP |
| Timezone | UTC on both VMs |

The addresses above describe the validated configuration on
2026-12-11. DHCP-assigned addresses may change.

Both VMs communicate through the host-only network.
No NAT or bridged adapter is active during laboratory testing.

## 3. Ubuntu target

The Ubuntu VM provides the services monitored by ARGUS.

| Service | Port | Log location |
|---|---|---|
| OpenSSH | TCP 22 | /var/log/auth.log |
| Apache HTTP Server | TCP 80 | /var/log/apache2/access.log |
| Rsyslog | Local service | /var/log/syslog |

Verify the services:

```bash
systemctl is-active ssh apache2 rsyslog
sudo ss -lntp | grep -E ':(22|80)\b'
```

Apache must use the combined access log format.

```apache
CustomLog ${APACHE_LOG_DIR}/access.log combined
```

Verify the configuration:

```bash
sudo grep -nE 'LogFormat|CustomLog' \
  /etc/apache2/apache2.conf \
  /etc/apache2/sites-enabled/*.conf
```

## 4. Kali source

Kali Linux provides the tools required for subsequent
controlled security evaluation scenarios.

| Tool | Purpose |
|---|---|
| Hydra | Controlled SSH authentication testing |
| Nikto | Controlled HTTP security scanning |
| SSH | Normal authentication validation |
| curl | Normal HTTP request validation |

Hydra and Nikto installation was verified.
Neither attack tool was executed during ARG-58 validation.

## 5. Network isolation

Configure both virtual machines to use the same host-only
virtual network.

Disable all NAT and bridged adapters during testing.

Verify the network configuration on both VMs:

```bash
ip -br addr
ip route
ip -6 route
```

Verify connectivity between the two laboratory VMs using
their current host-only IPv4 addresses.

Verify that external destinations have no available route:

```bash
ip route get 1.1.1.1
ip -6 route get 2606:4700:4700::1111
```

Both route lookups must return a network-unreachable result.

These commands perform route lookups without sending
traffic to the external destinations.

On the Windows host, verify that IP forwarding and
Internet Connection Sharing are not enabled.

```powershell
Get-NetIPInterface | Where-Object {$_.Forwarding -eq "Enabled"}
Get-Service SharedAccess,RemoteAccess
```

Ensure that no unrelated machines participate in the
laboratory network during security testing.

## 6. Time configuration

Both VMs must use UTC to support consistent event
normalization and ground-truth correlation.

```bash
sudo timedatectl set-timezone UTC
timedatectl
date -u '+%Y-%m-%dT%H:%M:%SZ'
```

The Ubuntu terminal uses the en_US.UTF-8 locale.

UTC configuration was verified on both VMs.
Windows NTP synchronization was successful, and VMware
time synchronization is enabled on both VMs.
Exact clock offset remains unmeasured.

## 7. Validation results

Validation date: 2026-12-11.

| Verification | Result |
|---|---|
| Ubuntu to Kali connectivity | PASS: 4/4 packets |
| Kali to Ubuntu connectivity | PASS: 4/4 packets |
| Packet loss | 0% in both directions |
| Ubuntu external IPv4 route | Unreachable |
| Ubuntu external IPv6 route | Unreachable |
| Kali external IPv4 route | Unreachable |
| Kali external IPv6 route | Unreachable |
| Windows IP forwarding | No enabled interfaces reported |
| Windows SharedAccess service | Stopped |
| Windows RemoteAccess service | Stopped |
| OpenSSH service | Active and listening on TCP 22 |
| Apache service | Active and listening on TCP 80 |
| Rsyslog service | Active |
| Apache combined format | Verified |
| Hydra installation | Verified |
| Nikto installation | Verified |
| UTC timezone | Verified on both VMs |
| Normal HTTP request | HTTP 200 |
| Normal SSH authentication | Successful |
| Apache access log generation | Verified |
| SSH authentication log generation | Verified |
| VMware time synchronization | Enabled on both VMs |
| Exact clock offset | Not independently measured |

The HTTP and SSH validation requests originated from
the Kali VM and targeted the Ubuntu VM.

Real log generation was confirmed by inspecting the
corresponding Ubuntu log files.

This initial validation confirms service availability
and log generation. Subsequent real log ingestion
validation is documented in Section 13.
Neither test establishes detection accuracy.

## 8. Safety requirements

All security testing must remain within the authorized,
team-owned laboratory environment.

Before every security evaluation:

1. Verify the current VM addresses.
2. Verify that both VMs use the host-only network.
3. Verify that external routes are unavailable.
4. Verify that no unrelated machines are connected.
5. Verify UTC clock consistency.
6. Confirm that the normal baseline has been validated.
7. Confirm that the baseline manifest has been committed.

Do not target external systems, public IP addresses,
production infrastructure, or unauthorized machines.

Stop testing immediately if laboratory isolation changes.

## 9. Log handling and privacy

Raw laboratory captures must remain local and must not
be committed to the repository.

Do not commit:

- Real authentication or HTTP log files.
- Credentials, passwords, tokens, or private SSH keys.
- Personal information contained in captured events.
- Unreviewed capture metadata containing personal data.

Use synthetic or appropriately sanitized fixtures
for version-controlled tests.

Preserve original capture timestamps and metadata.
Do not modify raw logs to change evaluation results.

Follow the capture conventions documented in the
[normal baseline guide](baseline/README.md).

### Privacy review results

- No tracked raw captures or data directory files were found.
- Six tracked log files were identified as test fixtures.
- Sampled fixture entries use documentation-range IP addresses.
- No private key or credential filenames were identified.
- Git exclusion rules were verified for raw data, scenario
  captures, GeoIP databases, and .env files.

The review covered tracked filenames, sampled fixture contents,
and ignore rules. It was not an exhaustive secret or history audit.

## 10. Evaluation workflow

The laboratory supports the following evaluation stages:

1. ARG-58: Isolated laboratory preparation.
2. ARG-59: Normal-only baseline capture and validation.
3. ARG-60: Controlled SSH evaluation capture.
4. ARG-61: Controlled HTTP evaluation capture.
5. ARG-62: Detector evaluation.
6. ARG-63: Per-rule precision and recall evaluation.

Attack scenarios must not begin before the validated
baseline manifest is available.

The baseline guide defines the capture structure,
metadata conventions, and validation procedure.

## 11. Deviations and limitations

- VMware Workstation is used instead of the specified
  VirtualBox hypervisor.
- Ubuntu 22.04.5 LTS is used instead of the specified
  Ubuntu 24.04 LTS target.
- Both deviations are accepted by the lab owner and
  remain subject to team review during PR acceptance.
- Windows is NTP synchronized. Both VMs use VMware
  time synchronization and UTC. Exact clock offset
  has not been independently measured.
- Ubuntu was restarted successfully. All required services
  remained active. Additional security updates are deferred
  to a separate maintenance session.
- The validated baseline manifest was not present in
  the repository at the time of inspection.

No changes to the centralized ECS schema, ingestion
modules, detection rules, analytics, or project
configuration are introduced by this documentation.

## 12. Final infrastructure validation

Validation date: 2026-12-11.

| Component | Result |
|---|---|
| VMware network | VMnet1 host-only |
| Subnet | 192.168.33.0/24 |
| Windows host | 192.168.33.1 |
| Ubuntu target | 192.168.33.131 |
| Kali source | 192.168.33.130 |
| External default routes | None on either VM |
| Windows IP forwarding | Disabled |
| Windows connection sharing | Stopped |
| Unrelated running VMs | None identified on VMnet1 |
| Kali secondary adapter | Disabled |
| Windows time synchronization | Successful |
| VMware time synchronization | Enabled on both VMs |
| VM timezone | UTC |
| Ubuntu restart requirement | Resolved |
| Ubuntu services after restart | All active |
| Ubuntu-to-Kali packet loss | 0% |

VMware configuration uses the host-only network adapter
on each VM. The unused Kali secondary adapter remains
disconnected. DHCP addresses must be checked before each
evaluation session.

The network membership review used the Windows neighbor
table and VMware GUI inspection. Exact clock offset was
not independently measured.

## 13. Real log ingestion validation

Small real log samples were collected from Ubuntu and
transferred to the Windows host using SCP.

Raw logs and generated outputs were stored separately
under the Git-ignored data/arg58-validation/ directory.

| Dataset | Raw records | Events | Rejected |
|---|---:|---:|---:|
| system.auth | 100 | 1 | 99 |
| apache.access | 1 | 1 | 0 |
| syslog | 100 | 100 | 0 |
| Total | 201 | 102 | 99 |

The ARGUS detect command completed successfully with
eight detection rules and zero alerts.

Exported ECS events were verified:

- One successful ssh_login event.
- One successful http_request event.
- 100 syslog_message events with unknown outcome.

The authentication sample contained exactly one record
matching the supported SSH authentication patterns.
The remaining records were rejected without interrupting
the pipeline.

The CLI also correctly prevented output files from being
written inside the raw input directory.

This smoke test does not establish detection accuracy
or replace the formal normal-only baseline validation.

No raw logs or generated event files were committed.

## 14. Local quality gates

| Check | Result |
|---|---|
| uv lock --check | Passed |
| Ruff lint | Passed |
| Ruff format | 92 files compliant |
| Mypy strict | 33 source files passed |
| Bandit | No findings |
| pip-audit | No known vulnerabilities reported |
| Pytest | 1438 passed |
| Total coverage | 98.88% |
| Required total coverage | 70% |

The local ARGUS package was skipped by pip-audit because
it is not a published dependency.

These checks were executed locally before finalizing
the documentation. No Python source files, dependencies,
detection rules or centralized ECS fields were modified.

Remote CI and team review remain required for PR acceptance.
