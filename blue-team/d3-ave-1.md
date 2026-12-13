# D3 AVE(1)

## Asset Vulnerability Enumeration

## Asset Vulnerability Enumeration (D3-AVE)

### Check List

* [ ] Start with an approved, up-to-date Asset Inventory and written authorization (scope, time window, owner).
* [ ] Enumerate hardware, firmware, operating systems, software, packages, services, ports, protocols, and exposed interfaces.
* [ ] Record the owner, hostname, IP address, version, configuration, dependencies, and trust relationships of each asset.
* [ ] List existing containers and images, and the packages inside them.
* [ ] Record network devices (router, switch, firewall) with model, OS version, and firmware.
* [ ] Map assets and components to CVEs, CWEs, and vendor security advisories.
* [ ] Validate applicability against the exact version, patch level, configuration, and architecture.
* [ ] Assess severity, exploitability (KEV and EPSS), network exposure, and business impact.
* [ ] Identify missing patches, insecure defaults, and unsupported or end-of-life components.
* [ ] Correlate findings with authenticated scans, configuration audits, and endpoint telemetry.
* [ ] Remove duplicate, false-positive, and non-actionable findings, and record why.
* [ ] Prioritize remediation by risk, exposure, exploit availability, and asset criticality.
* [ ] Record evidence, affected assets, data sources, remediation status, and reassessment results.
* [ ] Report everything that was not checked separately. "No findings" is not the same as "not assessed".

### Cheat Sheet

> **Scope:** Run commands only against assets explicitly included in the organization's written authorization. Prefer authenticated, non-disruptive checks. These commands collect inventory and vulnerability evidence; they do not prove exploitability by themselves.

> **Before you start:** run the [Evidence Collection](d3-ave-1.md#evidence-collection) section first. The commands below save their output under `E` (Linux) or `$E` (Windows).

#### Asset Inventory Preparation

##### [CSV Asset Inventory](https://en.wikipedia.org/wiki/Comma-separated_values)

{% hint style="info" %}
Use two tables: **Assets** (one row per device) and **Components** (one row per software item or package), linked by `Asset_ID`.
{% endhint %}

`assets.csv`

```csv
Asset_ID,Hostname,IP,Type,OS,Owner,Criticality,Exposure
SRV-001,web01,192.168.10.10,server,Ubuntu 24.04,IT,High,Internet
SW-001,sw-core,192.168.10.2,switch,IOS XE 17.9.4,Network,High,Internal
```

`components.csv`

```csv
Asset_ID,Component,Type,Version,Source
SRV-001,nginx,deb,1.24.0-2ubuntu7,dpkg
```

Build the IP list for `nmap` and `naabu` (they do not read the CSV directly):

```bash
awk -F, 'NR>1 && $3!="" {print $3}' assets.csv | sort -u > "$E/inventory/targets.txt"
```

##### [Nmap](https://nmap.org/book/man.html)

{% hint style="info" %}
Collect service banners and an OS estimate for approved targets. `-O` requires root. OS detection is a guess and must be confirmed.
{% endhint %}

```bash
sudo nmap -iL "$E/inventory/targets.txt" \
  -sV -O -T3 \
  -oA "$E/network/nmap"
```

##### [Naabu](https://github.com/projectdiscovery/naabu)

{% hint style="info" %}
Identify TCP ports on approved assets. The input file must contain one IP address or hostname per line.
{% endhint %}

```bash
naabu -list "$E/inventory/targets.txt" \
  -top-ports 1000 \
  -rate 200 \
  -o "$E/network/ports.txt"
```

#### Linux

##### [OS and Kernel Inventory](https://man7.org/linux/man-pages/man1/uname.1.html)

{% hint style="info" %}
Collect distribution, kernel, architecture, host identity, and listening sockets.
{% endhint %}

```bash
{ hostnamectl; cat /etc/os-release; uname -a; } > "$E/inventory/os.txt"
sudo ss -tulpn > "$E/inventory/listening.txt"
```

##### [Debian / Ubuntu Packages](https://manpages.ubuntu.com/manpages/jammy/en/man8/dpkg-query.8.html)

{% hint style="info" %}
Export installed packages only, with their source packages. Distributions usually publish security advisories by source package.
{% endhint %}

```bash
dpkg-query -W -f='${db:Status-Abbrev},${binary:Package},${Version},${source:Package},${source:Version}\n' |
  awk -F, '$1 ~ /^.i/' | cut -d, -f2- > "$E/inventory/deb-packages.csv"
```

##### [RHEL / Rocky / AlmaLinux Packages](https://dnf.readthedocs.io/)

{% hint style="info" %}
Always include `EPOCH`; without it version comparison can be wrong.
{% endhint %}

```bash
rpm -qa --qf '%{NAME},%{EPOCHNUM},%{VERSION},%{RELEASE},%{ARCH},%{SOURCERPM}\n' \
  > "$E/inventory/rpm-packages.csv"
```

##### [Alpine Packages](https://wiki.alpinelinux.org/wiki/Alpine_Package_Keeper)

{% hint style="info" %}
Export installed Alpine packages.
{% endhint %}

```bash
apk list --installed > "$E/inventory/apk-packages.txt"
```

##### [Lynis](https://cisofy.com/lynis/)

{% hint style="info" %}
Run a local audit for configuration weaknesses and hardening gaps. Lynis findings are not automatically CVEs.
{% endhint %}

```bash
sudo lynis audit system --quick | tee "$E/scans/lynis.txt"
```

##### [OpenSSH Version](https://www.openssh.com/)

{% hint style="info" %}
Record the SSH package version (including the distribution patch number) and the effective service configuration.
{% endhint %}

```bash
ssh -V 2>&1
dpkg-query -W openssh-server 2>/dev/null || rpm -q openssh-server
sudo sshd -T | sort > "$E/inventory/sshd-config.txt"
```

#### Windows

##### [PowerShell Operating System Inventory](https://learn.microsoft.com/en-us/powershell/)

{% hint style="info" %}
Take the edition from `Win32_OperatingSystem` and the exact build from the registry. Some legacy fields still report "Windows 10" on Windows 11.
{% endhint %}

```powershell
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$os = Get-CimInstance Win32_OperatingSystem
[pscustomobject]@{
  Host = $env:COMPUTERNAME; Edition = $os.Caption; Release = $cv.DisplayVersion
  Build = "$($os.BuildNumber).$($cv.UBR)"; Arch = $os.OSArchitecture
} | Export-Csv "$E\inventory\os.csv" -NoTypeInformation -Encoding UTF8
```

##### [Installed Applications](https://learn.microsoft.com/en-us/powershell/)

{% hint style="info" %}
Collect applications from the registry. Avoid `Win32_Product`, because querying it can trigger MSI consistency checks. `HKCU` covers the current user only.
{% endhint %}

```powershell
$paths = @(
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
)

Get-ItemProperty $paths -ErrorAction SilentlyContinue |
  Where-Object DisplayName |
  Select-Object DisplayName, DisplayVersion, Publisher |
  Sort-Object DisplayName |
  Export-Csv "$E\inventory\apps.csv" -NoTypeInformation -Encoding UTF8
```

##### [Windows Hotfixes](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-hotfix)

{% hint style="info" %}
Patch evidence. A missing hotfix alone does not prove a vulnerability, because a newer cumulative update may supersede it. Check the build against MSRC.
{% endhint %}

```powershell
Get-HotFix |
  Select-Object HotFixID, Description, InstalledOn |
  Sort-Object InstalledOn -Descending |
  Export-Csv "$E\inventory\hotfixes.csv" -NoTypeInformation -Encoding UTF8
```

##### [Windows Services](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-service)

{% hint style="info" %}
Record services, their state, and listening ports.
{% endhint %}

```powershell
Get-CimInstance Win32_Service |
  Select-Object Name, DisplayName, State, StartMode, PathName |
  Export-Csv "$E\inventory\services.csv" -NoTypeInformation -Encoding UTF8

Get-NetTCPConnection -State Listen |
  Select-Object LocalAddress, LocalPort, OwningProcess |
  Export-Csv "$E\inventory\listening.csv" -NoTypeInformation -Encoding UTF8
```

#### Network Services

##### [Nmap Service Detection](https://nmap.org/book/man-version-detection.html)

{% hint style="info" %}
Identify service names and versions on known, approved ports. Banner versions may not reflect backported patches.
{% endhint %}

```bash
TARGET=192.168.10.10
nmap -sV -p 21,22,25,53,80,110,139,143,443,445,3389,5432,6379,8080,11211 \
  "$TARGET" \
  -oA "$E/services/common"
```

##### Network Devices (Router / Switch / Firewall)

[**SNMP**](http://www.net-snmp.org/docs/man/snmpget.html)

{% hint style="info" %}
Collect device type, model, OS version, and firmware with **read-only** access. Prefer SNMPv3. Keep credentials in `~/.snmp/snmp.conf` (`chmod 600`) so they do not appear in the process list.
{% endhint %}

```
defVersion 3
defSecurityName   <USER>
defSecurityLevel  authPriv
defAuthType       SHA
defAuthPassphrase <AUTH_PASSWORD>
defPrivType       AES
defPrivPassphrase <PRIV_PASSWORD>
```

```bash
snmpget  "$TARGET" 1.3.6.1.2.1.1.1.0          # sysDescr
snmpget  "$TARGET" 1.3.6.1.2.1.1.2.0          # sysObjectID
snmpwalk "$TARGET" 1.3.6.1.2.1.47.1.1.1.1.13  # model
snmpwalk "$TARGET" 1.3.6.1.2.1.47.1.1.1.1.10  # software revision
snmpwalk "$TARGET" 1.3.6.1.2.1.47.1.1.1.1.9   # firmware revision
snmpwalk "$TARGET" 1.3.6.1.2.1.47.1.1.1.1.11  # serial number
```

**Vendor CLI**

{% hint style="info" %}
If SNMP does not answer, sign in with a read-only account and save the output.
{% endhint %}

```
Cisco IOS / IOS XE / NX-OS :  show version ; show inventory
MikroTik RouterOS          :  /system resource print ; /system routerboard print
FortiGate                  :  get system status
Juniper Junos              :  show version ; show chassis hardware
```

##### FTP

[**Nmap FTP Enumeration**](https://nmap.org/nsedoc/scripts/ftp-syst.html)

{% hint style="info" %}
Collect FTP service information and features. Note that `ftp-anon` **attempts an anonymous login**, so it must be covered by the authorization.
{% endhint %}

```bash
nmap -p 21 -sV --script ftp-syst,ftp-anon "$TARGET"
```

[**SearchSploit**](https://www.exploit-db.com/searchsploit)

{% hint style="info" %}
Search public exploit references for a confirmed product and version. A result is a lead, not proof.
{% endhint %}

```bash
searchsploit "PRODUCT VERSION"
searchsploit --cve CVE-YYYY-NNNN
```

##### HTTP / HTTPS

[**Nmap HTTP Enumeration**](https://nmap.org/nsedoc/scripts/http-server-header.html)

{% hint style="info" %}
Collect the HTTP title, server header, and allowed methods. TLS is covered by the next command.
{% endhint %}

```bash
nmap -p 80,443 -sV \
  --script http-title,http-server-header,http-methods \
  "$TARGET"
```

[**Nmap TLS Cipher Enumeration**](https://nmap.org/nsedoc/scripts/ssl-enum-ciphers.html)

{% hint style="info" %}
Review supported TLS versions and cipher suites.
{% endhint %}

```bash
nmap -p 443 --script ssl-enum-ciphers "$TARGET"
```

##### SMB

[**Nmap SMB Protocol Enumeration**](https://nmap.org/nsedoc/scripts/smb-protocols.html)

{% hint style="info" %}
Identify SMB dialects and basic security settings, including SMB2/3 signing.
{% endhint %}

```bash
nmap -p 445 --script smb-protocols,smb-security-mode,smb2-security-mode "$TARGET"
```

##### SSH

[**Nmap SSH Algorithm Enumeration**](https://nmap.org/nsedoc/scripts/ssh2-enum-algos.html)

{% hint style="info" %}
Review the SSH algorithms exposed by the service.
{% endhint %}

```bash
nmap -p 22 --script ssh2-enum-algos "$TARGET"
```

##### Memcached

[**Nmap Memcached Information**](https://nmap.org/nsedoc/scripts/memcached-info.html)

{% hint style="info" %}
Collect Memcached version and service information on the approved host.
{% endhint %}

```bash
nmap -p 11211 -sV --script memcached-info "$TARGET"
```

##### Redis

[**Nmap Redis Information**](https://nmap.org/nsedoc/scripts/redis-info.html)

{% hint style="info" %}
Collect Redis service information. A reachable port or unauthenticated response alone does not prove a CVE (but it is a configuration finding).
{% endhint %}

```bash
nmap -p 6379 -sV --script redis-info "$TARGET"
```

[**Redis CLI**](https://redis.io/docs/latest/develop/tools/cli/)

{% hint style="info" %}
Use only approved read-only commands with authorized credentials. `--askpass` keeps the password out of shell history.
{% endhint %}

```bash
redis-cli -h "$TARGET" -p 6379 --askpass PING
redis-cli -h "$TARGET" -p 6379 --askpass INFO server
```

#### Vulnerability Intelligence

{% hint style="warning" %}
Since April 2026, NIST [prioritizes which CVEs it enriches](https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth). Some CVEs have no NIST CPE or score and are missed by CPE searches. Do not rely on a single source.
{% endhint %}

##### [NVD API](https://nvd.nist.gov/developers/vulnerabilities)

{% hint style="info" %}
CPE matching for network devices and specific products. The API key is optional but raises the rate limit.
{% endhint %}

```bash
curl -sG 'https://services.nvd.nist.gov/rest/json/cves/2.0' \
  -H "apiKey: $NVD_API_KEY" \
  --data-urlencode 'cpeName=cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*' \
  --data 'isVulnerable' | jq -r '.vulnerabilities[].cve.id'
```

##### [OSV](https://google.github.io/osv.dev/api/)

{% hint style="info" %}
For distribution and language packages. It accounts for distribution backports. Provide the source package name and full version.
{% endhint %}

```bash
curl -s https://api.osv.dev/v1/query \
  -d '{"package":{"name":"openssl","ecosystem":"Debian:12"},"version":"3.0.11-1~deb12u2"}' |
  jq -r '.vulns[].id'
```

##### [CVE.org](https://www.cve.org/)

{% hint style="info" %}
Verify CVE identifiers and consult the original record.
{% endhint %}

```
https://www.cve.org/
```

##### Vendor Security Advisories

{% hint style="info" %}
The authoritative source for affected and fixed versions.
{% endhint %}

```
Microsoft : https://msrc.microsoft.com/update-guide
Ubuntu    : https://ubuntu.com/security/notices
Debian    : https://security-tracker.debian.org/tracker/
Red Hat   : https://access.redhat.com/security/security-updates/
Cisco     : https://sec.cloudapps.cisco.com/security/center/publicationListing.x
Fortinet  : https://www.fortiguard.com/psirt
MikroTik  : https://mikrotik.com/supportsec
Juniper   : https://advisory.juniper.net/
```

##### [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [EPSS](https://www.first.org/epss/)

{% hint style="info" %}
KEV means exploitation has been observed. EPSS estimates the probability of exploitation in the next 30 days. Use them for prioritization, not to prove applicability.
{% endhint %}

```bash
curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json |
  jq -r '.vulnerabilities[] | select(.cveID=="CVE-2021-44228") | .dateAdded'
curl -s 'https://api.first.org/data/v1/epss?cve=CVE-2021-44228' | jq '.data[0]'
```

##### [End-of-Life](https://endoflife.date/)

{% hint style="info" %}
Check product support end dates. Confirm with the vendor; distributions may offer extended support.
{% endhint %}

```bash
curl -s https://endoflife.date/api/v1/products/nginx/ | jq '.result.releases[] | {name, isEol, eolFrom}'
```

##### [SearchSploit](https://www.exploit-db.com/searchsploit)

{% hint style="info" %}
Search local Exploit-DB metadata. Do not execute exploit code as part of enumeration.
{% endhint %}

```bash
searchsploit "PRODUCT VERSION"
searchsploit --cve CVE-YYYY-NNNN
```

#### Vulnerability Scanners

##### [Nessus](https://www.tenable.com/products/nessus)

{% hint style="info" %}
Run an authorized, authenticated scan to improve software and patch visibility.
{% endhint %}

1. Open **Scans** and select **New Scan**.
2. Select an appropriate vulnerability assessment template.
3. Add only approved target IP addresses or hostnames.
4. Configure authorized credentials for SSH, Windows, or SNMPv3 where applicable.
5. Save the scan configuration.
6. Start the scan during the approved assessment window.
7. Validate findings against installed versions and vendor advisories.
8. Export the report in CSV or HTML format.

Record at least:

* Asset / Host
* Plugin ID
* CVE
* CVSS and severity
* Detected product and version
* Evidence / plugin output
* Recommended remediation
* Scan authentication status

##### [Greenbone Community Edition](https://greenbone.github.io/docs/)

{% hint style="info" %}
Alternative scanner. Use authenticated checks where possible and validate findings before marking them confirmed.
{% endhint %}

```
https://greenbone.github.io/docs/
```

#### Hardware and Firmware

##### [Linux CPU Inventory](https://man7.org/linux/man-pages/man1/lscpu.1.html)

{% hint style="info" %}
Collect CPU model, architecture, virtualization details, and BIOS version. This is inventory evidence, not a complete hardware assessment.
{% endhint %}

```bash
{ lscpu; sudo dmidecode -t system -t bios -t processor; } > "$E/inventory/hardware.txt"
```

##### [Spectre and Meltdown Checker](https://github.com/speed47/spectre-meltdown-checker)

{% hint style="info" %}
Check Spectre/Meltdown mitigation status. This does not replace BIOS, firmware, microcode, or vendor advisory validation.
{% endhint %}

```bash
sudo ./spectre-meltdown-checker.sh | tee "$E/scans/spectre.txt"
```

#### Container Images

##### [Trivy](https://trivy.dev/)

{% hint style="info" %}
Image assessment falls under D3-CIA (Container Image Analysis), a sub-technique of D3-AVE. Install a pinned version and verify its checksum. Releases `0.69.4` to `0.69.6` were compromised.
{% endhint %}

```bash
docker ps -a  --format '{{.Names}},{{.Image}},{{.Status}}' > "$E/inventory/containers.csv"
docker images --format '{{.Repository}}:{{.Tag}},{{.ID}}'  > "$E/inventory/images.csv"
trivy image --image-src docker --format json --output "$E/scans/trivy-image.json" IMAGE:TAG
```

#### Evidence Collection

##### [Create D3-AVE Evidence Directory](https://www.gnu.org/software/coreutils/)

{% hint style="info" %}
Use a persistent, access-restricted directory for raw output, inventories, validation evidence, and reports. Do not overwrite original evidence, and do not use `/tmp`.
{% endhint %}

Linux (in a root shell, `sudo -i`):

```bash
umask 077
E="/var/lib/d3ave/$(date +%F_%H%M)"
mkdir -p "$E"/{inventory,network,services,scans,validation,reports}
```

Windows (PowerShell, Run as Administrator):

```powershell
$E = "$env:ProgramData\d3ave\$(Get-Date -Format yyyy-MM-dd_HHmm)"
'inventory','network','services','scans','validation','reports' |
  ForEach-Object { New-Item -ItemType Directory "$E\$_" -Force | Out-Null }
icacls $E /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "${env:USERNAME}:(OI)(CI)F"
```

Hash the evidence when you finish:

```bash
find "$E" -type f ! -name SHA256SUMS -exec sha256sum {} + > "$E/SHA256SUMS"
```

#### Automation

##### d3ave.sh / d3ave.ps1

{% hint style="info" %}
Inventories the host, containers, images, and network devices, then (if you agree) matches them against OSV, NVD, KEV, and EPSS. The scripts do not install Docker or Trivy. Results must be validated.
{% endhint %}

```bash
sudo bash d3ave.sh -InstallDeps -Offline                     # prerequisites + inventory only
sudo -E bash d3ave.sh -Subnet 192.168.10.0/24 -Output "$E/reports"
sudo -E bash d3ave.sh -NoHost -Cve -Trivy                    # containers and images only
```

```powershell
powershell -ExecutionPolicy Bypass -File .\d3ave.ps1 -Offline
powershell -ExecutionPolicy Bypass -File .\d3ave.ps1 -Cve -Output "$E\reports"
```

| Option                    | Purpose                           |
| ------------------------- | --------------------------------- |
| `-Offline`                | Inventory only                    |
| `-Cve`                    | Run the CVE lookup without asking |
| `-Trivy`                  | Second CVE engine                 |
| `-StartDocker`            | Start a stopped Docker daemon     |
| `-Subnet` / `-DevicesCsv` | Network devices                   |
| `-Export`                 | `all`, `csv`, `json`, `html`      |

| Output file                   | Content                                  |
| ----------------------------- | ---------------------------------------- |
| `inventory.txt`, `assets.csv` | All assets with versions                 |
| `vulnerable_packages.csv`     | Vulnerable packages                      |
| `vulnerabilities.csv`         | One CVE per row, with status             |
| `report.html`, `report.json`  | Full report, including items not checked |

Limitations: Kali and Fedora system packages get no CVE matching. On Windows only a set of common applications is mapped to CPE. Podman, containerd, and Kubernetes are not assessed.

#### D3-AVE Output

##### Enriched Asset Inventory

{% hint style="info" %}
The final output is the original Asset Inventory enriched with validated vulnerability information.
{% endhint %}

```csv
Asset_ID,Component,Version,CVE,CVSS,Severity,KEV,EPSS,Evidence,Source,Status,Remediation,Owner,Due_Date,Reassessed_On
SRV-001,nginx,1.24.0-2ubuntu7,CVE-YYYY-NNNN,,Unknown,no,,package inventory,OSV,Identified,Check vendor advisory,IT,,
```

##### Finding Status

* `Identified` — Potential issue discovered; not yet validated.
* `Under Validation` — Version, configuration, patch, or platform applicability is being checked.
* `Confirmed` — Evidence supports that the vulnerability applies to the asset.
* `False Positive` — The finding does not apply or cannot be substantiated (record why).
* `Remediated` — Fix applied and verified by reassessment.
* `Accepted Risk` — Formally accepted by the authorized risk owner (with a review date).

### Validation Rules

* A product name match is not enough; validate the exact product, version, build, architecture, and configuration.
* A CVE match from SearchSploit or a scanner is not automatically a confirmed vulnerability.
* Check the vendor or distribution fixed version and the installed patch level before confirming a finding.
* Record a vulnerable software version separately from an exposed or reachable service.
* Preserve scanner and command output as evidence.
* Record scan date, scanner version, authentication status, and target scope.
* Re-scan or otherwise reassess after remediation.

### Important D3-AVE Boundary

D3-AVE is about enumerating vulnerabilities associated with assets represented in the Asset Inventory and enriching that inventory with vulnerability information.

* Network discovery and port scanning provide supporting evidence; they are not the core D3-AVE outcome.
* Scanners, package inventories, vendor advisories, and CVE databases provide vulnerability evidence.
* Container image assessment is performed under D3-CIA, a sub-technique of D3-AVE. Label its results separately, but record them in the same asset inventory.
* The deliverable is a validated, evidence-backed vulnerability view linked to each affected asset.
