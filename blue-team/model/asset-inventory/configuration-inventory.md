# Configuration Inventory

### Check List

* [ ] Identify configuration sources across Linux and Windows systems.
* [ ] Identify configuration files and directories used by installed applications.
* [ ] Identify operating system configuration locations.
* [ ] Identify service-related configuration file locations.
* [ ] Identify hardware and firmware configuration interfaces.
* [ ] Identify SNMP-accessible system and network management information.
* [ ] Identify WBEM/CIM namespaces, classes, and instances.
* [ ] Identify registry locations associated with Windows configuration.
* [ ] Identify local and domain policy configuration sources.
* [ ] Record configuration source paths, keys, OIDs, namespaces, and API resources.
* [ ] Record the discovery method and discovery status for each configuration source.
* [ ] Store inventory records in a centralized Configuration Management Database (CMDB) or inventory repository.

### Methodology

{% stepper %}
{% step %}
**Define the Inventory Scope**
{% endstep %}

{% step %}
**Identify Configuration Sources**
{% endstep %}

{% step %}
**Discover Operating System Configuration Locations**
{% endstep %}

{% step %}
**Discover Application Configuration Locations**
{% endstep %}

{% step %}
**Discover Hardware Configuration Interfaces**
{% endstep %}

{% step %}
**Discover Remote Management Sources**
{% endstep %}

{% step %}
**Record Configuration Locations**
{% endstep %}

{% step %}
**Consolidate Inventory Records**
{% endstep %}

{% step %}
**Document Discovery Limitations**
{% endstep %}
{% endstepper %}

### Cheat Sheet

#### SNMP

{% hint style="info" %}
SNMP provides access to structured management information exposed by network devices and systems.
{% endhint %}

{% tabs %}
{% tab title="Linux" %}
**1. Identify SNMP service availability**

```bash
sudo nmap -sU -sV -p 161 --script snmp-info TARGET
```

**2. Configure SNMPv3 credentials securely**

Create or edit:

```bash
mkdir -p ~/.snmp
chmod 700 ~/.snmp
nano ~/.snmp/snmp.conf
```

Example:

```ini
defVersion 3
defSecurityName SNMP_USER
defSecurityLevel authPriv
defAuthType SHA
defAuthPassphrase REPLACE_WITH_AUTH_SECRET
defPrivType AES
defPrivPassphrase REPLACE_WITH_PRIVACY_SECRET
```

Restrict access:

```bash
chmod 600 ~/.snmp/snmp.conf
```

**3. Identify system management information**

```bash
snmpwalk -v3 -l authPriv -u "$SNMP_USER" TARGET 1.3.6.1.2.1.1
```

**4. Identify network interface information**

```bash
snmpwalk -v3 -l authPriv -u "$SNMP_USER" TARGET 1.3.6.1.2.1.2
```

**5. Identify available MIB information**

```bash
snmptranslate -Tp
```

**Common SNMP OID locations**

| OID              | Description        |
| ---------------- | ------------------ |
| `1.3.6.1.2.1.1`  | System information |
| `1.3.6.1.2.1.2`  | Network interfaces |
| `1.3.6.1.2.1.25` | Host resources     |
| `1.3.6.1.2.1.47` | Entity MIB         |

Vendor-specific OIDs should be identified from the corresponding vendor MIB documentation.
{% endtab %}

{% tab title="Windows" %}
**1. Identify SNMP service availability**

```powershell
Get-Service -Name SNMP -ErrorAction SilentlyContinue
```

**2. Identify installed SNMP-related components**

```powershell
Get-WindowsCapability -Online |
    Where-Object Name -Match 'SNMP'
```

**3. Identify available SNMP-related registry locations**

```powershell
$SnmpRoots = @(
    'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP',
    'HKLM:\SOFTWARE\Microsoft\SNMP'
)

foreach ($Root in $SnmpRoots) {
    if (Test-Path -LiteralPath $Root) {
        Get-Item -LiteralPath $Root |
            Select-Object -ExpandProperty Name
    }
}
```

**4. Query SNMP information**

When an approved SNMP client is installed and configured:

```powershell
snmpwalk.exe -v3 -l authPriv -u $env:SNMP_USER TARGET 1.3.6.1.2.1.1
```

**5. Identify network interface information**

```powershell
snmpwalk.exe -v3 -l authPriv -u $env:SNMP_USER TARGET 1.3.6.1.2.1.2
```

Configure SNMPv3 credentials using the selected client's secure configuration mechanism. Do not put authentication or privacy secrets directly in command arguments.
{% endtab %}
{% endtabs %}

#### WBEM / CIM

{% hint style="info" %}
Web-Based Enterprise Management (WBEM) and Common Information Model (CIM) provide standardized interfaces for discovering managed system information.
{% endhint %}

{% tabs %}
{% tab title="Linux" %}
**1. Identify WBEM client availability**

```bash
command -v wbemcli
```

**2. Enumerate available CIM namespaces**

```bash
wbemcli ecn 'https://WBEM_SERVER:5989/root/cimv2:'
```

**3. Enumerate computer system instances**

```bash
wbemcli ei 'https://WBEM_SERVER:5989/root/cimv2:CIM_ComputerSystem'
```

**4. Enumerate operating system instances**

```bash
wbemcli ei 'https://WBEM_SERVER:5989/root/cimv2:CIM_OperatingSystem'
```

**5. Enumerate service-related instances**

```bash
wbemcli ei 'https://WBEM_SERVER:5989/root/cimv2:CIM_Service'
```
{% endtab %}

{% tab title="Windows" %}
**1. Enumerate available CIM classes**

```powershell
Get-CimClass -Namespace 'root/CIMV2' |
    Select-Object -ExpandProperty CimClassName
```

**2. Identify operating system information**

```powershell
Get-CimInstance -Namespace 'root/CIMV2' `
    -ClassName Win32_OperatingSystem |
    Select-Object Caption, Version, BuildNumber, OSArchitecture
```

**3. Identify service configuration metadata**

```powershell
Get-CimInstance -ClassName Win32_Service |
    Select-Object Name, DisplayName, StartMode, State, PathName
```

**4. Identify BIOS information**

```powershell
Get-CimInstance -ClassName Win32_BIOS |
    Select-Object Manufacturer, Name, SMBIOSBIOSVersion
```

**5. Identify motherboard information**

```powershell
Get-CimInstance -ClassName Win32_BaseBoard |
    Select-Object Manufacturer, Product, Version
```

**6. Enumerate available CIM namespaces**

```powershell
Get-CimInstance -Namespace root -ClassName __Namespace |
    Select-Object Name
```
{% endtab %}
{% endtabs %}

#### Application Configuration

{% hint style="info" %}
Application Configuration Inventory identifies installed software and the locations associated with application configuration.
{% endhint %}

{% tabs %}
{% tab title="Linux" %}
**1. Identify installed Debian-based packages**

```bash
dpkg-query -W -f='${binary:Package}\t${Version}\n'
```

**2. Identify installed RPM-based packages**

```bash
rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n'
```

**3. Identify files associated with a package**

Debian-based systems:

```bash
dpkg-query -L PACKAGE_NAME
```

RPM-based systems:

```bash
rpm -qc PACKAGE_NAME
```

**4. Identify common application configuration directories**

```bash
find /etc /opt /usr/local/etc \
    -type f \
    \( -iname '*.conf' \
    -o -iname '*.cfg' \
    -o -iname '*.ini' \
    -o -iname '*.yaml' \
    -o -iname '*.yml' \
    -o -iname '*.toml' \
    -o -iname '*.json' \
    -o -iname '*.xml' \) \
    -print 2>/dev/null
```

**5. Identify application-specific configuration files**

```bash
find /etc /opt /usr/local \
    -iname '*APP_NAME*' \
    -print 2>/dev/null
```

**6. Identify installed system services**

```bash
systemctl list-unit-files \
    --type=service \
    --no-legend
```

**7. Identify service configuration locations**

```bash
systemctl show SERVICE_NAME \
    -p FragmentPath \
    -p DropInPaths \
    --no-pager
```

**8. Identify systemd service unit directories**

```bash
systemd-analyze unit-paths
```
{% endtab %}

{% tab title="Windows" %}
**1. Identify installed application registry locations**

```powershell
$UninstallRoots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
)

foreach ($Root in $UninstallRoots) {
    if (Test-Path -LiteralPath $Root) {
        Get-ChildItem -LiteralPath $Root |
            Select-Object -ExpandProperty Name
    }
}
```

**2. Identify installed application metadata**

```powershell
Get-ItemProperty `
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' `
    -ErrorAction SilentlyContinue |
    Select-Object DisplayName, DisplayVersion, Publisher
```

Repeat for the `WOW6432Node` and current-user uninstall locations when required.

**3. Identify application and service paths**

```powershell
Get-CimInstance Win32_Service |
    Select-Object Name, DisplayName, PathName
```

**4. Identify common application directories**

```powershell
$ConfigRoots = @(
    $env:ProgramData,
    $env:ProgramFiles,
    ${env:ProgramFiles(x86)},
    $env:APPDATA,
    $env:LOCALAPPDATA
)

$ConfigExtensions = @(
    '*.conf', '*.cfg', '*.ini', '*.yaml',
    '*.yml', '*.toml', '*.json', '*.xml'
)

foreach ($Root in $ConfigRoots) {
    if ($Root -and (Test-Path -LiteralPath $Root)) {
        Get-ChildItem -LiteralPath $Root `
            -Recurse -File `
            -Include $ConfigExtensions `
            -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty FullName
    }
}
```

**5. Identify application-specific configuration locations**

```powershell
$ApplicationName = 'APP_NAME'

foreach ($Root in $ConfigRoots) {
    if ($Root -and (Test-Path -LiteralPath $Root)) {
        Get-ChildItem -LiteralPath $Root `
            -Recurse -Force `
            -ErrorAction SilentlyContinue |
            Where-Object Name -Like "*$ApplicationName*" |
            Select-Object -ExpandProperty FullName
    }
}
```
{% endtab %}
{% endtabs %}

#### Hardware Configuration

{% hint style="info" %}
Hardware Configuration Inventory identifies hardware-related configuration sources and management interfaces.
{% endhint %}

{% tabs %}
{% tab title="Linux" %}
**1. Identify system hardware information**

```bash
sudo dmidecode -t system
```

**2. Identify BIOS information**

```bash
sudo dmidecode -t bios
```

**3. Identify motherboard information**

```bash
sudo dmidecode -t baseboard
```

**4. Identify BMC management controller information**

```bash
sudo ipmitool mc info
```

**5. Identify available IPMI channel metadata**

```bash
sudo ipmitool channel info 1
```

**6. Identify Redfish service availability**

```bash
curl --fail --silent --show-error \
    --cacert /path/to/approved-ca.pem \
    https://BMC_HOST/redfish/v1/
```

The Redfish service root identifies the management API entry point. Follow documented read-only resource links to discover supported resources.
{% endtab %}

{% tab title="Windows" %}
**1. Identify BIOS information**

```powershell
Get-CimInstance Win32_BIOS |
    Select-Object Manufacturer, Name, SMBIOSBIOSVersion, ReleaseDate
```

**2. Identify motherboard information**

```powershell
Get-CimInstance Win32_BaseBoard |
    Select-Object Manufacturer, Product, Version
```

**3. Identify system manufacturer and model**

```powershell
Get-CimInstance Win32_ComputerSystem |
    Select-Object Manufacturer, Model, SystemType
```

**4. Identify Redfish service availability**

```powershell
Invoke-RestMethod `
    -Uri 'https://BMC_HOST/redfish/v1/' `
    -Method Get
```

Use a trusted certificate chain and the vendor-supported authentication mechanism. Do not disable certificate validation.

The available Redfish resources depend on the hardware vendor and firmware implementation.
{% endtab %}
{% endtabs %}

#### Access Control Configuration

{% hint style="info" %}
This section identifies configuration source locations associated with access-control mechanisms and policy management.
{% endhint %}

{% tabs %}
{% tab title="Linux" %}
**1. Identify PAM configuration locations**

```bash
ls -ld /etc/pam.d
```

```bash
find /etc/pam.d -maxdepth 1 -type f -print
```

**2. Identify NSS configuration location**

```bash
ls -l /etc/nsswitch.conf
```

**3. Identify sudo configuration locations**

```bash
ls -l /etc/sudoers /etc/sudoers.d
```

```bash
find /etc/sudoers.d -maxdepth 1 -type f -print
```

**4. Identify SSH server configuration locations**

```bash
ls -l /etc/ssh/sshd_config
```

```bash
find /etc/ssh/sshd_config.d \
    -maxdepth 1 -type f -print 2>/dev/null
```

**5. Identify common authentication-related configuration directories**

```bash
find /etc -maxdepth 2 -type d \
    \( -iname '*pam*' \
    -o -iname '*auth*' \
    -o -iname '*security*' \) \
    -print 2>/dev/null
```
{% endtab %}

{% tab title="Windows" %}
**1. Identify local policy registry locations**

```powershell
$PolicyRoots = @(
    'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Policies',
    'Registry::HKEY_CURRENT_USER\SOFTWARE\Policies',
    'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies',
    'Registry::HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies'
)

foreach ($Root in $PolicyRoots) {
    if (Test-Path -LiteralPath $Root) {
        Get-ChildItem -LiteralPath $Root -Recurse `
            -ErrorAction SilentlyContinue |
            Select-Object -ExpandProperty Name
    }
}
```

**2. Identify local Group Policy directory locations**

```powershell
$GroupPolicyPath = Join-Path $env:windir 'System32\GroupPolicy'

if (Test-Path -LiteralPath $GroupPolicyPath) {
    Get-ChildItem -LiteralPath $GroupPolicyPath `
        -Force -Recurse `
        -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty FullName
}
```

**3. Identify Group Policy service metadata**

```powershell
Get-CimInstance Win32_Service `
    -Filter "Name='gpsvc'" |
    Select-Object Name, State, PathName
```

**4. Identify local security policy database location**

```powershell
$SecurityPolicyPath = Join-Path $env:windir 'System32\GroupPolicy\Machine\Microsoft\Windows NT\SecEdit'

if (Test-Path -LiteralPath $SecurityPolicyPath) {
    Get-ChildItem -LiteralPath $SecurityPolicyPath -Force |
        Select-Object -ExpandProperty FullName
}
```

These commands identify common local policy sources. Domain Group Policy and centrally managed policy sources may exist outside the local system and should be recorded as separate management sources when known.
{% endtab %}
{% endtabs %}
