# Configuration Inventory

## Check List

* [ ] Define the authorized scope, collection window, and responsible owner.
* [ ] Identify network devices, hosts, operating systems, and exposed services.
* [ ] Collect hardware, network, and device configuration metadata.
* [ ] Inventory operating system settings, services, packages, and startup items.
* [ ] Identify installed applications, versions, configuration locations, and runtime settings.
* [ ] Record local users, groups, privileges, file permissions, and service identities.
* [ ] Collect security controls and policy settings without changing them.
* [ ] Record configuration files, registry settings, policy objects, and management sources.
* [ ] Store results in a controlled repository or CMDB.
* [ ] Create a timestamped baseline and compare later snapshots.
* [ ] Investigate configuration drift and document approved exceptions.
* [ ] Protect collected data because configuration exports may contain sensitive information.

## Methodology

{% stepper %}
{% step %}
Define authorized targets, credentials, collection methods, exclusions, and operational limits.
{% endstep %}

{% step %}
Identify network devices, hosts, operating systems, and services using approved discovery methods.
{% endstep %}

{% step %}
Gather configuration data from hardware, network devices, operating systems, applications, and security controls.
{% endstep %}

{% step %}
Standardize configuration records, asset identifiers, timestamps, field names, and output formats.
{% endstep %}

{% step %}
Verify collection completeness, permissions, timestamps, data accuracy, and source reliability.
{% endstep %}

{% step %}
Save collected configuration data in a secure repository or CMDB with appropriate access controls and retention policies.
{% endstep %}

{% step %}
Create and preserve an approved configuration snapshot for each asset or asset group.
{% endstep %}

{% step %}
**Compare current configurations against approved baselines and identify unexpected or unauthorized changes.**
{% endstep %}

{% step %}
Document configuration findings, evidence, identified deviations, collection limitations, and follow-up actions.
{% endstep %}
{% endstepper %}

## Cheat Sheet

### SNMP

{% hint style="info" %}
Prefer SNMPv3 with authentication and privacy (`authPriv`).&#x20;
{% endhint %}

{% tabs %}
{% tab title="Linux" %}
```bash
sudo nmap -sU -sV -p 161 --script snmp-info $TARGET
snmpwalk -v3 -l authPriv -u 'SNMP_USER' -a SHA -A 'AUTH_PASSWORD' \
         -x AES -X 'PRIV_PASSWORD' $TARGET 1.3.6.1.2.1.1
snmpwalk -v3 -l authPriv -u 'SNMP_USER' -a SHA -A 'AUTH_PASSWORD' \
         -x AES -X 'PRIV_PASSWORD' $TARGET 1.3.6.1.2.1.2
```
{% endtab %}

{% tab title="Windows" %}
```cmd
snmpwalk.exe -v3 -l authPriv -u SNMP_USER -a SHA -A AUTH_PASSWORD -x AES -X PRIV_PASSWORD 192.0.2.10 1.3.6.1.2.1.1
```
{% endtab %}
{% endtabs %}

### Application Configuration

{% hint style="info" %}
Identify applications, configuration locations, runtime settings, and application-specific configuration sources.
{% endhint %}

{% tabs %}
{% tab title="Linux" %}
```bash
# Debian / Ubuntu
dpkg-query -W -f='${binary:Package}\t${Version}\n'
# RHEL / Fedora
rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n'

sudo find /etc /opt /usr/local/etc -type f \
     \( -name '*.conf' -o -name '*.ini' -o -name '*.yaml' -o -name '*.yml' -o -name '*.toml' \) \
     -print 2>/dev/null
tr '\0' '\n' < /proc/PROCESS_ID/environ | cut -d= -f1
```
{% endtab %}

{% tab title="Windows" %}
```cmd
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" /s
reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" /s
reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" /s
dir "C:\ProgramData\Vendor" /s /b *.config *.ini *.json *.xml *.yaml *.yml
```
{% endtab %}
{% endtabs %}

### Access Control Configuration

{% hint style="info" %}
Collect local accounts, group membership, file and directory permissions, shares, and service identities.
{% endhint %}

{% tabs %}
{% tab title="Linux" %}
```bash
getent passwd
getent group
getent group sudo
getent group wheel
stat /etc/passwd /etc/shadow
namei -l /path/to/important/directory
getfacl -p /path/to/important/directory
testparm -s
```
{% endtab %}

{% tab title="Windows" %}
```cmd
net user
net localgroup
net localgroup Administrators
net share
```
{% endtab %}
{% endtabs %}
