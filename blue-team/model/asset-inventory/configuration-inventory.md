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

#### Configuration Resource

##### SSH

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/ssh/
ls -lah /etc/ssh/sshd_config.d/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "C:\ProgramData\ssh" -Force
```
{% endtab %}
{% endtabs %}

##### Redis

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/redis/
ls -lah /etc/redis/*.conf
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "C:\ProgramData\Redis" -Force -ErrorAction SilentlyContinue
Get-ChildItem "C:\Program Files\Redis" -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### Nginx

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/nginx/
ls -lah /etc/nginx/conf.d/
ls -lah /etc/nginx/sites-available/
ls -lah /etc/nginx/sites-enabled/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "C:\nginx\conf" -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### Apache

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/apache2/
ls -lah /etc/apache2/sites-available/
ls -lah /etc/apache2/sites-enabled/
ls -lah /etc/httpd/
ls -lah /etc/httpd/conf.d/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "C:\Apache24\conf" -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### MySQL

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/mysql/
ls -lah /etc/mysql/conf.d/
ls -lah /etc/mysql/mysql.conf.d/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "C:\ProgramData\MySQL" -Recurse -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### MariaDB

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/mysql/
ls -lah /etc/mysql/mariadb.conf.d/
ls -lah /etc/my.cnf.d/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "C:\Program Files\MariaDB" -Recurse -Force -ErrorAction SilentlyContinue
Get-ChildItem "C:\ProgramData\MariaDB" -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### PostgreSQL

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/postgresql/
ls -lah /var/lib/postgresql/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "C:\Program Files\PostgreSQL" -Recurse -Include "postgresql.conf","pg_hba.conf","pg_ident.conf" -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### Docker

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/docker/
ls -lah /root/.docker/
ls -lah /home/*/.docker/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "$env:ProgramData\Docker" -Force -ErrorAction SilentlyContinue
Get-ChildItem "$env:USERPROFILE\.docker" -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### Containerd

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/containerd/
ls -lah /etc/containerd/config.toml.d/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "$env:ProgramFiles\containerd" -Force -ErrorAction SilentlyContinue
Get-ChildItem "$env:ProgramData\containerd" -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### PHP

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/php/
ls -lah /etc/php/*/
ls -lah /etc/php/*/cli/
ls -lah /etc/php/*/fpm/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Command php -ErrorAction SilentlyContinue
Get-ChildItem "C:\PHP" -Force -ErrorAction SilentlyContinue
Get-ChildItem "$env:ProgramData\PHP" -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### PHP-FPM

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/php/*/fpm/
ls -lah /etc/php/*/fpm/pool.d/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "C:\PHP" -Recurse -Filter "*fpm*" -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### BIND DNS

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/bind/
ls -lah /var/cache/bind/
ls -lah /var/named/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "$env:SystemRoot\System32\dns" -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### DNS Client

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/resolv.conf
ls -lah /etc/systemd/resolved.conf
ls -lah /etc/NetworkManager/conf.d/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### Samba

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/samba/
ls -lah /var/lib/samba/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-SmbServerConfiguration
Get-SmbShare
```
{% endtab %}
{% endtabs %}

##### Cron / Task Scheduler

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/cron.d/
ls -lah /etc/cron.daily/
ls -lah /etc/cron.hourly/
ls -lah /var/spool/cron/
ls -lah /var/spool/cron/crontabs/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "$env:SystemRoot\System32\Tasks" -Recurse -Force
```
{% endtab %}
{% endtabs %}

##### UFW / Windows Firewall

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/ufw/
ls -lah /etc/ufw/applications.d/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy" -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### Fail2ban

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/fail2ban/
ls -lah /etc/fail2ban/jail.d/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "C:\Program Files\Fail2ban" -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### Postfix

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/postfix/
ls -lah /var/spool/postfix/
```
{% endtab %}

{% tab title="Windows" %}
Not applicable - Postfix is primarily a Unix-like mail transfer agent.
{% endtab %}
{% endtabs %}

##### OpenVPN

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/openvpn/
ls -lah /etc/openvpn/server/
ls -lah /etc/openvpn/client/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "C:\Program Files\OpenVPN\config" -Force -ErrorAction SilentlyContinue
Get-ChildItem "C:\Program Files\OpenVPN\config-auto" -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### SNMP

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/snmp/
ls -lah /var/lib/snmp/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters" -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### GRUB / Boot Configuration

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/default/grub
ls -lah /etc/grub.d/
ls -lah /boot/grub/
ls -lah /boot/grub2/
```
{% endtab %}

{% tab title="Windows" %}
```cmd
bcdedit /enum all
```
{% endtab %}
{% endtabs %}

##### Sysctl

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/sysctl.conf
ls -lah /etc/sysctl.d/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### Auditd / Windows Auditing

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/audit/
ls -lah /etc/audit/rules.d/
```
{% endtab %}

{% tab title="Windows" %}
```cmd
auditpol /get /category:*
```
{% endtab %}
{% endtabs %}

##### Group Policy

{% tabs %}
{% tab title="Windows" %}
```powershell
Get-ChildItem "$env:SystemRoot\System32\GroupPolicy" -Recurse -Force -ErrorAction SilentlyContinue
Get-ChildItem "$env:SystemRoot\System32\GroupPolicyUsers" -Recurse -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### Active Directory Domain Services

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/samba/
ls -lah /var/lib/samba/
ls -lah /var/lib/samba/private/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "$env:SystemRoot\NTDS" -Force -ErrorAction SilentlyContinue
Get-ChildItem "$env:SystemRoot\SYSVOL" -Force -ErrorAction SilentlyContinue
Get-ChildItem "$env:SystemRoot\SYSVOL\sysvol" -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### SIM / Mobile Broadband

{% tabs %}
{% tab title="Linux" %}
```bash
ls -lah /etc/ModemManager/
ls -lah /var/lib/ModemManager/
ls -lah /etc/NetworkManager/system-connections/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WWAN" -ErrorAction SilentlyContinue
netsh mbn show interfaces
```
{% endtab %}
{% endtabs %}
