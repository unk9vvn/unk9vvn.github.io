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

##### SSH

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/ssh/sshd_config
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service sshd
Get-Content "C:\ProgramData\ssh\sshd_config"
```
{% endtab %}
{% endtabs %}

##### Redis

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/redis/redis.conf
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service Redis
Get-ChildItem "C:\ProgramData\Redis" -Force
```
{% endtab %}
{% endtabs %}

##### Nginx

{% tabs %}
{% tab title="Linux" %}
```bash
ls /etc/nginx/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service nginx
Get-ChildItem "C:\nginx\conf" -Force
Get-Content "C:\nginx\conf\nginx.conf"
```
{% endtab %}
{% endtabs %}

##### Apache

{% tabs %}
{% tab title="Linux" %}
```bash
ls /etc/apache2/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service Apache*
Get-ChildItem "C:\Apache24\conf" -Force
Get-Content "C:\Apache24\conf\httpd.conf"
```
{% endtab %}
{% endtabs %}

##### MySQL

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/mysql/my.cnf
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service MySQL*
Get-ChildItem "C:\ProgramData\MySQL" -Recurse -Filter "*.ini"
```
{% endtab %}
{% endtabs %}

##### MariaDB

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/mysql/mariadb.conf.d/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service MariaDB*
Get-ChildItem "C:\Program Files\MariaDB" -Recurse -Filter "my.ini"
```
{% endtab %}
{% endtabs %}

##### PostgreSQL

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/postgresql/postgresql.conf
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service postgresql*
Get-ChildItem "C:\Program Files\PostgreSQL" -Recurse -Include "postgresql.conf","pg_hba.conf"
```
{% endtab %}
{% endtabs %}

##### Docker

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/docker/daemon.json
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service com.docker.service
Get-Content "$env:ProgramData\Docker\config\daemon.json" -ErrorAction SilentlyContinue
docker info
```
{% endtab %}
{% endtabs %}

##### Containerd

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/containerd/config.toml
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service containerd -ErrorAction SilentlyContinue
Get-ChildItem "$env:ProgramFiles\containerd" -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### PHP

{% tabs %}
{% tab title="Linux" %}
```bash
ls -la /etc/php/
php --ini
```
{% endtab %}

{% tab title="Windows" %}
```powershell
php --ini
where.exe php
```
{% endtab %}
{% endtabs %}

##### PHP-FPM

{% tabs %}
{% tab title="Linux" %}
```bash
ls -la /etc/php/*/fpm/pool.d/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service | Where-Object {$_.Name -match "php"}
```
{% endtab %}
{% endtabs %}

##### BIND DNS

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/bind/named.conf
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service DNS -ErrorAction SilentlyContinue
Get-DnsServerZone -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### DNS

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/resolv.conf
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-DnsClientServerAddress
Get-DnsClientGlobalSetting
```
{% endtab %}
{% endtabs %}

##### Samba

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/samba/smb.conf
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
cat /etc/crontab
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-ScheduledTask
Get-ScheduledTask | Select-Object TaskName,TaskPath,State
```
{% endtab %}
{% endtabs %}

##### UFW / Windows Firewall

{% tabs %}
{% tab title="Linux" %}
```bash
ls -la /etc/ufw/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-NetFirewallProfile
Get-NetFirewallRule
```
{% endtab %}
{% endtabs %}

##### Fail2ban

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/fail2ban/jail.conf
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service *fail2ban* -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### Postfix

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/postfix/main.cf
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service | Where-Object {$_.Name -match "smtp|mail"}
```
{% endtab %}
{% endtabs %}

##### OpenVPN

{% tabs %}
{% tab title="Linux" %}
```bash
ls -la /etc/openvpn/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service *OpenVPN*
Get-ChildItem "C:\Program Files\OpenVPN\config" -Force -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### SNMP

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/snmp/snmpd.conf
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-Service *SNMP*
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters" -ErrorAction SilentlyContinue
```
{% endtab %}
{% endtabs %}

##### GRUB / Boot Configuration

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/default/grub
ls -la /etc/grub.d/
```
{% endtab %}

{% tab title="Windows" %}
```cmd
bcdedit /enum all
```
{% endtab %}
{% endtabs %}

##### Sysctl / Network Parameters

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/sysctl.conf
ls -la /etc/sysctl.d/
```
{% endtab %}

{% tab title="Windows" %}
```powershell
netsh interface tcp show global
Get-NetIPConfiguration
```
{% endtab %}
{% endtabs %}

##### Auditd / Windows Auditing

{% tabs %}
{% tab title="Linux" %}
```bash
cat /etc/audit/auditd.conf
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
{% tab title="Linux" %}
```bash
ls -la /etc/
```
{% endtab %}

{% tab title="Windows" %}
```cmd
gpresult /r
gpresult /h "%TEMP%\gpresult.html"
```
{% endtab %}
{% endtabs %}
