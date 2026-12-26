# Data Inventory

### Check List

* [ ] Identify and Enumerate Data Storage Locations
* [ ] Discover Documents and Files Across Target Systems
* [ ] Identify Hidden, Unreferenced, and Extensionless Files
* [ ] Enumerate Document Types, File Formats, and Database Files
* [ ] Identify Data Stored Across Local and Remote Systems
* [ ] Collect File Names, Paths, Sizes, and Storage Information
* [ ] Enumerate File Ownership, Groups, and Access Permissions
* [ ] Collect File Modification Dates and Available Metadata
* [ ] Identify Potentially Sensitive and Business-Critical Data
* [ ] Identify Database Files, Backups, Dumps, and Exports
* [ ] Identify Duplicate, Temporary, and Obsolete Files
* [ ] Validate Discovered Files and Storage Locations
* [ ] Document and Maintain the Data Inventory

### Methodology

{% stepper %}
{% step %}
Define Assessment Scope and Identify Target Systems and Storage Locations


{% endstep %}

{% step %}
Discover Local and Remote Storage Locations, Directories, and Volumes


{% endstep %}

{% step %}
Enumerate Documents, Files, and Supported File Formats


{% endstep %}

{% step %}
**Identify Hidden, Unreferenced, and Extensionless Files**


{% endstep %}

{% step %}
**Enumerate Database Files, Backups, Dumps, and Data Exports**


{% endstep %}

{% step %}
**Collect File Names, Paths, Sizes, Ownership, Permissions, and Metadata**


{% endstep %}

{% step %}
**Identify Potentially Sensitive and Business-Critical Data**


{% endstep %}

{% step %}
**Analyze File Distribution and Storage Usage Across Target Systems**


{% endstep %}

{% step %}
**Validate Discovered Files, Storage Locations, and Collected Metadata**


{% endstep %}

{% step %}
**Document Identified Data Assets and Map Them to Corresponding Systems**


{% endstep %}

{% step %}
**Maintain and Periodically Update Data Inventory Information**


{% endstep %}
{% endstepper %}

### Cheat Sheet

#### Document File

##### [**ripgrep**](https://github.com/BurntSushi/ripgrep)

{% tabs %}
{% tab title="Linux" %}
```bash
rg --files --hidden --no-ignore / 2>/dev/null |
rg -i '\.(pdf|doc|docx|docm|odt|rtf|txt|md|markdown|csv|tsv|xls|xlsx|xlsm|ppt|pptx|pptm|odp|ods|xml|json|yaml|yml|log|html|htm|epub)$' \
> /tmp/document-ripgrep.txt
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-PSDrive -PSProvider FileSystem | 
ForEach-Object { rg --files --hidden --no-ignore "$($_.Root)" 2>$null } | 
Select-String -Pattern '\.(pdf|doc|docx|docm|odt|rtf|txt|md|markdown|csv|tsv|xls|xlsx|xlsm|ppt|pptx|pptm|odp|ods|xml|json|yaml|yml|log|html|htm|epub)$' | 
Set-Content -Encoding UTF8 "$env:TEMP\documents-ripgrep.txt"
```
{% endtab %}
{% endtabs %}

#### Databases

##### [**ripgrep**](https://github.com/BurntSushi/ripgrep)

{% tabs %}
{% tab title="Linux" %}
```bash
rg --files --hidden --no-ignore / 2>/dev/null |
rg -i '\.(db|sqlite|sqlite3|mdb|accdb|dbf|mdf|ldf|ndf|ibd|myd|myi|bson|wt)$' \
> /tmp/databases-ripgrep.txt
```
{% endtab %}

{% tab title="Windows" %}
```powershell
Get-PSDrive -PSProvider FileSystem | 
ForEach-Object { rg --files --hidden --no-ignore "$($_.Root)" 2>$null } | 
Select-String -Pattern '\.(db|sqlite|sqlite3|mdb|accdb|dbf|mdf|ldf|ndf|ibd|myd|myi|bson|wt)$' | 
Out-File -FilePath "$env:TEMP\database-ripgrep.txt" -Encoding utf8
```
{% endtab %}
{% endtabs %}
