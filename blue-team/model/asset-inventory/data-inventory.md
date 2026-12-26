# Data Inventory

### Check List

* [ ] Find and analyze unreferenced files that might contain sensitive information.
* [ ] Identify data storage locations across local and remote systems.
* [ ] Record file names, paths, and storage volumes.
* [ ] Classify data by file type and format.
* [ ] Measure file sizes and total storage usage.
* [ ] Document data owners, groups, and access permissions. Record file modification dates and metadata.
* [ ] Maintain the inventory in a structured, searchable format.

### Methodology

{% stepper %}
{% step %}
**Scope Definition**


{% endstep %}

{% step %}
**Documents Discovery**


{% endstep %}

{% step %}
**Data Discovery**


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
> document-ripgrep.txt
```
{% endtab %}

{% tab title="Windows" %}
```powershell
rg --files --hidden --no-ignore C:\ 2>nul | rg -i "\.(pdf|doc|docx|docm|odt|rtf|txt|md|markdown|csv|tsv|xls|xlsx|xlsm|ppt|pptx|pptm|odp|ods|xml|json|yaml|yml|log|html|htm|epub)$" > document-ripgrep.txt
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
> databases-ripgrep.txt
```
{% endtab %}

{% tab title="Windows" %}
```powershell
rg --files --hidden --no-ignore C:\ 2>nul | rg -i "\.(db|sqlite|sqlite3|mdb|accdb|dbf|mdf|ldf|ndf|ibd|myd|myi|bson|wt)$" > database-ripgrep.txt
```
{% endtab %}
{% endtabs %}
