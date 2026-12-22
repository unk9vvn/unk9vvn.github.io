#!/bin/bash
ver="5.0"

# Global variables (menu paths: XDG base dirs, same on Ubuntu and Kali)
export GOPROXY="https://goproxy.cn,direct"
USERS="${SUDO_USER:-$(ls /home 2>/dev/null | head -1)}"
LAN=$(hostname -I | awk '{print $1}')
BASE="/home/$USERS"
CONFIG_MENU="$BASE/.config/menus"
IMAGES="$BASE/.local/share/images"
APPLICATIONS="$BASE/.local/share/applications"
DESKTOP_DIRECTORIES="$BASE/.local/share/desktop-directories"

# Color definitions
readonly GREEN="\033[32m"
readonly WHITE="\033[37m"
readonly RED="\033[31m"
readonly BLUE="\033[34m"
readonly YELLOW="\033[33m"
readonly CYAN="\033[36m"
readonly MAGENTA="\033[35m"
readonly RESET="\033[0m"

# Message display functions
error()
{
    echo -e "${RED}[-] Error: $1${RESET}" >&2
    exit 1
}

success()
{
    echo -e "${GREEN}[+] $1${RESET}"
}

warning()
{
    echo -e "${YELLOW}[!] $1${RESET}"
}

info()
{
    echo -e "${BLUE}[*] $1${RESET}"
}

# Check if the script is run as root
if [[ $EUID -ne 0 ]]; then
    warning "This script must be run as root..."
else
    # Required packages
    REQUIRED_PACKAGES=(wget curl git net-tools gnupg apt-transport-https unzip alacarte locate ca-certificates debsig-verify xmlstarlet)

    # Check if apt cache is older than 7 days
    APT_CACHE="/var/lib/apt/periodic/update-success-stamp"
    if [ ! -f "$APT_CACHE" ] || [ "$(find "$APT_CACHE" -mtime +6 2>/dev/null)" ]; then
        info "System not updated in the last 7 days. Updating now."
        apt update;apt upgrade -qy;apt dist-upgrade -qy;apt autoremove -qy;apt autoclean
    else
        success "System is up-to-date (within 7 days). Skipping update."
    fi

    # Install missing packages only
    info "Checking and installing required packages."
    for pkg in "${REQUIRED_PACKAGES[@]}"; do
        if ! dpkg -s "$pkg" &>/dev/null; then
            warning "Installing missing package: $pkg"
            apt install -qy "$pkg"
        else
            success "Package already installed: $pkg"
        fi
    done
fi

# Display ASCII art logo
logo()
{
    reset;clear
    echo -e  "${GREEN}                            --/osssssssssssso/--                    "
    echo -e  "${GREEN}                        -+sss+-+--os.yo:++/.o-/sss+-                "
    echo -e  "${GREEN}                     /sy+++-.h.-dd++m+om/s.h.hy/:+oys/              "
    echo -e  "${GREEN}                  .sy/// h/h-:d-y:/+-/+-+/-s/sodooh:///ys.          "
    echo -e  "${GREEN}                -ys-ss/:y:so-/osssso++++osssso+.oo+/s-:o.sy-        "
    echo -e  "${GREEN}              -ys:oossyo/+oyo/:-:.-:.:/.:/-.-:/syo/+/s+:oo:sy-      "
    echo -e  "${GREEN}             /d/:-soh/-+ho-.:::--:- .os: -:-.:-/::sy+:+ysso+:d/     "
    echo -e  "${GREEN}            sy-..+oo-+h:--:..hy+y/  :s+.  /y/sh..:/-:h+-oyss:.ys    "
    echo -e  "${WHITE}           ys :+oo/:d/   .m-yyyo/- - -:   .+oyhy-N.   /d::yosd.sy   "
    echo -e  "${WHITE}          oy.++++//d.  ::oNdyo:     .--.     :oyhN+-:  .d//s//y.ys  "
    echo -e  "${WHITE}         :m-y+++//d-   dyyy++::-. -.o.-+.- .-::/+hsyd   -d/so+++.m: "
    echo -e  "${WHITE}        -d/-/+++.m-  /.ohso- ://:///++++///://:  :odo.+  -m.syoo:/d-"
    echo -e  "${WHITE}        :m-+++y:y+   smyms-   -//+/-ohho-/+//-    omsmo   +y s+oy-m:"
    echo -e  "${WHITE}        sy:+++y-N-  -.dy+:...-- :: ./hh/. :: --...//hh.:  -N-o+/:-so"
    echo -e  "${WHITE}        yo-///s-m   odohd.-.--:/o.-+/::/+-.o/:--.--hd:ho   m-s+++-+y"
    echo -e  "${WHITE}        yo::/+o-m   -yNy/:  ...:+s.//:://.s+:...  :/yNs    m-h++++oy"
    echo -e  "${WHITE}        oy/hsss-N-  oo:oN-   .-o.:ss:--:ss:.o-.   -My-oo  -N-o+++.so"
    echo -e  "${WHITE}        :m :++y:y+   sNMy+: -+/:.--:////:--.:/+- -+hNNs   +y-o++o-m:"
    echo -e  "${WHITE}        -d/::+o+.m-  -:/+ho:.       -//-       ./sdo::-  -m-o++++/d-"
    echo -e  "${WHITE}         :m-yo++//d- -ommMo//        -:        +oyNhmo- -d//s+++-m: "
    echo -e  "${WHITE}          oy /o++//d.  -::/oMss-   -+++s     :yNy+/:   .d//y+---ys  "
    echo -e  "${WHITE}           ys--+o++:d/ -/sdmNysNs+/./-//-//hNyyNmmy+- /d-+y--::sy   "
    echo -e    "${RED}            sy:..ooo-+h/--.-//odm/hNh--yNh+Ndo//-./:/h+-so+:+/ys    "
    echo -e    "${RED}             /d-o.ssy+-+yo:/:/:-:+sho..ohs/-:://::oh+.h//syo-d/     "
    echo -e    "${RED}              -ys-oosyss:/oyy//::..-.--.--:/.//syo+-ys//o/.sy-      "
    echo -e    "${RED}                -ys.sooh+d-s:+osssysssosssssso:/+/h:/yy/.sy-        "
    echo -e    "${RED}                  .sy/:os.h--d/o+-/+:o:/+.+o:d-y+h-o+-+ys.          "
    echo -e    "${RED}                     :sy+:+ s//sy-y.-h-m/om:s-y.++/+ys/             "
    echo -e    "${RED}                        -+sss+/o/ s--y.s+/:++-+sss+-                "
    echo -e    "${RED}                            --/osssssssssssso/--                    "
    echo -e   "${BLUE}                                  Unk9vvN                           "
    echo -e "${YELLOW}                             unk9vvn.github.io                      "
    echo -e   "${CYAN}                              Linux Elite ${ver}                    "
    echo -e "\n"
}

# menu creator
create_menu()
{
    local TOPIC_MENU="$1"
    local SUB_MENU="$2"
    shift 2
    # Items arrive as one space-separated string (e.g. "Web Mobile Cloud");
    # split it into individual submenu names (names themselves contain no spaces).
    local SUB_MENU_ITEMS
    read -ra SUB_MENU_ITEMS <<< "$*"
    local menu_file="$CONFIG_MENU/xfce-applications.menu"
    local tmp_file="$CONFIG_MENU/xfce-applications.tmp"

    # Download the submenu icon (best-effort; failure is non-fatal)
    curl -fsS --max-time 30 -o "$IMAGES/${SUB_MENU}.png" \
        "https://raw.githubusercontent.com/unk9vvn/unk9vvn.github.io/main/images/${SUB_MENU}.png" \
        || warning "Could not download icon for ${SUB_MENU}"

    # Create the submenu folder and its .directory entry
    mkdir -p "$APPLICATIONS/Unk9vvN/$SUB_MENU"
    cat > "$DESKTOP_DIRECTORIES/${SUB_MENU}.directory" << EOF
[Desktop Entry]
Name=${SUB_MENU}
Comment=${TOPIC_MENU}
Icon=$IMAGES/${SUB_MENU}.png
Type=Directory
EOF

    # Register the submenu under Unk9vvN (idempotent)
    if ! xmlstarlet sel -Q -t -v "/Menu/Menu[Name='Unk9vvN']/Menu[Name='$SUB_MENU']" "$menu_file"; then
        xmlstarlet ed \
            -s "/Menu/Menu[Name='Unk9vvN']" -t elem -n "Menu" -v "" \
            -s "/Menu/Menu[Name='Unk9vvN']/Menu[last()]" -t elem -n "Name" -v "$SUB_MENU" \
            -s "/Menu/Menu[Name='Unk9vvN']/Menu[last()]" -t elem -n "Directory" -v "${SUB_MENU}.directory" \
            "$menu_file" > "$tmp_file" && mv "$tmp_file" "$menu_file"
    fi

    local base="/Menu/Menu[Name='Unk9vvN']/Menu[Name='$SUB_MENU']"

    # Create each leaf submenu with a Category-based Include (freedesktop menu spec).
    # Tools drop into the menu purely via their own Categories= key, so adding a
    # tool later needs no edit of this XML at all.
    for ITEM in "${SUB_MENU_ITEMS[@]}"; do
        mkdir -p "$APPLICATIONS/Unk9vvN/$SUB_MENU/$ITEM"
        cat > "$DESKTOP_DIRECTORIES/${SUB_MENU}-${ITEM}.directory" << EOF
[Desktop Entry]
Name=${ITEM}
Comment=${SUB_MENU}
Icon=folder
Type=Directory
EOF
        if ! xmlstarlet sel -Q -t -v "$base/Menu[Name='${SUB_MENU}-${ITEM}']" "$menu_file"; then
            xmlstarlet ed \
                -s "$base" -t elem -n "Menu" -v "" \
                -s "$base/Menu[last()]" -t elem -n "Name" -v "${SUB_MENU}-${ITEM}" \
                -s "$base/Menu[last()]" -t elem -n "Directory" -v "${SUB_MENU}-${ITEM}.directory" \
                -s "$base/Menu[last()]" -t elem -n "Include" -v "" \
                -s "$base/Menu[last()]/Include" -t elem -n "Category" -v "X-Unk9vvN-${SUB_MENU}-${ITEM}" \
                "$menu_file" > "$tmp_file" && mv "$tmp_file" "$menu_file"
        fi
    done

    # Add the submenu Layout once (idempotent)
    if ! xmlstarlet sel -Q -t -v "$base/Layout" "$menu_file"; then
        local layout_opts=(
            -s "$base" -t elem -n "Layout" -v ""
            -s "$base/Layout" -t elem -n "Merge" -v ""
            -i "$base/Layout/Merge" -t attr -n "type" -v "menus"
        )
        for ITEM in "${SUB_MENU_ITEMS[@]}"; do
            layout_opts+=(-s "$base/Layout" -t elem -n "Menuname" -v "${SUB_MENU}-${ITEM}")
        done
        layout_opts+=(
            -s "$base/Layout" -t elem -n "Merge" -v ""
            -i "$base/Layout/Merge[last()]" -t attr -n "type" -v "files"
        )
        xmlstarlet ed "${layout_opts[@]}" "$menu_file" > "$tmp_file" && mv "$tmp_file" "$menu_file"
    fi
}

# main menu
menu()
{
    mkdir -p "$IMAGES"
    mkdir -p "$CONFIG_MENU"
    mkdir -p "$APPLICATIONS"
    mkdir -p "$DESKTOP_DIRECTORIES"

    # Initialize Unk9vvN menu
    if [ ! -f "$CONFIG_MENU/xfce-applications.menu" ]; then
	# If the menu file does not exist, copy it from the system default file
	if [ -f "/etc/xdg/menus/xfce-applications.menu" ]; then
            cp "/etc/xdg/menus/xfce-applications.menu" "$CONFIG_MENU/xfce-applications.menu"
        else
	    # If the default file doesn't exist, create a simple menu file
	    cat > "$CONFIG_MENU/xfce-applications.menu" << EOF
<?xml version="1.0" ?>
<Menu>
        <Name>Xfce</Name>
        <MergeFile type="parent">/etc/xdg/menus/xfce-applications.menu</MergeFile>
        <DefaultLayout inline="false"/>
        <Menu>
                <Name>alacarte-made</Name>
                <Directory>alacarte-made.directory</Directory>
        </Menu>
        <Layout>
                <Merge type="menus"/>
                <Filename>xfce4-run.desktop</Filename>
                <Separator/>
                <Filename>xfce4-terminal-emulator.desktop</Filename>
                <Filename>xfce4-file-manager.desktop</Filename>
                <Filename>xfce4-mail-reader.desktop</Filename>
                <Filename>xfce4-web-browser.desktop</Filename>
                <Separator/>
                <Menuname>Settings</Menuname>
                <Menuname>Usual Applications</Menuname>
                <Separator/>
                <Menuname>Information Gathering</Menuname>
                <Menuname>Vulnerability Analysis</Menuname>
                <Menuname>Web Application Analysis</Menuname>
                <Menuname>Database Assessment</Menuname>
                <Menuname>Password Attacks</Menuname>
                <Menuname>Wireless Attacks</Menuname>
                <Menuname>Reverse Engineering</Menuname>
                <Menuname>Exploit Frameworks</Menuname>
                <Menuname>Sniffing - Spoofing</Menuname>
                <Menuname>Maintaining Access</Menuname>
                <Menuname>Forensic Tools</Menuname>
                <Menuname>Reporting Tools</Menuname>
                <Menuname>Social Engineering Tools</Menuname>
                <Menuname>System Services</Menuname>
                <Menuname>Kali and OffSec Links</Menuname>
                <Separator/>
                <Filename>xfce4-about.desktop</Filename>
                <Filename>xfce4-session-logout.desktop</Filename>
                <Merge type="files"/>
        </Layout>
</Menu>
EOF
        fi
        
        chmod 664 "$CONFIG_MENU/xfce-applications.menu"
    fi

    # Strip any external DOCTYPE: it points at an on-line DTD that libxml2
    # (xmlstarlet) tries to fetch on every call -- flooding stderr and stalling
    # on slow/offline networks. The menu parses fine without it. Handles both
    # single-line and multi-line DOCTYPE declarations.
    sed -i '/<!DOCTYPE/{:a;/>/!{N;ba};d}' "$CONFIG_MENU/xfce-applications.menu"

    # Initialize Unk9vvN menu
    curl -s -o "$IMAGES/unk9vvn-logo.jpg" "https://raw.githubusercontent.com/unk9vvn/unk9vvn.github.io/main/images/unk9vvn-logo.jpg"
    mkdir -p "$APPLICATIONS/Unk9vvN"
    cat > "$DESKTOP_DIRECTORIES/Unk9vvN.directory" << EOF
[Desktop Entry]
Name=Unk9vvN
Comment=unk9vvn.github.io
Icon=$IMAGES/unk9vvn-logo.jpg
Type=Directory
EOF
    # Add Unk9vvN menu to menu file
    if ! xmlstarlet sel -Q -t -v "/Menu/Menu[Name='Unk9vvN']" "$CONFIG_MENU/xfce-applications.menu"; then
        xmlstarlet ed \
            -s "/Menu" -t elem -n "Menu" -v "" \
            -s "/Menu/Menu[last()]" -t elem -n "Name" -v "Unk9vvN" \
            -s "/Menu/Menu[last()]" -t elem -n "Directory" -v "Unk9vvN.directory" \
            "$CONFIG_MENU/xfce-applications.menu" > "$CONFIG_MENU/xfce-applications.tmp" && \
            mv "$CONFIG_MENU/xfce-applications.tmp" "$CONFIG_MENU/xfce-applications.menu"
    fi

    # Add the Unk9vvN menu to the Layout section of the menu file
    if ! xmlstarlet sel -Q -t -v "/Menu/Layout/Menuname[text()='Unk9vvN']" "$CONFIG_MENU/xfce-applications.menu"; then
        xmlstarlet ed \
            -s "/Menu/Layout" -t elem -n "Menuname" -v "Unk9vvN" \
            "$CONFIG_MENU/xfce-applications.menu" > "$CONFIG_MENU/xfce-applications.tmp" && \
            mv "$CONFIG_MENU/xfce-applications.tmp" "$CONFIG_MENU/xfce-applications.menu"
    fi

    # Initialize additional menus
    create_menu "Offensive-Security" "Penetration-Testing" "Web Mobile Cloud Network Wireless IoT"
    create_menu "Offensive-Security" "Red-Team" "Reconnaissance Resource-Development Initial-Access Execution Persistence Privilege-Escalation Defense-Evasion Credential-Access Discovery Lateral-Movement Collection Command-and-Control Exfiltration Impact"
    create_menu "Offensive-Security" "ICS-Security" "Penetration-Testing Red-Team Digital-Forensic Blue-Team"
    create_menu "Defensive-Security" "Digital-Forensic" "Reverse-Engineering Malware-Analysis Threat-Hunting Incident-Response Threat-Intelligence"
    create_menu "Defensive-Security" "Blue-Team" "Harden Detect Isolate Deceive Evict"
    create_menu "Defensive-Security" "Security-Audit" "Preliminary-Audit-Assessment Planning-and-Preparation Establishing-Audit-Objectives Performing-the-Review Preparing-the-Audit-Report Issuing-the-Review-Report"
}

# desktop menu (Exec= uses exec_shell: Kali=kali-menu, Ubuntu=ubuntu-menu or fallback)
menu_entry()
{
    local sub_category="$1"
    local category="$2"
    local tool="$3"
    local command="$4"
    local dir="$APPLICATIONS/Unk9vvN/${category}/${sub_category}"

    # Category-based desktop entry (freedesktop menu spec): the file carries its
    # own Categories= key and OnlyShowIn=XFCE, so the XFCE menu picks it up with
    # no edit of xfce-applications.menu -- far faster and far more robust than
    # rewriting the menu XML once per tool.
    mkdir -p "$dir"
    cat > "$dir/${tool}.desktop" << EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=${tool}
Exec=${command}
Comment=
Terminal=true
Icon=gnome-panel-launcher
Categories=X-Unk9vvN-${category}-${sub_category};
EOF
    # Restrict the entry to XFCE only where the custom XFCE menu is used (Kali).
    # On Ubuntu/GNOME menu_only_show_in is empty, so the launcher stays visible
    # in the app grid instead of being hidden by OnlyShowIn=XFCE.
    [ -n "${menu_only_show_in:-}" ] && printf 'OnlyShowIn=%s;\n' "$menu_only_show_in" >> "$dir/${tool}.desktop"
}

# pip installer
pip_installer()
{
    local sub_category="$1"
    local category="$2"
    local pip_string="${3:-}"

    [ -z "$pip_string" ] && return 0
    for package in $pip_string; do
        menu_entry "${sub_category}" "${category}" "${package}" "$exec_shell sudo $package -h"
        if pip3 install --break-system-packages "${package}"; then
            success "Successfully Installed ${package}"
        else
            warning "Failed to install ${package}"
        fi
    done
}

# npm installer
npm_installer()
{
    local sub_category="$1"
    local category="$2"
    local npm_string="${3:-}"

    [ -z "$npm_string" ] && return 0
    for package in $npm_string; do
        menu_entry "${sub_category}" "${category}" "${package}" "$exec_shell sudo $package -h"
        if npm install -g "${package}"; then
            success "Successfully Installed ${package}"
        else
            warning "Failed to install ${package}"
        fi
    done
}

# gem installer
gem_installer()
{
    local sub_category="$1"
    local category="$2"
    local gem_string="${3:-}"

    [ -z "$gem_string" ] && return 0
    for package in $gem_string; do
        menu_entry "${sub_category}" "${category}" "${package}" "$exec_shell sudo $package -h"
        if gem install "${package}"; then
            success "Successfully Installed ${package}"
        else
            warning "Failed to install ${package}"
        fi
    done
}

# go installer
go_installer()
{
    local sub_category="$1"
    local category="$2"
    local commands="${3:-}"

    [ -z "$commands" ] && return 0
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        binary=""
        # Parse the Go binary name when a symbolic link is present
        if [[ $line == *"ln -fs"* ]]; then
            symlink=$(echo "$line" | awk '{print $NF}')
            symlink=${symlink#/}
            symlink=${symlink%/}
            binary=$(basename "$symlink")
            menu_entry "${sub_category}" "${category}" "${binary}" "$exec_shell sudo $binary -h"
        fi

        # Execute the Go installation / linking command and report truthfully
        if eval "$line"; then
            [ -n "$binary" ] && success "Successfully Installed ${binary}"
        else
            warning "Failed: $line"
        fi
    done <<< "$commands"
}

# apt installer (resilient: installs one package at a time so a single broken
# or conflicting package cannot abort the rest -- each section installs its own
# tool set through this)
apt_installer()
{
    local pkg
    for pkg in "$@"; do
        if apt-get install -qy "$pkg"; then
            success "Successfully Installed ${pkg}"
        else
            warning "Skipped (unavailable or conflicting): ${pkg}"
        fi
    done
}

# penetration testing tools
penetrating_testing()
{
	echo -e "${YELLOW}# --------------------------------------Web-Penetration-Testing-------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer tor obfs4proxy proxychains polipo snmp snmp-mibs-downloader dirsearch nuclei s3scanner rainbowcrack payloadsallthethings hakrawler netexec gobuster ripgrep davtest httprint ffuf gvm seclists subfinder amass arjun metagoofil sublist3r cupp gifsicle aria2 phpggc emailharvester osrframework jq pngtools gitleaks trufflehog maryam dosbox wig eyewitness oclgausscrack websploit inspy pigz massdns gospider proxify dotdotpwn goofile firewalk bing-ip2hosts webhttrack oathtool tcptrack tnscmd10g getallurls padbuster feroxbuster subjack cyberchef whatweb xmlstarlet sslscan assetfinder dnsgen mdbtools pocsuite3 masscan dnsx gsutil libmemcached-tools dnsrecon 

	# install Python3 pip
	web_pip="pyjwt arjun py-altdns uro defaultcreds-cheat-sheet pymultitor autosubtakeover kube-hunter jsbeautifier bbot droopescan crlfsuite ggshield selenium proxyhub njsscan detect-secrets regexploit h8mail huntsman nodejsscan hashpumpy bhedak gitfive pyexfil wsgidav defaultcreds-cheat-sheet hiphp pasteme-cli aiodnsbrute semgrep smbclientng graphinder wsrepl apachetomcatscanner dotdotfarm pymetasec theharvester chiasmodon puncia slither-analyzer mythril ja3"
	pip_installer "Web" "Penetration-Testing" "$web_pip"

	# install Nodejs NPM
	web_npm="jwt-cracker graphql padding-oracle-attacker whonow js-deobfuscator uglify-js javascript-obfuscator serialize-javascript http-proxy-to-socks node-serialize igf electron-packager redos serialize-to-js dompurify nodesub multitor crlfi infoooze hardhat is-website-vulnerable solgraph"
	npm_installer "Web" "Penetration-Testing" "$web_npm"

 # install Ruby GEM
	web_gem="ssrf_proxy API_Fuzzer dawnscanner mechanize XSpear pass-station"
	gem_installer "Web" "Penetration-Testing" "$web_gem"

	# install Golang
	web_golang="
go install github.com/dwisiswant0/go-dork@latest;ln -fs ~/go/bin/go-dork /usr/bin/go-dork
go install github.com/Macmod/godap/v2@latest;ln -fs ~/go/bin/godap /usr/bin/godap
go install github.com/tomnomnom/waybackurls@latest;ln -fs ~/go/bin/waybackurls /usr/bin/waybackurls
go install github.com/tomnomnom/httprobe@latest;ln -fs ~/go/bin/httprobe /usr/bin/httprobe
go install github.com/tomnomnom/meg@latest;ln -fs ~/go/bin/meg /usr/bin/meg
go install github.com/projectdiscovery/katana/cmd/katana@latest;ln -fs ~/go/bin/katana /usr/bin/katana
go install github.com/j3ssie/osmedeus@latest;ln -fs ~/go/bin/osmedeus /usr/bin/osmedeus
go install github.com/rverton/webanalyze/cmd/webanalyze@latest;ln -fs ~/go/bin/webanalyze /usr/bin/webanalyze
go install github.com/edoardottt/cariddi/cmd/cariddi@latest;ln -fs ~/go/bin/cariddi /usr/bin/cariddi
go install github.com/glebarez/cero@latest;ln -fs ~/go/bin/cero /usr/bin/cero
go install github.com/aquasecurity/tfsec/cmd/tfsec@latest;ln -fs ~/go/bin/tfsec /usr/bin/tfsec
go install github.com/1hehaq/recx@latest;ln -fs ~/go/bin/recx /usr/bin/recx
go install github.com/tomnomnom/qsreplace@latest;ln -fs ~/go/bin/qsreplace /usr/bin/qsreplace
go install github.com/yasserjanah/FacebookChecker@latest;ln -fs ~/go/bin/FacebookChecker /usr/bin/facebookchecker
go install github.com/karust/unjsfuck@latest;ln -fs ~/go/bin/unjsfuck /usr/bin/unjsfuck
go install github.com/mhmdiaa/chronos@latest;ln -fs ~/go/bin/chronos /usr/bin/chronos
go install github.com/edoardottt/csprecon/cmd/csprecon@latest;ln -fs ~/go/bin/csprecon /usr/bin/csprecon
go install github.com/shivangx01b/CorsMe@latest;ln -fs ~/go/bin/CorsMe /usr/bin/corsme
go install github.com/pwnesia/dnstake/cmd/dnstake@latest;ln -fs ~/go/bin/dnstake /usr/bin/dnstake
go install github.com/projectdiscovery/uncover/cmd/uncover@latest;ln -fs ~/go/bin/uncover /usr/bin/uncover
go install github.com/projectdiscovery/dnsprobe@latest;ln -fs ~/go/bin/dnsprobe /usr/bin/dnsprobe
go install github.com/ryandamour/crlfmap@latest;ln -fs ~/go/bin/crlfmap /usr/bin/crlfmap
go install github.com/Chocapikk/wpprobe@latest;ln -fs ~/go/bin/wpprobe /usr/bin/wpprobe
go install github.com/bp0lr/gauplus@latest;ln -fs ~/go/bin/gauplus /usr/bin/gauplus
go install github.com/tomnomnom/anew@latest;ln -fs ~/go/bin/anew /usr/bin/anew
go install github.com/projectdiscovery/tldfinder/cmd/tldfinder@latest;ln -fs ~/go/bin/tldfinder /usr/bin/tldfinder
go install github.com/hahwul/dalfox/v2@latest;ln -fs ~/go/bin/dalfox /usr/bin/dalfox
go install github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest;ln -fs ~/go/bin/urlfinder /usr/bin/urlfinder
go install github.com/BishopFox/jsluice/cmd/jsluice@latest;ln -fs ~/go/bin/jsluice /usr/bin/jsluice
go install github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest;ln -fs ~/go/bin/mapcidr /usr/bin/mapcidr
go install github.com/eth0izzle/shhgit@latest;ln -fs ~/go/bin/shhgit /usr/bin/shhgit
go install github.com/KathanP19/Gxss@latest;ln -fs ~/go/bin/Gxss /usr/bin/gxss
go install github.com/KathanP19/cf-hero@latest;ln -fs ~/go/bin/cf-hero /usr/bin/cf-hero
go install github.com/bountysecurity/gbounty/cmd/gbounty@latest;ln -fs ~/go/bin/gbounty /usr/bin/gbounty
go install github.com/003random/getJS@latest;ln -fs ~/go/bin/getJS /usr/bin/getjs
go install github.com/musana/fuzzuli@latest;ln -fs ~/go/bin/fuzzuli /usr/bin/fuzzuli
go install github.com/jaeles-project/gospider@latest;ln -fs ~/go/bin/gospider /usr/bin/gospider
go install github.com/trickest/mksub@latest;ln -fs ~/go/bin/mksub /usr/bin/mksub
go install github.com/nullt3r/udpx/cmd/udpx@latest;ln -fs ~/go/bin/udpx /usr/bin/udpx
go install github.com/PentestPad/subzy@latest;ln -fs ~/go/bin/subzy /usr/bin/subzy
go install github.com/trickest/dsieve@latest;ln -fs ~/go/bin/dsieve /usr/bin/dsieve
go install github.com/gwen001/github-subdomains@latest;ln -fs ~/go/bin/github-subdomains /usr/bin/github-subdomains
go install github.com/d3mondev/puredns/v2@latest;ln -fs ~/go/bin/puredns /usr/bin/puredns
go install github.com/nytr0gen/deduplicate@latest;ln -fs ~/go/bin/deduplicate /usr/bin/deduplicate
go install github.com/projectdiscovery/vulnx/v2/cmd/vulnx@latest;ln -fs ~/go/bin/vulnx /usr/bin/vulnx
go install github.com/tomnomnom/gf@latest;ln -fs ~/go/bin/gf /usr/bin/gf
go install github.com/tomnomnom/gron@latest;ln -fs ~/go/bin/gron /usr/bin/gron
go install github.com/projectdiscovery/chaos-client/cmd/chaos@latest;ln -fs ~/go/bin/chaos /usr/bin/chaos
go install github.com/Hackmanit/TInjA@latest;ln -fs ~/go/bin/TInjA /usr/bin/tinja
go install github.com/moopinger/smugglefuzz@latest;ln -fs ~/go/bin/smugglefuzz /usr/bin/smugglefuzz
go install github.com/harleo/asnip@latest;ln -fs ~/go/bin/asnip /usr/bin/asnip
go install github.com/hideckies/fuzzagotchi@latest;ln -fs ~/go/bin/fuzzagotchi /usr/bin/fuzzagotchi
go install github.com/projectdiscovery/alterx/cmd/alterx@latest;ln -fs ~/go/bin/alterx /usr/bin/alterx
go install github.com/hideckies/aut0rec0n@latest;ln -fs ~/go/bin/aut0rec0n /usr/bin/aut0rec0n
go install github.com/hahwul/jwt-hack@latest;ln -fs ~/go/bin/jwt-hack /usr/bin/jwt-hack
go install github.com/BishopFox/sj@latest;ln -fs ~/go/bin/sj /usr/bin/sj
go install github.com/hakluke/haktrails@latest;ln -fs ~/go/bin/haktrails /usr/bin/haktrails
go install github.com/securebinary/firebaseExploiter@latest;ln -fs ~/go/bin/firebaseExploiter /usr/bin/firebaseexploiter
go install github.com/devanshbatham/headerpwn@latest;ln -fs ~/go/bin/headerpwn /usr/bin/headerpwn
go install github.com/dwisiswant0/cf-check@latest;ln -fs ~/go/bin/cf-check /usr/bin/cfcheck
go install github.com/mlcsec/headi@latest;ln -fs ~/go/bin/headi /usr/bin/headi
go install github.com/takshal/freq@latest;ln -fs ~/go/bin/freq /usr/bin/freq
go install github.com/hakluke/hakrevdns@latest;ln -fs ~/go/bin/hakrevdns /usr/bin/hakrevdns
go install github.com/hakluke/haktldextract@latest;ln -fs ~/go/bin/haktldextract /usr/bin/haktldextract
go install github.com/Emoe/kxss@latest;ln -fs ~/go/bin/kxss /usr/bin/kxss
go install github.com/Josue87/gotator@latest;ln -fs ~/go/bin/gotator /usr/bin/gotator
go install github.com/trap-bytes/gourlex@latest;ln -fs ~/go/bin/gourlex /usr/bin/gourlex
go install github.com/jaeles-project/jaeles@latest;ln -fs ~/go/bin/jaeles /usr/bin/jaeles
go install github.com/hakluke/haklistgen@latest;ln -fs ~/go/bin/haklistgen /usr/bin/haklistgen
go install github.com/edoardottt/pphack/cmd/pphack@latest;ln -fs ~/go/bin/pphack /usr/bin/pphack
go install github.com/lc/subjs@latest;ln -fs ~/go/bin/subjs /usr/bin/subjs
go install github.com/dwisiswant0/unew@latest;ln -fs ~/go/bin/unew /usr/bin/unew
go install github.com/edoardottt/favirecon/cmd/favirecon@latest;ln -fs ~/go/bin/favirecon /usr/bin/favirecon
go install github.com/tomnomnom/unfurl@latest;ln -fs ~/go/bin/unfurl /usr/bin/unfurl
go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest;ln -fs ~/go/bin/shuffledns /usr/bin/shuffledns
go install github.com/projectdiscovery/notify/cmd/notify@latest;ln -fs ~/go/bin/notify /usr/bin/notify
go install github.com/detectify/page-fetch@latest;ln -fs ~/go/bin/page-fetch /usr/bin/pagefetch
go install github.com/dwisiswant0/ipfuscator@latest;ln -fs ~/go/bin/ipfuscator /usr/bin/ipfuscator
go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest;ln -fs ~/go/bin/tlsx /usr/bin/tlsx
go install github.com/projectdiscovery/useragent/cmd/ua@latest;ln -fs ~/go/bin/ua /usr/bin/ua
go install github.com/projectdiscovery/httpx/cmd/httpx@latest;ln -fs ~/go/bin/httpx /usr/bin/httpx
go install github.com/mirzaaghazadeh/jsdif@latest;ln -fs ~/go/bin/jsdif /usr/bin/jsdif
go install github.com/bitquark/shortscan/cmd/shortscan@latest;ln -fs ~/go/bin/shortscan /usr/bin/shortscan
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest;ln -fs ~/go/bin/naabu /usr/bin/naabu
go install github.com/sensepost/gowitness@latest;ln -fs ~/go/bin/gowitness /usr/bin/gowitness
go install github.com/lc/gau/v2/cmd/gau@latest;ln -fs ~/go/bin/gau /usr/bin/gau
go install github.com/akshaysharma016/aem-detector@latest;ln -fs ~/go/bin/aem-detector /usr/bin/aem-detector"
	go_installer "Web" "Penetration-Testing" "$web_golang"

	# install cloudbunny
	if [ ! -d "/usr/share/cloudbunny" ]; then
		local name="cloudbunny"
		git clone https://github.com/Warflop/cloudbunny /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 cloudbunny.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install ghauri
	if [ ! -d "/usr/share/ghauri" ]; then
		local name="ghauri"
		git clone https://github.com/r0oth3x49/ghauri /usr/share/$name
		chmod 755 /usr/share/$name/*
		python3 -m pip install -r /usr/share/$name/requirements.txt --break-system-packages
		cd /usr/share/$name && python3 setup.py install
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install phoneinfoga
	if [ ! -d "/usr/share/phoneinfoga" ]; then
		local name="phoneinfoga"
		mkdir -p /usr/share/$name
		wget -q https://github.com/sundowndev/phoneinfoga/releases/latest/download/phoneinfoga_Linux_x86_64.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xf /tmp/$name.tar.gz -C /usr/share/$name
		rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/phoneinfoga /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install postman
	if [ ! -d "/usr/share/Postman" ]; then
		local name="Postman"
		mkdir -p /usr/share/$name
		wget https://dl.pstmn.io/download/latest/linux_64 -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/app/*
		ln -fs /usr/share/$name/app/$name /usr/bin/postman
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install bkcrack  latest v1.8.1)
	if [ ! -d "/usr/share/bkcrack" ]; then
		local name="bkcrack"
		mkdir -p /usr/share/$name
		wget -q https://github.com/kimci86/bkcrack/releases/download/v1.8.1/bkcrack-1.8.1-Linux.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xf /tmp/$name.tar.gz -C /usr/share/$name
		rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/bkcrack /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install spiderfoot
	if [ ! -d "/usr/share/spiderfoot" ]; then
		local name="spiderfoot"
		git clone https://github.com/smicallef/spiderfoot /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 ./sf.py -l 127.0.0.1:5001 "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

 	# install custombsqli
	if [ ! -d "/usr/share/custombsqli" ]; then
		local name="custombsqli"
		git clone https://github.com/coffinxp/customBsqli /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 lostsec.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

 	# install 403-bypass
	if [ ! -d "/usr/share/403-bypass" ]; then
		local name="403-bypass"
		git clone https://github.com/Dheerajmadhukar/4-ZERO-3 /usr/share/4-ZERO-3
		chmod 755 /usr/share/4-ZERO-3/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/4-ZERO-3;./403-bypass.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install unfurl
	if [ ! -f "/usr/share/unfurl" ]; then
		local name="unfurl"
		mkdir -p /usr/share/$name
		wget https://github.com/tomnomnom/unfurl/releases/download/v0.4.3/unfurl-linux-amd64-0.4.3.tgz -O /usr/share/$name/$name.tgz
		cd /usr/share/$name && tar -xvf $name.tgz
        rm -f /usr/share/$name/$name.tgz
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/$name /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

 	# install gitdorker
	if [ ! -d "/usr/share/gitdorker" ]; then
		local name="gitdorker"
		git clone https://github.com/obheda12/GitDorker /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 GitDorker.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

 	# install github-dork (official: clone, pip install -r requirements.txt, run github-dork.py)
	if [ ! -d "/usr/share/github-dork" ]; then
		local name="github-dork"
		git clone https://github.com/techgaun/github-dorks /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 github-dork.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

  	# install changeme (official: clone, pip install -r requirements.txt, run changeme.py)
	if [ ! -d "/usr/share/changeme" ]; then
		local name="changeme"
		git clone https://github.com/ztgrace/changeme /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 changeme.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

  	# install sudomy (official: clone, pip install -r requirements.txt, run sudomy)
	if [ ! -d "/usr/share/sudomy" ]; then
		local name="sudomy"
		git clone https://github.com/screetsec/Sudomy /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;sudo ./sudomy "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

  	# install oty
	if [ ! -f "/usr/bin/oty" ]; then
		local name="oty"
		pip3 install git+https://github.com/1hehaq/oty
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install wpxstrike
	if [ ! -d "/usr/share/wpxstrike" ]; then
		local name="wpxstrike"
		git clone https://github.com/nowak0x01/WPXStrike /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;./WPXStrike.js "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install autoswagger
	if [ ! -d "/usr/share/autoswagger" ]; then
		local name="autoswagger"
		git clone https://github.com/intruder-io/autoswagger /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 autoswagger.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install corstest
	if [ ! -d "/usr/share/corstest" ]; then
		local name="corstest"
		git clone https://github.com/RUB-NDS/CORStest /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 corstest.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install tinker
	if [ ! -d "/usr/share/tinker" ]; then
		local name="tinker"
		git clone https://github.com/heydc7/Tinker /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 main.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

    # install mhddos
    if [ ! -d "/usr/share/mhddos" ]; then
        local name="mhddos"
        apt_insstaller install curl wget libcurl4 libssl-dev python3 python3-pip make cmake automake autoconf m4 build-essential git zmap
        git clone https://github.com/MatrixTM/MHDDoS /usr/share/$name
        chmod 755 /usr/share/$name/*
        pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
        cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 start.py "\$@"
EOF
        chmod +x /usr/bin/$name
        apt remove -y python3-urllib3
        pip3 install --user --upgrade urllib3 charset_normalizer --break-system-packages
        pip3 install "requests==2.31.0" "urllib3<2" "charset_normalizer<3" --break-system-packages
        success "Successfully Installed $name"
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"

        if [ ! -d "/usr/share/$name/PyRoxy" ]; then
            git clone https://github.com/MatrixTM/PyRoxy /usr/share/$name/PyRoxy
            chmod 755 /usr/share/$name/PyRoxy/*
            cd /usr/share/$name/PyRoxy && python3 setup.py install
            pip3 install --user cloudscraper impacket --break-system-packages
        fi

        if [ ! -d "/usr/share/$name/SpoofFinder" ]; then
            git clone https://github.com/MatrixTM/SpoofFinder /usr/share/$name/SpoofFinder
            chmod 755 /usr/share/$name/SpoofFinder/*
            pip3 install -r /usr/share/$name/SpoofFinder/requirements.txt --break-system-packages
            pip3 install --user httpx netaddr rich aioconsole git+https://github.com/soxoj/async-search-scraper --break-system-packages
            cat > /usr/bin/spoofinder << EOF
#!/bin/bash
cd /usr/share/$name/SpoofFinder;python3 spoof_finder.py "\$@"
EOF
            chmod +x /usr/bin/spoofinder
        fi
    fi

 	# install subdomainizer
	if [ ! -d "/usr/share/subdomainizer" ]; then
		local name="subdomainizer"
		git clone https://github.com/nsonaniya2010/SubDomainizer /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 SubDomainizer.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

 	# install sharpyshell
	if [ ! -d "/usr/share/sharpyshell" ]; then
		local name="sharpyshell"
		git clone https://github.com/antonioCoco/SharPyShell /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 SharPyShell.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi
 
 	# install loxs
	if [ ! -d "/usr/share/loxs" ]; then
		local name="loxs"
		git clone https://github.com/coffinxp/loxs /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 loxs.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

  	# install passhunt
	if [ ! -d "/usr/share/passhunt" ]; then
		local name="passhunt"
		git clone https://github.com/Viralmaniar/Passhunt /usr/share/$name
		chmod 755 /usr/share/$name/*
  		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 passhunt.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install assets-from-spf
	if [ ! -d "/usr/share/assets-from-spf" ]; then
		local name="assets-from-spf"
		git clone https://github.com/0xbharath/assets-from-spf /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip2 install ipwhois click
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 assets_from_spf.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install kubo
	if [ ! -d "/usr/share/kubo" ]; then
		local name="kubo"
		mkdir -p /usr/share/$name
		wget https://github.com/ipfs/kubo/releases/download/v0.32.1/kubo_v0.32.1_linux-amd64.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;./install.sh;ipfs init
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

 	# install crackql
	if [ ! -d "/usr/share/crackql" ]; then
		local name="crackql"
		git clone https://github.com/nicholasaleks/CrackQL /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 CrackQL.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

  	# install fuxploider
	if [ ! -d "/usr/share/fuxploider" ]; then
		local name="fuxploider"
		git clone https://github.com/almandin/fuxploider /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 fuxploider.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

  	# install doser.go
	if [ ! -d "/usr/share/doser.go" ]; then
		local name="doser.go"
		mkdir -p /usr/share/$name
		git clone https://github.com/Quitten/doser.go -O /usr/share/$name
		chmod 755 /usr/share/$name/*
  		cd /usr/share/$name;go build doser.go
		ln -fs /usr/share/$name/doser /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

  	# install crossdomain-exploitation-framework
	if [ ! -d "/usr/share/crossdomain-exploitation-framework" ]; then
		local name="crossdomain-exploitation-framework"
		git clone https://github.com/sethsec/crossdomain-exploitation-framework /usr/share/$name
		chmod 755 /usr/share/$name/*;chmod 755 /usr/share/$name/actionscript-templates/*
		cd /usr/share/$name;python2 SWF-server
		cat > /usr/bin/swf-server << EOF
#!/bin/bash
cd /usr/share/$name;python2 SWF-server "\$@"
EOF
		chmod +x /usr/bin/swf-server
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

  	# install getallparams
	if [ ! -d "/usr/share/getallparams" ]; then
		local name="getallparams"
		git clone https://github.com/xnl-h4ck3r/GAP-Burp-Extension /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 GAP.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install x8
	if [ ! -d "/usr/share/x8" ]; then
		local name="x8"
		git clone https://github.com/Sh1Yo/x8 /usr/share/$name
		cd /usr/share/$name && cargo build --release
		ln -fs /usr/share/$name/target/release/x8 /usr/bin/$name
		chmod +x /usr/bin/$name
		git clone https://github.com/the-xentropy/samlists /usr/share/$name/smalists
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

 	# install urldedupe
	if [ ! -d "/usr/share/urldedupe" ]; then
		local name="urldedupe"
		git clone https://github.com/ameenmaali/urldedupe /usr/share/$name
		chmod 755 /usr/share/$name/*
  		cd /usr/share/$name;cmake CMakeLists.txt;make
		ln -fs /usr/share/$name/urldedupe /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install snmp-shell
	if [ ! -d "/usr/share/snmp-shell" ]; then
		local name="snmp-shell"
		git clone https://github.com/mxrch/snmp-shell /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 shell.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install graphql-playground
	if [ ! -d "/usr/share/graphql-playground" ]; then
		local name="graphql-playground"
		wget https://github.com/graphql/graphql-playground/releases/download/v1.8.10/graphql-playground-electron_1.8.10_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install findomain
	if [ ! -d "/usr/share/findomain" ]; then
		local name="findomain"
		wget https://github.com/Findomain/Findomain/releases/latest/download/findomain-linux.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/findomain /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

 	# install aquatone
	if [ ! -d "/usr/share/aquatone" ]; then
		local name="aquatone"
		wget https://github.com/michenriksen/aquatone/releases/download/v1.7.0/aquatone_linux_amd64_1.7.0.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/aquatone /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install blacklist3r
	if [ ! -d "/usr/share/blacklist3r" ]; then
		local name="blacklist3r"
		mkdir /usr/share/$name
		wget https://github.com/NotSoSecure/Blacklist3r/releases/download/4.0/AspDotNetWrapper.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;mono AspDotNetWrapper.exe "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install wafw00f
	if [ ! -d "/usr/share/wafw00f" ]; then
		local name="wafw00f"
		git clone https://github.com/EnableSecurity/wafw00f /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;python3 setup.py install
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

  	# install whatwaf
	if [ ! -d "/usr/share/whatwaf" ]; then
		local name="whatwaf"
		git clone https://github.com/Ekultek/WhatWaf /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;python3 setup.py install
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install graphpython
	if [ ! -d "/usr/share/graphpython" ]; then
		local name="graphpython"
		git clone https://github.com/mlcsec/Graphpython /usr/share/$name 
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name && pip3 install . --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 Graphpython.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install bypassneo-regeorg
	if [ ! -d "/usr/share/bypassneo-regeorg" ]; then
		local name="bypassneo-regeorg"
		git clone https://github.com/r00tSe7en/BypassNeo-reGeorg /usr/share/$name 
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 BypassNeoASPX.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install rustscan
	if [ ! -f "/usr/bin/rustscan" ]; then
		local name="rustscan"
		wget https://github.com/bee-san/RustScan/releases/download/2.4.1/rustscan.deb.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /tmp;rm -f /tmp/$name.zip
		chmod +x /tmp/rustscan_2.4.1-1_amd64.deb;dpkg -i /tmp/rustscan_2.4.1-1_amd64.deb;rm -f /tmp/rustscan_2.4.1-1_amd64.deb;rm -f /tmp/rustscan.tmp0-stripped
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

 	# install ronin
	if [ ! -f "/usr/bin/ronin" ]; then
		local name="ronin"
		curl -o ronin-install.sh https://raw.githubusercontent.com/ronin-rb/scripts/main/ronin-install.sh && bash ronin-install.sh
		rm -f ronin
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install hashpump
	if [ ! -d "/usr/share/hashpump" ]; then
		local name="hashpump"
		apt_installer libssl-dev python3-dev
		git clone https://github.com/mheistermann/HashPump-partialhash /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name
		make;make install
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install pixload
	if [ ! -d "/usr/share/pixload" ]; then
		local name="pixload"
		apt_installer libgd-perl
		git clone https://github.com/sighook/pixload /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name
		make install
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell sudo ${name}-bmp --help"
		success "Successfully Installed $name"
	fi

	# install googlerecaptchabypass
	if [ ! -d "/usr/share/grb" ]; then
		local name="grb"
		git clone https://github.com/sarperavci/GoogleRecaptchaBypass /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 test.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install webcopilot
	if [ ! -d "/usr/share/webcopilot" ]; then
		local name="webcopilot"
		git clone https://github.com/h4r5h1t/webcopilot /usr/share/$name
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/webcopilot /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install graphw00f
	if [ ! -d "/usr/share/graphw00f" ]; then
		local name="graphw00f"
		git clone https://github.com/dolevf/graphw00f /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 main.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install gel4y
	if [ ! -d "/usr/share/gel4y" ]; then
		local name="gel4y"
		git clone https://github.com/22XploiterCrew-Team/Gel4y-Mini-Shell-Backdoor /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;php gel4y.php "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install cloakquest3r
	if [ ! -d "/usr/share/cloakquest3r" ]; then
		local name="cloakquest3r"
		git clone https://github.com/spyboy-productions/CloakQuest3r /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 cloakquest3r.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install blackbird
	if [ ! -d "/usr/share/blackbird" ]; then
		local name="blackbird"
		git clone https://github.com/p1ngul1n0/blackbird /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 blackbird.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install singularity
	if [ ! -d "/usr/share/singularity" ]; then
		local name="singularity"
		git clone https://github.com/nccgroup/singularity /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name/cmd/singularity-server
		go build
		mkdir -p /usr/share/$name/singularity/html
		cp singularity-server /usr/share/$name/singularity
		cp -r ../../html/* /usr/share/$name/html
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/singularity;sudo ./singularity-server --HTTPServerPort 8080 "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install proxyshell
	if [ ! -d "/usr/share/proxyshell" ]; then
		local name="proxyshell"
		git clone https://github.com/horizon3ai/proxyshell /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 exchange_proxyshell.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install asminject
	if [ ! -d "/usr/share/asminject" ]; then
		local name="asminject"
		git clone https://github.com/BishopFox/asminject /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 asminject.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install asnlookup
	if [ ! -d "/usr/share/asnlookup" ]; then
		local name="asnlookup"
		git clone https://github.com/yassineaboukir/Asnlookup /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 asnlookup.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install drupwn
	if [ ! -d "/usr/share/drupwn" ]; then
		local name="drupwn"
		git clone https://github.com/immunIT/drupwn /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		python3 /usr/share/$name/setup.py install
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install aspjinjaobfuscator
	if [ ! -d "/usr/share/aspjinjaobfuscator" ]; then
		local name="aspjinjaobfuscator"
		git clone https://github.com/fin3ss3g0d/ASPJinjaObfuscator /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 asp-jinja-obfuscator.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install waymore
	if [ ! -d "/usr/share/waymore" ]; then
		local name="waymore"
		git clone https://github.com/xnl-h4ck3r/waymore /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 waymore.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install linkfinder
	if [ ! -d "/usr/share/linkfinder" ]; then
		local name="linkfinder"
		git clone https://github.com/GerbenJavado/LinkFinder /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 linkfinder.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install ysoserial
	if [ ! -d "/usr/share/ysoserial" ]; then
		local name="ysoserial"
		mkdir -p /usr/share/$name
		wget https://github.com/frohoff/ysoserial/releases/latest/download/ysoserial-all.jar -O /usr/share/$name/ysoserial-all.jar 
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;java -jar ysoserial-all.jar "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install ysoserial.net
	if [ ! -d "/usr/share/ysoserial.net" ]; then
		local name="ysoserial.net"
		mkdir -p /usr/share/$name
		wget https://github.com/pwntester/ysoserial.net/releases/download/v1.36/ysoserial-1dba9c4416ba6e79b6b262b758fa75e2ee9008e9.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share;mv -f /usr/share/Release /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/Release;mono ysoserial.exe "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install akto
	if [ ! -d "/usr/share/akto" ]; then
		local name="akto"
		git clone https://github.com/akto-api-security/akto /usr/share/$name 
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;docker-compose up -d "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install rsatool
	if [ ! -d "/usr/share/rsatool" ]; then
		local name="rsatool"
		git clone https://github.com/ius/rsatool /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 rsatool.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install nextrce
	if [ ! -d "/usr/share/nextrce" ]; then
		local name="nextrce"
		git clone https://github.com/ynsmroztas/NextRce /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 nextrce.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install subdominator
	if [ ! -d "/usr/share/subdominator" ]; then
		local name="subdominator"
		git clone https://github.com/RevoltSecurities/Subdominator /usr/share/$name
		chmod 755 /usr/share/$name/*
  		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cd /usr/share/$name;python3 setup.py install
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi
 
	# install polyglot
	if [ ! -d "/usr/share/polyglot" ]; then
		local name="polyglot"
		git clone https://github.com/Polydet/polyglot-database /usr/share/$name
		chmod 755 /usr/share/$name/files/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/files;ls "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install kiterunner
	if [ ! -d "/usr/share/kiterunner" ]; then
		local name="kiterunner"
		mkdir -p /usr/share/$name
		wget https://github.com/assetnote/kiterunner/releases/download/v1.0.2/kiterunner_1.0.2_linux_amd64.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/kr /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install rsactftool
	if [ ! -d "/usr/share/rsactftool" ]; then
		local name="rsactftool"
		git clone https://github.com/RsaCtfTool/RsaCtfTool /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 RsaCtfTool.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install graphqlmap
	if [ ! -d "/usr/share/graphqlmap" ]; then
		local name="graphqlmap"
		git clone https://github.com/swisskyrepo/GraphQLmap /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		python3 /usr/share/$name/setup.py install
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install dtdfinder
	if [ ! -d "/usr/share/dtdfinder" ]; then
		local name="dtdfinder"
		mkdir -p /usr/share/$name
		wget https://github.com/GoSecure/dtd-finder/releases/latest/download/dtd-finder-1.1-all.jar -O /usr/share/$name/dtd-finder-all.jar
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;java -jar dtd-finder-all.jar "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install docem
	if [ ! -d "/usr/share/docem" ]; then
		local name="docem"
		git clone https://github.com/whitel1st/docem /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 docem.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install spidersuite
	if [ ! -d "/usr/share/spidersuite" ]; then
		local name="spidersuite"
		mkdir -p /usr/share/$name
		wget https://github.com/3nock/SpiderSuite/releases/download/v1.0.4/SpiderSuite_v1.0.4_linux.AppImage -O /usr/share/$name/SpiderSuite_linux.AppImage
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;./SpiderSuite_linux.AppImage "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install jsa
	if [ ! -d "/usr/share/jsa" ]; then
		local name="jsa"
		git clone https://github.com/w9w/JSA /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cd /usr/share/$name;bash install.sh
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 jsa.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install smuggle
	if [ ! -d "/usr/share/smuggle" ]; then
		local name="smuggle"
		git clone https://github.com/anshumanpattnaik/http-request-smuggling /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 smuggle.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install pemcrack
	if [ ! -d "/usr/share/pemcrack" ]; then
		local name="pemcrack"
		apt_installer libssl-dev
		git clone https://github.com/robertdavidgraham/pemcrack /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;gcc pemcrack.c -o pemcrack -lssl -lcrypto
		ln -fs /usr/share/$name/pemcrack /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install c-jwt-cracker
	if [ ! -d "/usr/share/c-jwt-cracker" ]; then
		local name="c-jwt-cracker"
		apt_installer libssl-dev
		git clone https://github.com/brendan-rius/c-jwt-cracker /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name && sudo make
		ln -fs /usr/share/$name/jwtcrack /usr/bin/jwtcrack
		chmod +x /usr/bin/jwtcrack
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install sessionprobe
	if [ ! -d "/usr/share/sessionprobe" ]; then
		local name="sessionprobe"
		mkdir -p /usr/share/$name
		wget https://github.com/dub-flow/sessionprobe/releases/latest/download/sessionprobe-linux-amd64 -O /usr/share/$name/sessionprobe
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/sessionprobe /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install dymerge
	if [ ! -d "/usr/share/dymerge" ]; then
		local name="dymerge"
		git clone https://github.com/k4m4/dymerge /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 dymerge.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install firesploit
	if [ ! -d "/usr/share/firesploit" ]; then
		local name="firesploit"
		git clone https://github.com/secshubhamsharma/FireSploit /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 firesploit.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install gitgot
	if [ ! -d "/usr/share/gitgot" ]; then
		local name="gitgot"
		git clone https://github.com/BishopFox/GitGot /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 gitgot.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install spartan
	if [ ! -d "/usr/share/spartan" ]; then
		local name="spartan"
		git clone https://github.com/sensepost/SPartan /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip2 install -r /usr/share/$name/requirements.txt
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 SPartan.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install waf-bypass
	if [ ! -d "/usr/share/waf-bypass" ]; then
		local name="waf-bypass"
		git clone https://github.com/nemesida-waf/waf-bypass /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		python3 /usr/share/$name/setup.py install
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 main.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install xssloader
	if [ ! -d "/usr/share/xssloader" ]; then
		local name="xssloader"
		git clone https://github.com/capture0x/XSS-LOADER /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 payloader.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install cmseek
	if [ ! -d "/usr/share/cmseek" ]; then
		local name="cmseek"
		git clone https://github.com/Tuhinshubhra/CMSeeK /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 cmseek.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install favicon-hashtrick
	if [ ! -d "/usr/share/favicon-hashtrick" ]; then
		local name="favicon-hashtrick"
		git clone https://github.com/gwen001/favicon-hashtrick /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 favicon-hashtrick.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install xsstrike
	if [ ! -d "/usr/share/xsstrike" ]; then
		local name="xsstrike"
		git clone https://github.com/s0md3v/XSStrike /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 xsstrike.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install w4af
	if [ ! -d "/usr/share/w4af" ]; then
		local name="w4af"
		git clone https://github.com/w4af/w4af /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;pipenv install;npm install
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;pipenv shell;./w4af_console "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install jwt_tool
	if [ ! -d "/usr/share/jwt_tool" ]; then
		local name="jwt_tool"
		git clone https://github.com/ticarpi/jwt_tool /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 jwt_tool.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install tplmap
	if [ ! -d "/usr/share/tplmap" ]; then
		local name="tplmap"
		git clone https://github.com/epinna/tplmap /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 tplmap.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install sstimap
	if [ ! -d "/usr/share/sstimap" ]; then
		local name="sstimap"
		git clone https://github.com/vladko312/SSTImap /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 sstimap.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install poodle
	if [ ! -d "/usr/share/poodle" ]; then
		local name="poodle"
		git clone https://github.com/mpgn/poodle-PoC /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 poodle-exploit.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install gopherus
	if [ ! -d "/usr/share/gopherus" ]; then
		local name="gopherus"
		git clone https://github.com/tarunkant/Gopherus /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 gopherus.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install ghostrecon
	if [ ! -d "/usr/share/ghostrecon" ]; then
		local name="ghostrecon"
		git clone https://github.com/KawaCoder/GhostRecon /usr/share/$name
		chmod 755 /usr/share/$name/*
  		cd /usr/share/$name;./install.sh
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;./Grecon "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install hash_extender
	if [ ! -d "/usr/share/hash_extender" ]; then
		local name="hash_extender"
		apt_installer libssl-dev
		git clone https://github.com/iagox86/hash_extender /usr/share/$name
		chmod 755 /usr/share/$name/*
		sed -i "s|-Werror -Wno-deprecated||g" /usr/share/$name/Makefile
		cd /usr/share/$name;make
		ln -fs /usr/share/$name/hash_extender /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install redhawk
	if [ ! -d "/usr/share/redhawk" ]; then
		local name="redhawk"
		git clone https://github.com/Tuhinshubhra/RED_HAWK /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;php rhawk.php "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install iis-shortname-scanner
	if [ ! -d "/usr/share/iis-shortname-scanner" ]; then
		local name="iis-shortname-scanner"
		git clone https://github.com/irsdl/IIS-ShortName-Scanner /usr/share/$name
		chmod 755 /usr/share/$name/release/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/release;java -jar iis_shortname_scanner.jar "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install ngrok
	if [ ! -f "/usr/local/bin/ngrok" ]; then
		local name="ngrok"
		wget https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-linux-amd64.tgz -O /tmp/$name.tgz
		tar -xvzf /tmp/$name.tgz -C /usr/local/bin;rm -f /tmp/$name.tgz
		chmod +x /usr/local/bin/ngrok
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install noip2
	if [ ! -f "/usr/local/bin/noip2" ]; then
		local name="noip"
		mkdir -p /usr/share/$name
		wget https://www.noip.com/client/linux/noip-duc-linux.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xzf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;make;make install
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install breacher
	if [ ! -d "/usr/share/breacher" ]; then
		local name="breacher"
		git clone https://github.com/s0md3v/Breacher /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 breacher.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install swftools
	if [ ! -d "/usr/share/swftools" ]; then
		local name="swftools"
  		wget http://mirrors.kernel.org/ubuntu/pool/main/libj/libjpeg-turbo/libjpeg-turbo8_2.1.2-0ubuntu1_amd64.deb -O /tmp/libjpeg-turbo8.deb
  		chmod +x /tmp/libjpeg-turbo8.deb;dpkg -i /tmp/libjpeg-turbo8.deb;rm -r /tmp/libjpeg-turbo8.deb
		wget http://mirrors.kernel.org/ubuntu/pool/main/libj/libjpeg8-empty/libjpeg8_8c-2ubuntu11_amd64.deb -O /tmp/libjpeg8.deb
		chmod +x /tmp/libjpeg8.deb;dpkg -i /tmp/libjpeg8.deb;rm -r /tmp/libjpeg8.deb
  		wget https://archive.debian.org/debian/pool/main/m/mtasc/mtasc_1.14-3_amd64.deb -O /tmp/mtasc.deb
  		chmod +x /tmp/mtasc.deb;dpkg -i /tmp/mtasc.deb;rm -r /tmp/mtasc.deb
		wget https://launchpad.net/ubuntu/+archive/primary/+files/swftools_0.9.2+git20130725-4.1_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -r /tmp/$name.deb
		menu_entry "Web" "Penetration-Testing" "mtasc" "$exec_shell 'mtasc -h'"
		menu_entry "Web" "Penetration-Testing" "swfdump" "$exec_shell 'swfdump -h'"
		menu_entry "Web" "Penetration-Testing" "swfcombine" "$exec_shell 'swfcombine -h'"
		success "Successfully Installed $name"
	fi

 	# install flex-sdk
	if [ ! -d "/opt/flex-sdk" ]; then
		local name="flex-sdk"
  		wget http://download.macromedia.com/pub/flex/sdk/flex_sdk_4.6.zip -O /tmp/$name.zip
  		unzip /tmp/$name.zip -d /opt/$name;rm -f /tmp/$name.zip
		echo "export PATH=\$PATH:/opt/$name/bin" >> ~/.bashrc;source ~/.bashrc
		menu_entry "Web" "Penetration-Testing" "mxmlc" "$exec_shell 'mxmlc -h'"
		success "Successfully Installed $name"
	fi

	# install nosqlmap
	if [ ! -d "/usr/share/nosqlmap" ]; then
		local name="nosqlmap"
		git clone https://github.com/codingo/NoSQLMap /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;python2 nosqlmap.py install
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 nosqlmap.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# ------------------------------------Mobile-Penetration-Testing------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer jd-gui adb apksigner apktool android-tools-adb jadx 

	# install Python3 pip
	mobile_pip="frida-tools objection mitmproxy reflutter androguard apkleaks mvt kiwi androset quark-engine drozer gplaycli"
	pip_installer "Mobile" "Penetration-Testing" "$mobile_pip"

	# install Nodejs NPM
	mobile_npm="rms-runtime-mobile-security apk-mitm igf bagbak applesign"
	npm_installer "Mobile" "Penetration-Testing" "$mobile_npm"

	# install Ruby GEM
	mobile_gem="jwt-cracker"
	gem_installer "Mobile" "Penetration-Testing" "$mobile_gem"

	# install Golang
	mobile_golang="
go install github.com/ndelphit/apkurlgrep@latest;ln -fs ~/go/bin/apkurlgrep /usr/bin/apkurlgrep"
	go_installer "Mobile" "Penetration-Testing" "$mobile_golang"

	# install genymotion
	if [ ! -d "/opt/genymobile/genymotion" ]; then
		local name="genymotion"
		wget https://dl.genymotion.com/releases/genymotion-3.6.0/genymotion-3.6.0-linux_x64.bin -O /tmp/$name.bin
		chmod 755 /tmp/$name.bin;cd /tmp;./$name.bin -y;rm -f /tmp/$name.bin
		success "Successfully Installed $name"
	fi

	# install palera1n
	if [ ! -f "/usr/bin/palera1n" ]; then
		local name="palera1n"
		wget https://github.com/palera1n/palera1n/releases/latest/download/palera1n_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		menu_entry "Mobile" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

    # install sslpindetect
	if [ ! -d "/usr/share/sslpindetect" ]; then
		local name="sslpindetect"
		git clone https://github.com/aancw/SSLPinDetect /usr/share/$name
		chmod 755 /usr/share/$name/*
  		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 sslpindetect.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install ideviceinstaller
	if [ ! -d "/usr/share/ideviceinstaller" ]; then
		local name="ideviceinstaller"
		apt_installer libimobiledevice-dev libplist-dev libzip-dev libtool
		git clone https://github.com/libimobiledevice/ideviceinstaller /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;./autogen.sh;make;make install
		ln -fs /usr/share/$name/ideviceinstaller /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Mobile" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

 	# install ipsw
	if ! command -v ipsw &>/dev/null; then
		local name="ipsw"
		wget https://github.com/blacktop/ipsw/releases/download/v3.1.569/ipsw_3.1.569_linux_x86_64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		menu_entry "Mobile" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install mobsf
	if [ ! -d "/usr/share/mobsf" ]; then
		local name="mobsf"
		git clone https://github.com/MobSF/Mobile-Security-Framework-MobSF /usr/share/$name
		wget https://github.com/wkhtmltopdf/packaging/releases/download/0.12.6.1-2/wkhtmltox_0.12.6.1-2.bullseye_amd64.deb -O /tmp/wkhtmltox.deb
		chmod +x /tmp/wkhtmltox.deb;dpkg -i /tmp/wkhtmltox.deb;rm -f /tmp/wkhtmltox.deb
		chmod 755 /usr/share/$name/*
		pip3 install django --break-system-packages
		cd /usr/share/$name;./setup.sh
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;./run.sh > /dev/null &
sleep 5;firefox --new-tab "http://127.0.0.1:8000" > /dev/null &
EOF
		chmod +x /usr/bin/$name
		menu_entry "Mobile" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# ------------------------------------Cloud-Penetration-Testing-------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer awscli trivy s3scanner gsutil cloudbrute 

	# install Python3 pip
	cloud_pip="sceptre aclpwn cloudshovel powerpwn ggshield pacu whispers kube-hunter roadrecon roadlib gcp_scanner roadtx festin cloudsplaining c7n trailscraper lambdaguard airiam access-undenied-aws n0s1 aws-gate cloudscraper acltoolkit-ad prowler bloodhound aiodnsbrute gorilla-cli knowsmore checkov scoutsuite endgame timberlake punch-q s3-account-search"
	pip_installer "Cloud" "Penetration-Testing" "$cloud_pip"

	# install Nodejs NPM
	cloud_npm="fleetctl"
	npm_installer "Cloud" "Penetration-Testing" "$cloud_npm"

	# install Ruby GEM
	cloud_gem="aws_public_ips aws_security_viz aws_recon"
	gem_installer "Cloud" "Penetration-Testing" "$cloud_gem"

	# install Golang
	cloud_golang="
go install github.com/koenrh/s3enum@latest;ln -fs ~/go/bin/s3enum /usr/bin/s3enum
go install github.com/datadog/stratus-red-team/v2/cmd/stratus@latest;ln -fs ~/go/bin/stratus /usr/bin/stratus
go install github.com/smiegles/mass3@latest;ln -fs ~/go/bin/mass3 /usr/bin/mass3
go install github.com/mlcsec/clovery@latest;ln -fs ~/go/bin/clovery /usr/bin/clovery
go install github.com/magisterquis/s3finder@latest;ln -fs ~/go/bin/s3finder /usr/bin/s3finder
go install github.com/Macmod/goblob@latest;ln -fs ~/go/bin/goblob /usr/bin/goblob
go install github.com/g0ldencybersec/CloudRecon@latest;ln -fs ~/go/bin/CloudRecon /usr/bin/cloudrecon
go install github.com/BishopFox/cloudfox@latest;ln -fs ~/go/bin/cloudfox /usr/bin/cloudfox
go install github.com/projectdiscovery/cloudlist/cmd/cloudlist@latest;ln -fs ~/go/bin/cloudlist /usr/bin/cloudlist
go install github.com/Rolix44/Kubestroyer@latest;ln -fs ~/go/bin/Kubestroyer /usr/bin/Kubestroyer"
	go_installer "Cloud" "Penetration-Testing" "$cloud_golang"

	# install cloudfail
	if [ ! -d "/usr/share/cloudfail" ]; then
		local name="cloudfail"
		git clone https://github.com/m0rtem/CloudFail /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 cloudfail.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Cloud" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install cloudsploit
	if [ ! -d "/usr/share/cloudsploit" ]; then
		local name="cloudsploit"
		git clone https://github.com/aquasecurity/cloudsploit /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;npm install
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;node index.js "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Cloud" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install azurehound
	if [ ! -d "/usr/share/azurehound" ]; then
		local name="azurehound"
		wget https://github.com/SpecterOps/AzureHound/releases/latest/download/azurehound-linux-amd64.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/azurehound /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Cloud" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

  	# install grype
	if [ ! -f "/usr/bin/grype" ]; then
		local name="grype"
		wget https://github.com/anchore/grype/releases/download/v0.89.0/grype_0.89.0_linux_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb
		menu_entry "Cloud" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install cloud_enum
	if [ ! -d "/usr/share/cloud_enum" ]; then
		local name="cloud_enum"
		git clone https://github.com/initstring/cloud_enum /usr/share/$name
		chmod 755 /usr/share/$name/*
  		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 cloud_enum.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Cloud" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install ccat
	if [ ! -d "/usr/share/ccat" ]; then
		local name="ccat"
		git clone https://github.com/RhinoSecurityLabs/ccat /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;python3 setup.py install
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 ccat.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Cloud" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install microburst
	if [ ! -d "/usr/share/microburst" ]; then
		local name="microburst"
		git clone https://github.com/NetSPI/MicroBurst /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;pwsh -c "Import-Module ./MicroBurst.psm1; Get-AzureDomainInfo" "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Cloud" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install cloudmapper
	if [ ! -d "/usr/share/cloudmapper" ]; then
		local name="cloudmapper"
		git clone https://github.com/duo-labs/cloudmapper /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 cloudmapper.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Cloud" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install cloud-service-enum
	if [ ! -d "/usr/share/cloud-service-enum" ]; then
		local name="cloud-service-enum"
		git clone https://github.com/NotSoSecure/cloud-service-enum /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/aws_service_enum/requirements.txt --break-system-packages
		cat > /usr/bin/aws_service_enum << EOF
#!/bin/bash
cd /usr/share/$name/aws_service_enum;python3 aws_enum_services.py "\$@"
EOF
		chmod +x /usr/bin/aws_service_enum
		menu_entry "Cloud" "Penetration-Testing" "aws_service_enum" "$exec_shell 'aws_service_enum -h'"
		pip3 install -r /usr/share/$name/azure_service_enum/requirements.txt --break-system-packages
		cat > /usr/bin/azure_service_enum << EOF
#!/bin/bash
cd /usr/share/$name/azure_service_enum;python3 azure_enum_services.py "\$@"
EOF
		chmod +x /usr/bin/azure_service_enum
		menu_entry "Cloud" "Penetration-Testing" "azure_enum_services" "$exec_shell 'azure_enum_services -h'"
		pip3 install -r /usr/share/$name/gcp_service_enum/requirements.txt --break-system-packages
		cat > /usr/bin/gcp_service_enum << EOF
#!/bin/bash
cd /usr/share/$name/gcp_enum_services;python3 gcp_enum_services.py "\$@"
EOF
		chmod +x /usr/bin/gcp_service_enum
		menu_entry "Cloud" "Penetration-Testing" "gcp_enum_services" "$exec_shell 'gcp_enum_services -h'"
		success "Successfully Installed $name"
	fi

 	# install rclone
	if [ ! -f "/usr/bin/rclone" ]; then
		local name="rclone"
		wget https://downloads.rclone.org/v1.68.2/rclone-v1.68.2-linux-amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install ioxy
	if [ ! -d "/usr/share/ioxy" ]; then
		local name="ioxy"
		git clone https://github.com/NVISOsecurity/IOXY /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;CGO_CFLAGS="-g -O2 -Wno-return-local-addr" go build -ldflags="-s -w" .
		ln -fs /usr/share/$name/ioxy /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Cloud" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install cloudhunter
	if [ ! -d "/usr/share/cloudhunter" ]; then
		local name="cloudhunter"
		git clone https://github.com/belane/CloudHunter /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 cloudhunter.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Cloud" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install gcpbucketbrute
	if [ ! -d "/usr/share/gcpbucketbrute" ]; then
		local name="gcpbucketbrute"
		git clone https://github.com/RhinoSecurityLabs/GCPBucketBrute /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 gcpbucketbrute.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Cloud" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install purplepanda
	if [ ! -d "/usr/share/purplepanda" ]; then
		local name="purplepanda"
		git clone https://github.com/carlospolop/PurplePanda /usr/share/$name
		chmod 755 /usr/share/$name/*
		export PURPLEPANDA_NEO4J_URL="bolt://neo4j@localhost:7687"
		export PURPLEPANDA_PWD="s3cr3tpassword"
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 main.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Cloud" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install k8sgpt
	if [ ! -d "/usr/share/k8sgpt" ]; then
		local name="k8sgpt"
		wget https://github.com/k8sgpt-ai/k8sgpt/releases/latest/download/k8sgpt_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		success "Successfully Installed $name"
	fi

	# install bucketloot
	if [ ! -d "/usr/share/bucketloot" ]; then
		local name="bucketloot"
		mkdir -p /usr/share/$name
		wget https://github.com/redhuntlabs/BucketLoot/releases/latest/download/bucketloot-amd64 -O /usr/share/$name
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/$name /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install cloudquery
	if [ ! -d "/usr/share/cloudquery" ]; then
		local name="cloudquery"
		mkdir -p /usr/share/$name
		wget https://github.com/cloudquery/cloudquery/releases/latest/download/cloudquery_linux_amd64 -O /usr/share/$name/cloudquery
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/cloudquery /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Cloud" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -----------------------------------Network-Penetration-Testing------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer tor obfs4proxy proxychains polipo snmp snmp-mibs-downloader cme amap bettercap dsniff arpwatch python3-pwntools netexec sslstrip sherlock parsero routersploit slowhttptest dnsmasq sshuttle haproxy smb4k pptpd xplico dosbox lldb zmap checksec kerberoast etherape ismtp ismtp privoxy ident-user-enum goldeneye oclgausscrack multiforcer crowbar brutespray isr-evilgrade smtp-user-enum pigz gdb isc-dhcp-server firewalk bing-ip2hosts sipvicious netstress tcptrack tnscmd10g darkstat naabu cyberchef nbtscan sslscan wireguard nasm ropper above libmemcached-tools 

	# install Python3 pip
	network_pip="networkx ropper defaultcreds-cheat-sheet mitmproxy mikrot8over mitm6 pymultitor scapy smbclientng slowloris brute raccoon-scanner baboossh ciphey zeratool impacket aiodnsbrute ssh-mitm ivre angr angrop boofuzz ropgadget pwntools capstone atheris iac-scan-runner"
	pip_installer "Network" "Penetration-Testing" "$network_pip"

	# install Nodejs NPM
	network_npm="http-proxy-to-socks multitor"
	npm_installer "Network" "Penetration-Testing" "$network_npm"

	# install Ruby GEM
	network_gem="seccomp-tools one_gadget pass-station"
	npm_installer "Network" "Penetration-Testing" "$network_gem"

	# install Golang
	network_golang="
go install github.com/s-rah/onionscan@latest;ln -fs ~/go/bin/onionscan /usr/bin/onionscan
go install github.com/Danny-Dasilva/CycleTLS/cycletls@latest;ln -fs ~/go/bin/cycletls /usr/bin/cycletls"
	go_installer "Network" "Penetration-Testing" "$network_golang"

	# install hiddify
	if [ ! -d "/usr/share/hiddify" ]; then
		local name="hiddify"
		wget -q https://github.com/hiddify/hiddify-next/releases/latest/download/Hiddify-Debian-x64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		echo "root ALL=(ALL:ALL) NOPASSWD: /usr/share/hiddify/hiddify" >> /etc/sudoers
		echo "root ALL=(ALL:ALL) NOPASSWD: /usr/share/hiddify/Hiddify-Cli" >> /etc/sudoers
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install snmpbrute
	if [ ! -d "/usr/share/snmpbrute" ]; then
		local name="snmpbrute"
		git clone https://github.com/SECFORCE/SNMP-Brute /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 snmpbrute.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install ivre
	if [ ! -d "/usr/share/ivre" ]; then
		local name="ivre"
		git clone https://github.com/ivre/ivre /usr/share/$name
		chmod 755 /usr/share/$name/*
		python3 /usr/share/$name/setup.py install
		pip3 install -r /usr/share/$name/requirements-all.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/bin;python3 ivre.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install mhddos
	if [ ! -d "/usr/share/mhddos" ]; then
    	local name="mhddos"
    	apt -y install curl wget libcurl4 libssl-dev python3 python3-pip make cmake automake autoconf m4 build-essential git zmap
    	git clone https://github.com/MatrixTM/MHDDoS /usr/share/$name
    	chmod 755 /usr/share/$name/*
    	pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
    	cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 start.py "\$@"
EOF
    	chmod +x /usr/bin/$name
    	apt remove -y python3-urllib3
    	pip3 install --user --upgrade urllib3 charset_normalizer --break-system-packages
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"

    	if [ ! -d "/usr/share/$name/PyRoxy" ]; then
        	git clone https://github.com/MatrixTM/PyRoxy /usr/share/$name/PyRoxy
			chmod 755 /usr/share/$name/PyRoxy/*
        	cd /usr/share/$name/PyRoxy && python3 setup.py install
        	pip3 install --user cloudscraper impacket --break-system-packages
    	fi

    	if [ ! -d "/usr/share/$name/SpoofFinder" ]; then
        	git clone https://github.com/MatrixTM/SpoofFinder /usr/share/$name/SpoofFinder
        	chmod 755 /usr/share/$name/SpoofFinder/*
        	pip3 install -r /usr/share/$name/SpoofFinder/requirements.txt --break-system-packages
    	    pip3 install --user httpx netaddr rich aioconsole git+https://github.com/soxoj/async-search-scraper --break-system-packages
	        cat > /usr/bin/spoofinder << EOF
#!/bin/bash
cd /usr/share/$name/SpoofFinder;python3 spoof_finder.py "\$@"
EOF
        	chmod +x /usr/bin/spoofinder
    	fi
	fi

	# install mr.sip
	if [ ! -d "/usr/share/mr.sip" ]; then
		local name="mr.sip"
		git clone https://github.com/meliht/Mr.SIP /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 mr.sip.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

   	# install changeme
	if [ ! -d "/usr/share/changeme" ]; then
		local name="changeme"
		git clone https://github.com/ztgrace/changeme /usr/share/$name
		chmod 755 /usr/share/$name/*
  		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 changeme.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install multitor
	if [ ! -d "/usr/share/multitor" ]; then
		local name="multitor"
		apt install -y tor torsocks obfs4proxy npm proxychains nodejs dnsutils haproxy privoxy3
		npm install -g multitor http-proxy-to-socks
		wget http://archive.ubuntu.com/ubuntu/pool/universe/p/polipo/polipo_1.1.1-8_amd64.deb -O /tmp/polipo_amd64.deb
		chmod +x /tmp/polipo_amd64.deb;dpkg -i /tmp/polipo_amd64.deb;rm -f /tmp/polipo_amd64.deb
		tee -a /etc/tor/torrc > /dev/null <<'EOF'
UseBridges 1
ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy
Bridge obfs4 42.188.96.115:4000 870F26082914EAC71791341013CC646E81B4B140 cert=0FCqRLXHkFCD9UQ1PfuiIMGcmPVntTehCuWfT1e7sQs12d08HOcu03gLrW3/f7HtHdWRXw iat-mode=0
Bridge obfs4 217.154.17.223:9003 62226AAB4E627E67D1909827DBE0050EADE5B281 cert=ZO+dyJRGDHe9TV0marIF/lmtxnKg4vqzT+U2K29fQl7Y+zX2p+DojhHgYjLGOalGudhheA iat-mode=0
Bridge obfs4 51.83.248.35:25981 D08B4760D128C1A65506577E063D9D26C2A71815 cert=UJWUh+sIDdOKja/byBM2+qP9AFNl86hkGRFJ/lM1GWKP79eCu3PT4WTXI2gdXYULbQ0EMg iat-mode=0
Bridge obfs4 49.13.131.4:52272 34EC2B21400195274E390E9EA564439C9DBB4E36 cert=g6Raa9uydXdmtQ545qtRpw2PoTwRrHN7y9Wv83uCjaLko3JGSLhnHeB08JDqHZFSALLTCw iat-mode=0
EOF
		git clone https://github.com/trimstray/multitor /usr/share/$name
		chmod +x /usr/share/$name/*
		cd /usr/share/$name && sudo ./setup.sh install
		chmod 700 /var/lib/$name
		chmod +x /usr/local/bin/$name
		chown debian-tor:debian-tor /var/lib/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

   	# install passhunt
	if [ ! -d "/usr/share/passhunt" ]; then
		local name="passhunt"
		git clone https://github.com/Viralmaniar/Passhunt /usr/share/$name
		chmod 755 /usr/share/$name/*
  		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 passhunt.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install sippts
	if [ ! -d "/usr/share/sippts" ]; then
		local name="sippts"
		git clone https://github.com/Pepelux/sippts /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cd /usr/share/$name;python3 setup.py install
		menu_entry "Network" "Penetration-Testing" "rtcpbleed" "$exec_shell 'rtcpbleed -h'"
		menu_entry "Network" "Penetration-Testing" "rtpbleed" "$exec_shell 'rtpbleed -h'"
		menu_entry "Network" "Penetration-Testing" "rtpbleedflood" "$exec_shell 'rtpbleedflood -h'"
		menu_entry "Network" "Penetration-Testing" "rtpbleedinject" "$exec_shell 'rtpbleedinject -h'"
		menu_entry "Network" "Penetration-Testing" "sipdigestcrack" "$exec_shell 'sipdigestcrack -h'"
		menu_entry "Network" "Penetration-Testing" "sipdigestleak" "$exec_shell 'sipdigestleak -h'"
		menu_entry "Network" "Penetration-Testing" "sipenumerate" "$exec_shell 'sipenumerate -h'"
		menu_entry "Network" "Penetration-Testing" "sipexten" "$exec_shell 'sipexten -h'"
		menu_entry "Network" "Penetration-Testing" "sipflood" "$exec_shell 'sipflood -h'"
		menu_entry "Network" "Penetration-Testing" "sipfuzzer" "$exec_shell 'sipfuzzer -h'"
		menu_entry "Network" "Penetration-Testing" "sipinvite" "$exec_shell 'sipinvite -h'"
		menu_entry "Network" "Penetration-Testing" "sippcapdump" "$exec_shell 'sippcapdump -h'"
		menu_entry "Network" "Penetration-Testing" "sipping" "$exec_shell 'sipping -h'"
		menu_entry "Network" "Penetration-Testing" "siprcrack" "$exec_shell 'siprcrack -h'"
		menu_entry "Network" "Penetration-Testing" "sipscan" "$exec_shell 'sipscan -h'"
		menu_entry "Network" "Penetration-Testing" "sipsend" "$exec_shell 'sipsend -h'"
		menu_entry "Network" "Penetration-Testing" "sipsniff" "$exec_shell 'sipsniff -h'"
		menu_entry "Network" "Penetration-Testing" "siptshark" "$exec_shell 'siptshark -h'"
		menu_entry "Network" "Penetration-Testing" "wssend" "$exec_shell 'wssend -h'"
		success "Successfully Installed $name"
	fi

	# install routerscan
	if [ ! -d "/usr/share/routerscan" ]; then
		local name="routerscan"
		mkdir -p /usr/share/$name
		wget http://msk1.stascorp.com/routerscan/prerelease.7z -O /usr/share/$name/prerelease.7z
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;7z x prerelease.7z;rm -f prerelease.7z
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;wine RouterScan.exe "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install pcredz
	if [ ! -d "/usr/share/pcredz" ]; then
		local name="pcredz"
		mkdir -p /usr/share/$name
		git clone https://github.com/lgandx/PCredz /usr/share/$name
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/Pcredz /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

 	# install doser.go
	if [ ! -d "/usr/share/doser.go" ]; then
		local name="doser.go"
		mkdir -p /usr/share/$name
		git clone https://github.com/Quitten/doser.go -O /usr/share/$name
		chmod 755 /usr/share/$name/*
  		cd /usr/share/$name;go build doser.go
		ln -fs /usr/share/$name/doser /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install pret
	if [ ! -d "/usr/share/pret" ]; then
		local name="pret"
		git clone https://github.com/RUB-NDS/PRET /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 pret.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install geneva
	if [ ! -d "/usr/share/geneva" ]; then
		local name="geneva"
		git clone https://github.com/Kkevsterrr/geneva /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 engine.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install kraken
	if [ ! -d "/usr/share/kraken" ]; then
		local name="kraken"
		git clone https://github.com/jasonxtn/Kraken /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 kraken.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install pwndbg
	if [ ! -f "/usr/bin/pwndbg" ]; then
		local name="pwndbg"
		wget https://github.com/pwndbg/pwndbg/releases/download/2024.08.29/pwndbg_2024.08.29_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install sniffnet
	if [ ! -f "/usr/bin/sniffnet" ]; then
		local name="sniffnet"
		wget https://github.com/GyulyVGC/sniffnet/releases/download/v1.3.2/Sniffnet_LinuxDEB_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install ipscan
	if [ ! -f "/usr/bin/ipscan" ]; then
		local name="ipscan"
		wget -q https://github.com/angryip/ipscan/releases/latest/download/ipscan_3.9.1_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install fetch
	if [ ! -d "/usr/share/fetch" ]; then
		local name="fetch"
		git clone https://github.com/stamparm/fetch-some-proxies /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 fetch.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install sietpy3
	if [ ! -d "/usr/share/sietpy3" ]; then
		local name="sietpy3"
		git clone https://github.com/Sab0tag3d/SIETpy3 /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 siet.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install memcrashed
	if [ ! -d "/usr/share/memcrashed" ]; then
		local name="memcrashed"
		git clone https://github.com/649/Memcrashed-DDoS-Exploit /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 Memcrashed.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install libc-database
	if [ ! -d "/usr/share/libc-database" ]; then
		local name="libc-database"
		git clone https://github.com/niklasb/libc-database /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;ls "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install spoofdpi
	if [ ! -d "/usr/share/spoofdpi" ]; then
		local name="spoofdpi"
		mkdir -p /usr/share/$name
		wget https://github.com/xvzc/SpoofDPI/releases/latest/download/spoof-dpi-linux-amd64.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/spoof-dpi /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install pretender
	if [ ! -d "/usr/share/pretender" ]; then
		local name="pretender"
		mkdir -p /usr/share/$name
		wget https://github.com/RedTeamPentesting/pretender/releases/download/v1.3.2/pretender_Linux_x86_64.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/pretender /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Network" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -----------------------------------Wireless-Penetration-Testing------------------------------------ #${RESET}"

	# install Repository Tools
	apt_installer airgeddon crackle kalibrate-rtl eaphammer rtlsdr-scanner wifiphisher airgraph-ng multimon-ng gr-gsm ridenum airspy gqrx-sdr btscanner bluesnarfer ubertooth blueranger wifipumpkin3 spooftooph pskracker 

	# install Python3 pip
	wireless_pip="btlejack scapy wpspin"
	pip_installer "Wireless" "Penetration-Testing" "$wireless_pip"

	# install Nodejs NPM
	wireless_npm="btlejuice"
	npm_installer "Wireless" "Penetration-Testing" "$wireless_npm"

	# install Ruby GEM
	# wireless_gem=""
	gem_installer "Wireless" "Penetration-Testing" "$wireless_gem"

	# install Golang
	# wireless_golang=""
	go_installer "Wireless" "Penetration-Testing" "$wireless_golang"

	# install gtscan
	if [ ! -d "/usr/share/gtscan" ]; then
		local name="gtscan"
		git clone https://github.com/SigPloiter/GTScan /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 GTScan.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Wireless" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install hlr-lookups
	if [ ! -d "/usr/share/hlr-lookups" ]; then
		local name="hlr-lookups"
		git clone https://github.com/SigPloiter/HLR-Lookups /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 hlr-lookups.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Wireless" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install geowifi
	if [ ! -d "/usr/share/geowifi" ]; then
		local name="geowifi"
		git clone https://github.com/GONZOsint/geowifi /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 geowifi.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Wireless" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install doltest
	if [ ! -d "/usr/share/doltest" ]; then
		local name="doltest"
		apt install -y build-essential cmake libfftw3-dev libmbedtls-dev libboost-program-options-dev libconfig++-dev libsctp-dev
		git clone https://github.com/SysSec-KAIST/DoLTEst /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;mkdir build && cd build;cmake ..;make -j4
		ln -fs /usr/share/$name/build/srsepc/src/srsepc /usr/bin/srsepc
		ln -fs /usr/share/$name/build/srsepc/src/srsenb /usr/bin/srsenb
		chmod +x /usr/bin/srsepc;chmod +x /usr/bin/srsenb
		menu_entry "Wireless" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# --------------------------------------IoT-Penetration-Testing-------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer arduino gnuradio blue-hydra e2tools mtools

	# install Python3 pip
	iot_pip="scapy uefi_firmware unblob ubi_reader"
	pip_installer "IoT" "Penetration-Testing" "$iot_pip"

	# install Nodejs NPM
	# iot_npm=""
	npm_installer "IoT" "Penetration-Testing" "$iot_npm"

	# install Ruby GEM
	# iot_gem=""
	gem_installer "IoT" "Penetration-Testing" "$iot_gem"

	# install Golang
	iot_golang="
go install github.com/cruise-automation/fwanalyzer@latest;ln -fs ~/go/bin/fwanalyzer /usr/bin/fwanalyzer"
	go_installer "IoT" "Penetration-Testing" "$iot_golang"

	# install firmwalker
	if [ ! -d "/usr/share/firmwalker" ]; then
		local name="firmwalker"
		git clone https://github.com/craigz28/firmwalker /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;./firmwalker.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "IoT" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install ubidump
	if [ ! -d "/usr/share/ubidump" ]; then
		local name="ubidump"
		git clone https://github.com/nlitsme/ubidump /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cd /usr/share/$name;python3 setup.py install
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 ubidump.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "IoT" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install ubi reader
	if [ ! -d "/usr/share/ubi_reader" ]; then
		local name="ubi_reader"
		git clone https://github.com/onekey-sec/ubi_reader /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install --user ubi_reader --break-system-packages
		menu_entry "IoT" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install bytesweep
	if [ ! -d "/usr/share/bytesweep" ]; then
		local name="bytesweep"
		git clone https://gitlab.com/bytesweep/bytesweep /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages && pip3 install . --break-system-packages
		menu_entry "IoT" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install firmware-analysis-toolkit
	if [ ! -d "/usr/share/firmware-analysis-toolkit" ]; then
		local name="firmware-analysis-toolkit"
		git clone https://github.com/attify/firmware-analysis-toolkit /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;./setup.sh
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 fat.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "IoT" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

  	# install icspector
	if [ ! -d "/usr/share/icspector" ]; then
		local name="icspector"
		git clone https://github.com/microsoft/ics-forensics-tools /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages 2>/dev/null || true
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/src;python3 driver.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "IoT" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install genzai
	if [ ! -d "/usr/share/genzai" ]; then
		local name="genzai"
		mkdir -p /usr/share/$name
		wget https://github.com/umair9747/Genzai/releases/download/1.0/genzai_linux_amd64 -O /usr/share/$name/$name
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/$name /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "IoT" "Penetration-Testing" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	exit
}

# red team tools
red_team()
{
	echo -e "${YELLOW}# --------------------------------------Reconnaissance-Red-Team-------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer theharvester metagoofil amass osrframework gitleaks trufflehog maryam ismtp ident-user-enum eyewitness googler inspy smtp-user-enum goofile bing-ip2hosts webhttrack tnscmd10g getallurls feroxbuster subjack whatweb assetfinder instaloader ligolo-ng 

	# install Python3 pip
	reconnaissance_pip="censys ggshield bbot raccoon-scanner mailspoof h8mail twint thorndyke gitfive shodan postmaniac socialscan huntsman chiasmodon"
	pip_installer "Reconnaissance" "Red-Team" "$reconnaissance_pip"

	# install Nodejs NPM
	reconnaissance_npm="igf nodesub multitor"
	npm_installer "Reconnaissance" "Red-Team" "$reconnaissance_npm"

	# install Ruby GEM
	# reconnaissance_gem=""
	gem_installer "Reconnaissance" "Red-Team" "$reconnaissance_gem"

	# install Golang
	reconnaissance_golang="
go install github.com/x1sec/commit-stream@latest;ln -fs ~/go/bin/commit-stream /usr/bin/commit-stream
go install github.com/eth0izzle/shhgit@latest;ln -fs ~/go/bin/shhgit /usr/bin/shhgit
go install github.com/harleo/asnip@latest;ln -fs ~/go/bin/asnip /usr/bin/asnip
go install github.com/projectdiscovery/vulnx/v2/cmd/vulnx@latest;ln -fs ~/go/bin/vulnx /usr/bin/vulnx
go install github.com/hakluke/haktrails@latest;ln -fs ~/go/bin/haktrails /usr/bin/haktrails
go install github.com/lanrat/certgraph@latest;ln -fs ~/go/bin/certgraph /usr/bin/certgraph
go install github.com/aydinnyunus/PackageSpy@latest;ln -fs ~/go/bin/packagespy /usr/bin/packagespy"
	go_installer "Reconnaissance" "Red-Team" "$reconnaissance_golang"

	# install trape
	if [ ! -d "/usr/share/trape" ]; then
		local name="trape"
		git clone https://github.com/jofpin/trape /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 trape.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Reconnaissance" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install dracnmap
	if [ ! -d "/usr/share/dracnmap" ]; then
		local name="dracnmap"
		git clone https://github.com/Screetsec/Dracnmap /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;./Dracnmap.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Reconnaissance" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install cloakquest3r
	if [ ! -d "/usr/share/cloakquest3r" ]; then
		local name="cloakquest3r"
		git clone https://github.com/spyboy-productions/CloakQuest3r /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 cloakquest3r.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Reconnaissance" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install linkedin2username
	if [ ! -d "/usr/share/linkedin2username" ]; then
		local name="linkedin2username"
		git clone https://github.com/initstring/linkedin2username /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 linkedin2username.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Reconnaissance" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install thetimemachine
	if [ ! -d "/usr/share/thetimemachine" ]; then
		local name="thetimemachine"
		git clone https://github.com/anmolksachan/TheTimeMachine /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 thetimemachine.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Reconnaissance" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -----------------------------------Resource-Development-Red-Team----------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer sharpshooter 

	# install Python3 pip
	# resource_development_pip=""
	pip_installer "Resource-Development" "Red-Team" "$resource_development_pip"

	# install Nodejs NPM
	# resource_development_npm=""
	npm_installer "Resource-Development" "Red-Team" "$resource_development_npm"

	# install Ruby GEM
	# resource_development_gem=""
	gem_installer "Resource-Development" "Red-Team" "$resource_development_gem"

	# install Golang
	# resource_development_golang=""
	go_installer "Resource-Development" "Red-Team" "$resource_development_golang"

	# install offensivenim
	if [ ! -d "/usr/share/offensivenim" ]; then
		local name="offensivenim"
		git clone https://github.com/byt3bl33d3r/OffensiveNim /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/src;ls "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Resource-Development" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install goredops
	if [ ! -d "/usr/share/goredops" ]; then
		local name="goredops"
		git clone https://github.com/EvilBytecode/GoRedOps /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;ls "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Resource-Development" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install offensivedlr
	if [ ! -d "/usr/share/offensivedlr" ]; then
		local name="offensivedlr"
		git clone https://github.com/byt3bl33d3r/OffensiveDLR /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;pwsh -c \"dir\" "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Resource-Development" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# --------------------------------------Initial-Access-Red-Team-------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer qrencode multiforcer crowbar brutespray arduino isr-evilgrade wifiphisher airgraph-ng 

	# install Python3 pip
	initial_access_pip="rarce baboossh dnstwist pasteme-cli"
	pip_installer "Initial-Access" "Red-Team" "$initial_access_pip"

	# install Nodejs NPM
	# initial_access_npm=""
	npm_installer "Initial-Access" "Red-Team" "$initial_access_npm"

	# install Ruby GEM
	# initial_access_gem=""
	gem_installer "Initial-Access" "Red-Team" "$initial_access_gem"

	# install Golang
	initial_access_golang="
go install github.com/Tylous/ZipExec@latest;ln -fs ~/go/bin/ZipExec /usr/bin/ZipExec
go install github.com/HuntDownProject/HEDnsExtractor/cmd/hednsextractor@latest;ln -fs ~/go/bin/hednsextractor /usr/bin/hednsextractor"
	go_installer "Initial-Access" "Red-Team" "$initial_access_golang"

	# install evilginx
	if [ ! -d "/usr/share/evilginx" ]; then
		local name="evilginx"
		mkdir /usr/share/$name
		wget https://github.com/kgretzky/evilginx2/releases/latest/download/evilginx-v3.3.0-linux-64bit.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;./install.sh
		ln -fs /usr/share/$name/evilginx /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install socialfish
	if [ ! -d "/usr/share/socialfish" ]; then
		local name="socialfish"
		git clone https://github.com/UndeadSec/SocialFish /usr/share/$name
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 SocialFish.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install zphisher
	if [ ! -d "/usr/share/zphisher" ]; then
		local name="zphisher"
		git clone https://github.com/htr-tech/zphisher /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;bash zphisher.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install executepefrompngvialnk
	if [ ! -d "/usr/share/executepefrompngvialnk" ]; then
		local name="executepefrompngvialnk"
		git clone https://github.com/Maldev-Academy/ExecutePeFromPngViaLNK /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 InsertPeIntoPng.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install embedinhtml
	if [ ! -d "/usr/share/embedinhtml" ]; then
		local name="embedinhtml"
		git clone https://github.com/Arno0x/EmbedInHTML /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 embedInHTML.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install badpdf
	if [ ! -d "/usr/share/badpdf" ]; then
		local name="badpdf"
		git clone https://github.com/deepzec/Bad-Pdf /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 badpdf.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install pdfdropper
	if [ ! -d "/usr/share/pdfdropper" ]; then
		local name="pdfdropper"
		git clone https://github.com/0x6rss/pdfdropper /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 main.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install blackeye
	if [ ! -d "/usr/share/blackeye" ]; then
		local name="blackeye"
		git clone https://github.com/EricksonAtHome/blackeye /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;./blackeye.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install pdfbuilder
	if [ ! -d "/usr/share/pdfbuilder" ]; then
		local name="pdfbuilder"
		mkdir -p /usr/share/$name
		wget https://github.com/K3rnel-Dev/pdf-exploit/releases/download/Compilated/PDF-BUILDER.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;mono PDF-BUILDER.exe "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install credsniper
	if [ ! -d "/usr/share/credsniper" ]; then
		local name="credsniper"
		git clone https://github.com/ustayready/CredSniper /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;./install.sh
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 credsniper.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install evilurl
	if [ ! -d "/usr/share/evilurl" ]; then
		local name="evilurl"
		git clone https://github.com/UndeadSec/EvilURL /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 evilurl.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install debinject
	if [ ! -d "/usr/share/debinject" ]; then
		local name="debinject"
		git clone https://github.com/UndeadSec/Debinject /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 debinject.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install brutal
	if [ ! -d "/usr/share/brutal" ]; then
		local name="brutal"
		git clone https://github.com/Screetsec/Brutal /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;./Brutal.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install demiguise
	if [ ! -d "/usr/share/demiguise" ]; then
		local name="demiguise"
		git clone https://github.com/nccgroup/demiguise /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 demiguise.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install dr0p1t
	if [ ! -d "/usr/share/dr0p1t" ]; then
		local name="dr0p1t"
		git clone https://github.com/D4Vinci/Dr0p1t-Framework /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;./install.sh
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 Dr0p1t.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install evilpdf
	if [ ! -d "/usr/share/evilpdf" ]; then
		local name="evilpdf"
		git clone https://github.com/superzerosec/evilpdf /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip2 install -r /usr/share/$name/requirements.txt
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 evilpdf.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install gophish
	if [ ! -d "/usr/share/gophish" ]; then
		local name="gophish"
		wget https://github.com/gophish/gophish/releases/latest/download/gophish-v0.12.1-linux-64bit.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;./gophish "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Initial-Access" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -----------------------------------------Execution-Red-Team---------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer shellnoob

	# install Python3 pip
	execution_pip="donut-shellcode xortool pwncat"
	pip_installer "Execution" "Red-Team" "$execution_pip"

	# install Nodejs NPM
	# execution_npm=""
	npm_installer "Execution" "Red-Team" "$execution_npm"

	# install Ruby GEM
	# execution_gem=""
	gem_installer "Execution" "Red-Team" "$execution_gem"

	# install Golang
	# execution_golang=""
	go_installer "Execution" "Red-Team" "$execution_golang"

	# install venom
	if [ ! -d "/usr/share/venom" ]; then
		local name="venom"
		git clone https://github.com/r00t-3xp10it/venom /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;./venom.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Execution" "Red-Team" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install powerlessshell
	if [ ! -d "/usr/share/powerlessshell" ]; then
		local name="powerlessshell"
		git clone https://github.com/Mr-Un1k0d3r/PowerLessShell /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 PowerLessShell.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Execution" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install sharpshooter
	if [ ! -d "/usr/share/sharpshooter" ]; then
		local name="sharpshooter"
		git clone https://github.com/mdsecactivebreach/SharpShooter /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip2 install -r /usr/share/$name/requirements.txt
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 SharpShooter.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Execution" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install donut
	if [ ! -d "/usr/share/donut" ]; then
		local name="donut"
		mkdir -p /usr/share/$name
		wget https://github.com/TheWover/donut/releases/latest/download/donut_v1.0.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/donut /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Execution" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# ----------------------------------------Persistence-Red-Team--------------------------------------- #${RESET}"

	# install Repository Tools
	# apt_installer 

	# install Python3 pip
	persistence_pip="hiphp"
	pip_installer "Persistence" "Red-Team" "$persistence_pip"

	# install Nodejs NPM
	# persistence_npm=""
	npm_installer "Persistence" "Red-Team" "$persistence_npm"

	# install Ruby GEM
	# persistence_gem=""
	gem_installer "Persistence" "Red-Team" "$persistence_gem"

	# install Golang
	# persistence_golang=""
	go_installer "Persistence" "Red-Team" "$persistence_golang"

	# install vegile
	if [ ! -d "/usr/share/vegile" ]; then
		local name="vegile"
		git clone https://github.com/Screetsec/Vegile /usr/share/$name
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/Vegile /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Persistence" "Red-Team" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install smmbackdoorng
	if [ ! -d "/usr/share/smmbackdoorng" ]; then
		local name="smmbackdoorng"
		git clone https://github.com/Cr4sh/SmmBackdoorNg /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 smm_backdoor.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Persistence" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install medusa
	if [ ! -d "/usr/share/medusa" ]; then
		local name="medusa"
		git clone https://github.com/ldpreload/Medusa /usr/share/$name
		chmod 755 /usr/share/$name/*
		mkdir -p /usr/share/$name/build;mkdir -p /usr/share/$name/bin
		cd /usr/share/$name;make
		ln -fs /usr/share/$name/rkload /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Persistence" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -----------------------------------Privilege-Escalation-Red-Team----------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer linux-exploit-suggester peass oscanner 

	# install Python3 pip
	privilege_escalation_pip="cve-bin-tool"
	pip_installer "Privilege-Escalation" "Red-Team" "$privilege_escalation_pip"

	# install Nodejs NPM
	# privilege_escalation_npm=""
	npm_installer "Privilege-Escalation" "Red-Team" "$privilege_escalation_npm"

	# install Ruby GEM
	# privilege_escalation_gem=""
	gem_installer "Privilege-Escalation" "Red-Team" "$privilege_escalation_gem"

	# install Golang
	# privilege_escalation_golang=""
	go_installer "Privilege-Escalation" "Red-Team" "$privilege_escalation_golang"

	# install mimipenguin
	if [ ! -d "/usr/share/mimipenguin" ]; then
		local name="mimipenguin"
		git clone https://github.com/huntergregal/mimipenguin /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 mimipenguin.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Privilege-Escalation" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install godpotato
	if [ ! -d "/usr/share/godpotato" ]; then
		local name="godpotato"
		mkdir -p /usr/share/$name
		wget https://github.com/BeichenDream/GodPotato/releases/latest/download/GodPotato-NET4.exe -O /usr/share/$name/GodPotato-NET4.exe
		wget https://github.com/BeichenDream/GodPotato/releases/latest/download/GodPotato-NET35.exe -O /usr/share/$name/GodPotato-NET35.exe
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;ls "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Privilege-Escalation" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install smc
	if [ ! -d "/usr/share/smc" ]; then
		local name="smc"
		mkdir -p /usr/share/$name
		wget https://meltdown.ovh -O /usr/share/$name/spectre-meltdown-checker.sh
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;bash spectre-meltdown-checker.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Privilege-Escalation" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install linWinPwn
	if [ ! -d "/usr/share/linWinPwn" ]; then
		local name="linWinPwn"
		git clone https://github.com/lefayjey/linWinPwn /usr/share/$name
		chmod 755 /usr/share/$name/*
  		cd /usr/share/$name;./install.sh
		menu_entry "Privilege-Escalation" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install deadpotato
	if [ ! -d "/usr/share/deadpotato" ]; then
		local name="deadpotato"
		mkdir -p /usr/share/$name
		wget https://github.com/lypd0/DeadPotato/releases/download/1.1/DeadPotato-NET4.exe -O /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;mono DeadPotato-NET4.exe "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Privilege-Escalation" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -------------------------------------Defense-Evasion-Red-Team-------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer shellter unicorn veil veil-catapult veil-evasion osslsigncode upx-ucl 

	# install Python3 pip
	defense_evasion_pip="auto-py-to-exe certipy sysplant pinject"
	pip_installer "Defense-Evasion" "Red-Team" "$defense_evasion_pip"

	# install Nodejs NPM
	defense_evasion_npm="uglify-js javascript-obfuscator serialize-javascript serialize-to-js jsdom"
	npm_installer "Defense-Evasion" "Red-Team" "$defense_evasion_npm"

	# install Ruby GEM
	# defense_evasion_gem=""
	gem_installer "Defense-Evasion" "Red-Team" "$defense_evasion_gem"

	# install Golang
	# defense_evasion_golang=""
	go_installer "Defense-Evasion" "Red-Team" "$defense_evasion_golang"

	# install aswcrypter
	if [ ! -d "/usr/share/aswcrypter" ]; then
		local name="aswcrypter"
		git clone https://github.com/AbedAlqaderSwedan1/ASWCrypter /usr/share/$name
		chmod 755 /usr/share/$name/*
		bash /usr/share/$name/setup.sh
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;bash ASWCrypter.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install unicorn
	if [ ! -d "/usr/share/unicorn" ]; then
		local name="unicorn"
		git clone https://github.com/trustedsec/unicorn /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 unicorn.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install edr_blocker
	if [ ! -d "/usr/share/edr_blocker" ]; then
		local name="edr_blocker"
		git clone https://github.com/TierZeroSecurity/edr_blocker /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 edr_blocker.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install syswhispers3
	if [ ! -d "/usr/share/syswhispers3" ]; then
		local name="syswhispers3"
		git clone https://github.com/klezVirus/SysWhispers3 /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 syswhispers.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install bin2shellcode
	if [ ! -d "/usr/share/bin2shellcode" ]; then
		local name="bin2shellcode"
		git clone https://github.com/fanbyprinciple/bin2shellcode /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 bin2sc.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install edrsilencer
	if [ ! -d "/usr/share/edrsilencer" ]; then
		local name="edrsilencer"
		mkdir -p /usr/share/$name
		wget https://github.com/netero1010/EDRSilencer/releases/latest/download/EDRSilencer.exe -O /usr/share/$name/$name.exe
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;wine $name.exe "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install scarecrow
	if [ ! -d "/usr/share/scarecrow" ]; then
		local name="scarecrow"
		mkdir -p /usr/share/$name
		wget https://github.com/optiv/ScareCrow/releases/download/v5.1/ScareCrow_5.1_linux_amd64 -O /usr/share/$name
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/scarecrow /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install syswhispers
	if [ ! -d "/usr/share/syswhispers" ]; then
		local name="syswhispers"
		git clone https://github.com/jthuraisamy/SysWhispers /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 syswhispers.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install invoke-dosfuscation
	if [ ! -d "/usr/share/invoke-dosfuscation" ]; then
		local name="invoke-dosfuscation"
		git clone https://github.com/danielbohannon/Invoke-DOSfuscation /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;pwsh -c "Import-Module ./Invoke-DOSfuscation.psd1; Invoke-DOSfuscation" "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install obfuscatecactustorch
	if [ ! -d "/usr/share/obfuscatecactustorch" ]; then
		local name="obfuscatecactustorch"
		git clone https://github.com/Arno0x/ObfuscateCactusTorch /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 obfuscateCactusTorch.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install phantom-evasion
	if [ ! -d "/usr/share/phantom-evasion" ]; then
		local name="phantom-evasion"
		git clone https://github.com/oddcod3/Phantom-Evasion /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 phantom-evasion.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install spookflare
	if [ ! -d "/usr/share/spookflare" ]; then
		local name="spookflare"
		git clone https://github.com/hlldz/SpookFlare /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip2 install -r /usr/share/$name/requirements.txt
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 spookflare.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install pazuzu
	if [ ! -d "/usr/share/pazuzu" ]; then
		local name="pazuzu"
		git clone https://github.com/BorjaMerino/Pazuzu /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 pazuzu.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install invoke-obfuscation
	if [ ! -d "/usr/share/invoke-obfuscation" ]; then
		local name="invoke-obfuscation"
		git clone https://github.com/danielbohannon/Invoke-Obfuscation /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;pwsh -c "Import-Module ./Invoke-Obfuscation.psd1; Invoke-Obfuscation" "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install invoke-cradlecrafter
	if [ ! -d "/usr/share/invoke-cradlecrafter" ]; then
		local name="invoke-cradlecrafter"
		git clone https://github.com/danielbohannon/Invoke-CradleCrafter /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;pwsh -c "Import-Module ./Invoke-CradleCrafter.psd1; Invoke-CradleCrafter" "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Defense-Evasion" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# ------------------------------------Credential-Access-Red-Team------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer pdfcrack fcrackzip rarcrack 

	# install Python3 pip
	credential_access_pip="adidnsdump detect-secrets impacket cloudscraper knowsmore ssh-mitm donpapi lsassy dploot"
	pip_installer "Credential-Access" "Red-Team" "$credential_access_pip"

	# install Nodejs NPM
	# credential_access_npm=""
	npm_installer "Credential-Access" "Red-Team" "$credential_access_npm"

	# install Ruby GEM
	# credential_access_gem=""
	gem_installer "Credential-Access" "Red-Team" "$credential_access_gem"

	# install Golang
	credential_access_golang="
go install github.com/ropnop/kerbrute@latest;ln -fs ~/go/bin/kerbrute /usr/bin/kerbrute"
	go_installer "Credential-Access" "Red-Team" "$credential_access_golang"

	# install kerberoast
	if [ ! -d "/usr/share/kerberoast" ]; then
		local name="kerberoast"
		git clone https://github.com/nidem/kerberoast /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 kerberoast.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Credential-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install hack-browser-data
	if [ ! -d "/usr/share/hack-browser-data" ]; then
		local name="hack-browser-data"
		mkdir -p /usr/share/$name
		wget https://github.com/moonD4rk/HackBrowserData/releases/latest/download/hack-browser-data-linux-64bit.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
  		chmod 755 /usr/share/$name/*
  		ln -fs /usr/share/$name/hack-browser-data /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Credential-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install ntlmRelaytoews
	if [ ! -d "/usr/share/ntlmRelaytoews" ]; then
		local name="ntlmRelaytoews"
		git clone https://github.com/Arno0x/NtlmRelayToEWS /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 ntlmRelayToEWS.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Credential-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install dfscoerce
	if [ ! -d "/usr/share/dfscoerce" ]; then
		local name="dfscoerce"
		git clone https://github.com/Wh04m1001/DFSCoerce /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 dfscoerce.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Credential-Access" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install netripper
	if [ ! -d "/usr/share/metasploit-framework/modules/post/windows/gather/netripper" ]; then
		local name="netripper"
		mkdir -p /usr/share/metasploit-framework/modules/post/windows/gather/$name
		wget https://github.com/NytroRST/NetRipper/blob/master/Metasploit/netripper.rb -O /usr/share/metasploit-framework/modules/post/windows/gather/$name/netripper.rb
		wget https://github.com/NytroRST/NetRipper/blob/master/x64/DLL.x64.dll -O /usr/share/metasploit-framework/modules/post/windows/gather/$name/DLL.x64.dll
		wget https://github.com/NytroRST/NetRipper/blob/master/x86/DLL.x86.dll -O /usr/share/metasploit-framework/modules/post/windows/gather/$name/DLL.x86.dll
		wget https://github.com/NytroRST/NetRipper/blob/master/x64/NetRipper.x64.exe -O /usr/share/metasploit-framework/modules/post/windows/gather/$name/NetRipper.x64.exe
		wget https://github.com/NytroRST/NetRipper/blob/master/x86/NetRipper.x86.exe -O /usr/share/metasploit-framework/modules/post/windows/gather/$name/NetRipper.x86.exe
		chmod 755 /usr/share/metasploit-framework/modules/post/windows/gather/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/metasploit-framework/modules/post/windows/gather/$name;wine NetRipper.x64.exe "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Credential-Access" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -----------------------------------------Discovery-Red-Team---------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer bloodhound 

	# install Python3 pip
	discovery_pip="networkx bloodhound acltoolkit-ad"
	pip_installer "Discovery" "Red-Team" "$discovery_pip"

	# install Nodejs NPM
	# discovery_npm=""
	npm_installer "Discovery" "Red-Team" "$discovery_npm"

	# install Ruby GEM
	# discovery_gem=""
	gem_installer "Discovery" "Red-Team" "$discovery_gem"

	# install Golang
	# discovery_golang=""
	go_installer "Discovery" "Red-Team" "$discovery_golang"

	# install adexplorer
	if [ ! -d "/usr/share/adexplorer" ]; then
		local name="adexplorer"
		mkdir -p /usr/share/adexplorer
		wget https://download.sysinternals.com/files/AdExplorer.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;wine ADExplorer.exe "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Discovery" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install pwnlook
	if [ ! -d "/usr/share/pwnlook" ]; then
		local name="pwnlook"
		mkdir -p /usr/share/$name
		wget https://github.com/amjcyber/pwnlook/releases/download/pwnlook/pwnlook.exe -O /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;wine $name.exe "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Discovery" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -------------------------------------Lateral-Movement-Red-Team------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer pptpd kerberoast isr-evilgrade evil-winrm 

	# install Python3 pip
	lateral_movement_pip="coercer krbjack pivotnacci"
	pip_installer "Lateral-Movement" "Red-Team" "$lateral_movement_pip"

	# install Nodejs NPM
	# lateral_movement_npm=""
	npm_installer "Lateral-Movement" "Red-Team" "$lateral_movement_npm"

	# install Ruby GEM
	# lateral_movement_gem=""
	gem_installer "Lateral-Movement" "Red-Team" "$lateral_movement_gem"

	# install Golang
	# lateral_movement_golang=""
	go_installer "Lateral-Movement" "Red-Team" "$lateral_movement_golang"

	# install scshell
	if [ ! -d "/usr/share/scshell" ]; then
		local name="scshell"
		git clone https://github.com/Mr-Un1k0d3r/SCShell /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;wine SCShell.exe "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Lateral-Movement" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install amnesiac
	if [ ! -d "/usr/share/amnesiac" ]; then
		local name="amnesiac"
		git clone https://github.com/Leo4j/Amnesiac /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;pwsh -c "Import-Module ./Amnesiac.ps1; Amnesiac" "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Lateral-Movement" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# ----------------------------------------Collection-Red-Team---------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer tigervnc-viewer 

	# install Python3 pip
	# collection_pip=""
	pip_installer "Collection" "Red-Team" "$collection_pip"

	# install Nodejs NPM
	# collection_npm=""
	npm_installer "Collection" "Red-Team" "$collection_npm"

	# install Ruby GEM
	# collection_gem=""
	gem_installer "Collection" "Red-Team" "$collection_gem"

	# install Golang
	# collection_golang=""
	go_installer "Collection" "Red-Team" "$collection_golang"

	# install caldera
	if [ ! -d "/usr/share/caldera" ]; then
		local name="caldera"
		git clone https://github.com/mitre/caldera /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 server.py --insecure "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Collection" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install adbasher
	if [ ! -d "/usr/share/adbasher" ]; then
		local name="adbasher"
		git clone https://github.com/Shiva108/ADBasher /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;sudo ./install.sh
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 server.py --insecure "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Collection" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# ------------------------------------Command-and-Control-Red-Team----------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer powershell-empire koadic chisel poshc2 ibombshell silenttrinity merlin poshc2 

	# install Python3 pip
	command_and_control_pip="deathstar-empire praw powerhub"
	pip_installer "Command-and-Control" "Red-Team" "$command_and_control_pip"

	# install Nodejs NPM
	# command_and_control_npm=""
	npm_installer "Command-and-Control" "Red-Team" "$command_and_control_npm"

	# install Ruby GEM
	# command_and_control_gem=""
	gem_installer "Command-and-Control" "Red-Team" "$command_and_control_gem"

	# install Golang
	# command_and_control_golang=""
	go_installer "Command-and-Control" "Red-Team" "$command_and_control_golang"

	# install phoenixc2
	if [ ! -d "/usr/share/phoenixc2" ]; then
		local name="phoenixc2"
		git clone https://github.com/screamz2k/PhoenixC2 /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;poetry install
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;poetry run phserver "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install nebula
	if [ ! -d "/usr/share/nebula" ]; then
		local name="nebula"
		git clone https://github.com/gl4ssesbo1/Nebula /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 main.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install mistica
	if [ ! -d "/usr/share/mistica" ]; then
		local name="mistica"
		git clone https://github.com/IncideDigital/Mistica /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 ms.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install ninja
	if [ ! -d "/usr/share/ninja" ]; then
		local name="ninja"
		git clone https://github.com/ahmedkhlief/Ninja /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;./install.sh;python3 start_campaign.py
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 Ninja.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install evilosx
	if [ ! -d "/usr/share/evilosx" ]; then
		local name="evilosx"
		git clone https://github.com/Marten4n6/EvilOSX /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 start.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install adaptixc2
	if [ ! -d "/usr/share/adaptixc2" ]; then
		local name="adaptixc2"
		apt install -y gcc g++ build-essential make cmake mingw-w64 g++-mingw-w64 libssl-dev qt6-base-dev qt6-base-private-dev libxkbcommon-dev qt6-websockets-dev qt6-declarative-dev
		git clone https://github.com/Adaptix-Framework/AdaptixC2 /usr/share/$name
		git clone https://github.com/Adaptix-Framework/Extension-Kit /usr/share/$name/extension-kit
		chmod 755 /usr/share/$name/*
		chmod 755 /usr/share/$name/extension-kit/*
		cd /usr/share/$name;make server;make extenders;make client
		cd /usr/share/$name/extension-kit;make
		ln -fs /usr/share/$name/dist/adaptixserver /usr/bin/adaptixserver
		ln -fs /usr/share/$name/dist/AdaptixClient /usr/bin/adaptixclient
		chmod +x /usr/bin/adaptixserver
		chmod +x /usr/bin/adaptixclient
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install eggshell
	if [ ! -d "/usr/share/eggshell" ]; then
		local name="eggshell"
		git clone https://github.com/lucasjacks0n/EggShell /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 eggshell.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install sillyrat
	if [ ! -d "/usr/share/sillyrat" ]; then
		local name="sillyrat"
		git clone https://github.com/hash3liZer/SillyRAT /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 server.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install godgenesis
	if [ ! -d "/usr/share/godgenesis" ]; then
		local name="godgenesis"
		git clone https://github.com/SaumyajeetDas/GodGenesis /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 c2c.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install phonesploit
	if [ ! -d "/usr/share/phonesploit" ]; then
		local name="phonesploit"
		git clone https://github.com/AzeemIdrisi/PhoneSploit-Pro /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 phonesploitpro.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install meliziac2
	if [ ! -d "/usr/share/meliziac2" ]; then
		local name="meliziac2"
		git clone https://github.com/demon-i386/MeliziaC2 /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 c2.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install gcr
	if [ ! -d "/usr/share/gcr" ]; then
		local name="gcr"
		git clone https://github.com/MrSaighnal/GCR-Google-Calendar-RAT /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 gcr.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install meetc2
	if [ ! -d "/usr/share/meetc2" ]; then
		local name="meetc2"
		git clone https://github.com/iammaguire/MeetC2 /usr/share/$name
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/meetc /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

 	# install keyway
	if [ ! -d "/usr/share/keyway" ]; then
		local name="keyway"
		mkdir -p /usr/share/$name
		wget -q https://github.com/keywa7/keywa7/releases/download/keyway1.0/server -O /usr/share/$name/server
		wget -q https://github.com/keywa7/keywa7/releases/download/keyway1.0/agent -O /usr/share/$name/agent
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/server /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

 	# install reverse_ssh
	if [ ! -d "/usr/share/reverse_ssh" ]; then
		local name="reverse_ssh"
  		mkdir -p /usr/share/$name
		wget https://github.com/NHAS/reverse_ssh/releases/download/client -O /usr/share/$name/client
		wget https://github.com/NHAS/reverse_ssh/releases/download/server -O /usr/share/$name/server
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/client /usr/bin/rversesshc;ln -fs /usr/share/$name/server /usr/bin/rversesshs
		chmod +x /usr/bin/rversesshc;chmod +x /usr/bin/rversesshs
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install ahmyth
	if [ ! -f "/usr/bin/ahmyth" ]; then
		local name="ahmyth"
		wget https://github.com/Morsmalleo/AhMyth/releases/download/v1.0-beta.5a/AhMyth-Setup_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install pingrat
	if [ ! -d "/usr/share/pingrat" ]; then
		local name="pingrat"
		mkdir -p /usr/share/$name
		wget https://github.com/umutcamliyurt/PingRAT/releases/latest/download/client -O /usr/share/$name/client
		wget https://github.com/umutcamliyurt/PingRAT/releases/latest/download/server -O /usr/share/$name/server
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/client /usr/bin/$name-client;ln -fs /usr/share/$name/server /usr/bin/$name-server
		chmod +x /usr/bin/$name-client;chmod +x /usr/bin/$name-server
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell ${name}-client -h"
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell ${name}-server -h"
		success "Successfully Installed $name"
	fi

	# install ligolo-mp
	if [ ! -d "/usr/share/ligolo-mp" ]; then
		local name="ligolo-mp"
		mkdir -p /usr/share/$name
		wget https://github.com/ttpreport/ligolo-mp/releases/download/v1.0.4/ligolo-mp_server_1.0.4_linux_amd64 -O /usr/share/$name/ligolos
		wget https://github.com/ttpreport/ligolo-mp/releases/download/v1.0.4/ligolo-mp_client_1.0.4_linux_amd64 -O /usr/share/$name/ligoloc
		wget https://github.com/ttpreport/ligolo-mp/releases/download/v1.0.4/ligolo-mp_client_1.0.4_windows_amd64.exe -O /usr/share/$name/ligoloc.exe
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/ligolos /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install realm
	if [ ! -d "/usr/share/realm" ]; then
		local name="realm"
		mkdir -p /usr/share/$name
		wget https://github.com/spellshift/realm/releases/latest/download/tavern -O /usr/share/$name/tavern
		wget https://github.com/spellshift/realm/releases/latest/download/imix-x86_64-unknown-linux-musl -O /usr/share/$name/imix
		ln -fs /usr/share/$name/imix /usr/bin/imix;ln -fs /usr/share/$name/tavern /usr/bin/tavern
		chmod +x /usr/bin/imix;chmod +x /usr/bin/tavern
		menu_entry "Command-and-Control" "Red-Team" "Imix" "$exec_shell 'imix'"
		menu_entry "Command-and-Control" "Red-Team" "tavern" "$exec_shell 'tavern'"
		success "Successfully Installed $name"
	fi

	# install badrats
	if [ ! -d "/usr/share/badrats" ]; then
		local name="badrats"
		git clone https://gitlab.com/KevinJClark/badrats /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 badrat_server.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell sudo $name"
		success "Successfully Installed $name"
	fi

	# install mythic
	if [ ! -d "/usr/share/mythic" ]; then
		local name="mythic"
		git clone https://github.com/its-a-feature/Mythic /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;./install_docker_kali.sh
		cd /usr/share/$name/Mythic_CLI/src;make;cd /usr/share/$name/mythic-docker/src;make
		ln -fs /usr/share/$name/Mythic_CLI/src/mythic-cli /usr/bin/$name-cli;ln -fs /usr/share/$name/mythic-docker/src/mythic_server /usr/bin/$name-server
		chmod +x /usr/bin/$name-cli;chmod +x /usr/bin/$name-server
		menu_entry "Command-and-Control" "Red-Team" "$name-cli" "$exec_shell sudo ${name}-cli"
		menu_entry "Command-and-Control" "Red-Team" "$name-server" "$exec_shell sudo ${name}-server"
		success "Successfully Installed $name"
	fi

	# install northstarc2
	if [ ! -d "/usr/share/northstarc2" ]; then
		local name="northstarc2"
		git clone https://github.com/EnginDemirbilek/NorthStarC2 /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;./install.sh
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell sudo $name"
		success "Successfully Installed $name"
	fi

	# install blackmamba
	if [ ! -d "/usr/share/blackmamba" ]; then
		local name="blackmamba"
		git clone https://github.com/loseys/BlackMamba /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 main.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install offensivenotion
	if [ ! -d "/usr/share/offensivenotion" ]; then
		local name="offensivenotion"
		mkdir -p /usr/share/$name
		wget https://github.com/mttaggart/OffensiveNotion/releases/latest/download/offensive_notion_linux_amd64.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/offensive_notion /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install redbloodc2
	if [ ! -d "/usr/share/redbloodc2" ]; then
		local name="redbloodc2"
		git clone https://github.com/kira2040k/RedbloodC2 /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;npm install
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;node server.js "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install sharpc2
	if [ ! -d "/usr/share/sharpc2" ]; then
		local name="sharpc2"
		mkdir -p /usr/share/$name
		wget https://github.com/rasta-mouse/SharpC2/releases/latest/download/teamserver-linux.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		ln -fs /usr/share/$name/TeamServer /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install emp3r0r
	if [ ! -d "/usr/share/emp3r0r" ]; then
		local name="emp3r0r"
		mkdir -p /usr/share/$name
		wget https://github.com/jm33-m0/emp3r0r/releases/download/v1.37.1/emp3r0r-v1.37.1.tar.xz -O /tmp/$name.tar.xz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;./emp3r0r --install
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install chaos
	if [ ! -d "/usr/share/chaos" ]; then
		local name="chaos"
		git clone https://github.com/tiagorlampert/CHAOS /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;PORT=8080 SQLITE_DATABASE=chaos go run cmd/chaos/main.go "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install godoh
	if [ ! -d "/usr/share/godoh" ]; then
		local name="godoh"
		mkdir -p /usr/share/$name
		wget https://github.com/sensepost/godoh/releases/latest/download/godoh-linux64 -O /usr/share/$name/godoh
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/godoh /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install sliver
	if [ ! -d "/usr/share/sliver" ]; then
		local name="sliver"
		mkdir -p /usr/share/$name
		wget https://github.com/BishopFox/sliver/releases/latest/download/sliver-server_linux -O /usr/share/$name/sliver_server
		wget https://github.com/BishopFox/sliver/releases/latest/download/sliver-client_linux -O /usr/share/$name/sliver_client
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/sliver_server /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install havoc
	if [ ! -d "/usr/share/havoc" ]; then
		local name="havoc"
		git clone https://github.com/HavocFramework/Havoc /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /user/share/$name/client;make
		cd /user/share/$name/teamserver;./install.sh;make
		ln -fs /user/share/$name/teamserver/teamserver /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Command-and-Control" "Red-Team" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# ---------------------------------------Exfiltration-Red-Team--------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer haproxy xplico certbot stunnel4 httptunnel onionshare proxify privoxy 

	# install Python3 pip
	exfiltration_pip="updog pivotnacci"
	pip_installer "Exfiltration" "Red-Team" "$exfiltration_pip"

	# install Nodejs NPM
	# exfiltration_npm=""
	npm_installer "Exfiltration" "Red-Team" "$exfiltration_npm"

	# install Ruby GEM
	# exfiltration_gem=""
	gem_installer "Exfiltration" "Red-Team" "$exfiltration_gem"

	# install Golang
	# exfiltration_golang=""
	go_installer "Exfiltration" "Red-Team" "$exfiltration_golang"

	# install ngrok
	if [ ! -f "/usr/local/bin/ngrok" ]; then
		local name="ngrok"
		wget https://bin.equinox.io/c/bNyj1mQVY4c/ngrok-v3-stable-linux-amd64.tgz -O /tmp/$name.tgz
		tar -xvzf /tmp/$name.tgz -C /usr/local/bin;rm -f /tmp/$name.tgz
		chmod +x /usr/local/bin/ngrok
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install noip2
	if [ ! -f "/usr/local/bin/noip2" ]; then
		local name="noip"
		mkdir -p /usr/share/$name
		wget https://www.noip.com/client/linux/noip-duc-linux.tar.gz -O /tmp/$name.tar.gz
		tar -xzf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;make;make install
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install dnsexfiltrator
	if [ ! -d "/usr/share/dnsexfiltrator" ]; then
		local name="dnsexfiltrator"
		git clone https://github.com/Arno0x/DNSExfiltrator /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 dnsexfiltrator.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install bobthesmuggler
	if [ ! -d "/usr/share/bobthesmuggler" ]; then
		local name="bobthesmuggler"
		git clone https://github.com/TheCyb3rAlpha/BobTheSmuggler /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 BobTheSmuggler.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install smuggler
	if [ ! -d "/usr/share/smuggler" ]; then
		local name="smuggler"
		git clone https://github.com/TheCyb3rAlpha/BobTheSmuggler /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 smuggler.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

  	# install lfisuite
	if [ ! -d "/usr/share/lfisuite" ]; then
		local name="lfisuite"
		git clone https://github.com/D35m0nd142/LFISuite /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 lfisuite.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install sshsnake
	if [ ! -d "/usr/share/sshsnake" ]; then
		local name="sshsnake"
		git clone https://github.com/MegaManSec/SSH-Snake /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;bash Snake.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install reversessh
	if [ ! -d "/usr/share/reversessh" ]; then
		local name="reversessh"
		mkdir -p /usr/share/$name
		wget https://github.com/Fahrj/reverse-ssh/releases/latest/download/reverse-sshx64 -O /usr/share/$name/reversessh
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;./reversessh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install transfer.sh
	if [ ! -d "/usr/share/transfer.sh" ]; then
		local name="transfer.sh"
		mkdir -p /usr/share/$name
		wget https://github.com/dutchcoders/transfer.sh/releases/download/v1.6.1/transfersh-v1.6.1-linux-amd64 -O /usr/share/$name/transfer.sh
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/transfersh /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install natpass
	if [ ! -d "/usr/share/natpass" ]; then
		local name="natpass"
		mkdir -p /usr/share/$name
		wget https://github.com/Sir-MmD/NATPass/releases/latest/download/natpass_linux_amd64.tar -O /tmp/$name.tar
		tar --strip-components=1 -xvf /tmp/$name.tar -C /usr/share/$name;rm -f /tmp/$name.tar
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/natpass /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install dnslivery
	if [ ! -d "/usr/share/dnslivery" ]; then
		local name="dnslivery"
		git clone https://github.com/no0be/DNSlivery /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 dnslivery.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install webdavdelivery
	if [ ! -d "/usr/share/webdavdelivery" ]; then
		local name="webdavdelivery"
		git clone https://github.com/Arno0x/WebDavDelivery /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 webDavDelivery.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install wstunnel
	if [ ! -d "/usr/share/wstunnel" ]; then
		local name="wstunnel"
		mkdir -p /usr/share/$name
		wget https://github.com/erebe/wstunnel/releases/download/v10.1.1/wstunnel_10.1.1_linux_amd64.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/wstunnel /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install kubo
	if [ ! -d "/usr/share/kubo" ]; then
		local name="kubo"
		mkdir -p /usr/share/$name
		wget https://github.com/ipfs/kubo/releases/download/v0.32.1/kubo_v0.32.1_linux-amd64.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;./install.sh;ipfs init
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install frp
	if [ ! -d "/usr/share/frp" ]; then
		local name="frp"
		wget https://github.com/fatedier/frp/releases/download/v0.58.1/frp_0.58.1_linux_amd64.tar.gz -O /tmp/$name.tar.gz
		tar -xzf /tmp/$name.tar.gz -C /usr/share;rm -f /tmp/$name.tar.gz;mv /usr/share/frp_* /usr/share/frp
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/frps /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install rathole
	if [ ! -d "/usr/share/rathole" ]; then
		local name="rathole"
		mkdir -p /usr/share/$name
		wget https://github.com/rapiz1/rathole/releases/latest/download/rathole-x86_64-unknown-linux-gnu.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/rathole /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install hfs
	if [ ! -d "/usr/share/hfs" ]; then
		local name="hfs"
		mkdir -p /usr/share/$name
		wget https://github.com/rejetto/hfs/releases/download/v0.53.0/hfs-linux-x64-0.53.0.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/hfs /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install goproxy
	if [ ! -d "/usr/share/goproxy" ]; then
		local name="goproxy"
		mkdir -p /usr/share/$name
		wget https://github.com/snail007/goproxy/releases/latest/download/proxy-linux-amd64.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/proxy /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Exfiltration" "Red-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# ------------------------------------------Impact-Red-Team------------------------------------------ #${RESET}"

	# install Repository Tools
	# apt_installer 

	# install Python3 pip
	# impact_pip=""
	pip_installer "Impact" "Red-Team" "$impact_pip"

	# install Nodejs NPM
	# impact_npm=""
	npm_installer "Impact" "Red-Team" "$impact_npm"

	# install Ruby GEM
	# impact_gem=""
	gem_installer "Impact" "Red-Team" "$impact_gem"

	# install Golang
	# impact_golang=""
	go_installer "Impact" "Red-Team" "$impact_golang"

	exit
}

# ics security tools
ics_security()
{
	echo -e "${YELLOW}# ----------------------------------Penetration-Testing-ICS-Security--------------------------------- #${RESET}"

	# install Repository Tools
	# apt_installer 

	# install Python3 pip
	# penetration_testing_pip=""
	pip_installer "Penetration-Testing" "ICS-Security" "$penetration_testing_pip"

	# install Nodejs NPM
	# penetration_testing_npm=""
	npm_installer "Penetration-Testing" "ICS-Security" "$penetration_testing_npm"

	# install Ruby GEM
	penetration_testing_gem="modbus-cli"
	gem_installer "Penetration-Testing" "ICS-Security" "$penetration_testing_gem"

	# install Golang
	# penetration_testing_golang=""
	go_installer "Penetration-Testing" "ICS-Security" "$penetration_testing_golang"

	# install s7scan
	if [ ! -d "/usr/share/s7scan" ]; then
		local name="s7scan"
		git clone https://github.com/klsecservices/s7scan /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 s7scan.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Penetration-Testing" "ICS-Security" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install modbuspal
	if [ ! -d "/usr/share/modbuspal" ]; then
		local name="modbuspal"
		mkdir -p /usr/share/$name
		wget https://cfhcable.dl.sourceforge.net/project/modbuspal/modbuspal/RC%20version%201.6c/ModbusPal.jar -O /usr/share/$name/ModbusPal.jar
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;java -jar ModbusPal.jar "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Penetration-Testing" "ICS-Security" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install isf
	if [ ! -d "/usr/share/isf" ]; then
		local name="isf"
		git clone https://github.com/dark-lbp/isf /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip2 install -r /usr/share/$name/requirements.txt
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 isf.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Penetration-Testing" "ICS-Security" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install redpoint (NSE scripts for ICS; clone to /tmp then copy to nmap scripts)
	if [ ! -f "/usr/share/nmap/scripts/fox-info.nse" ]; then
		local name="redpoint"
		git clone https://github.com/digitalbond/Redpoint /tmp/$name
		cp /tmp/$name/*.nse /usr/share/nmap/scripts/ 2>/dev/null || true
		rm -rf /tmp/$name
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# ----------------------------------------Red-Team-ICS-Security-------------------------------------- #${RESET}"

	# install Repository Tools
	# apt_installer 

	# install Python3 pip
	# red_team_pip=""
	pip_installer "Red-Team" "ICS-Security" "$red_team_pip"

	# install Nodejs NPM
	# red_team_npm=""
	npm_installer "Red-Team" "ICS-Security" "$red_team_npm"

	# install Ruby GEM
	# red_team_gem=""
	gem_installer "Red-Team" "ICS-Security" "$red_team_gem"

	# install Golang
	# red_team_golang=""
	go_installer "Red-Team" "ICS-Security" "$red_team_golang"


	echo -e "${YELLOW}# ------------------------------------Digital-Forensic-ICS-Security---------------------------------- #${RESET}"

	# install Repository Tools
	# apt_installer 

	# install Python3 pip
	# digital_forensic_pip=""
	pip_installer "Digital-Forensic" "ICS-Security" "$digital_forensic_pip"

	# install Nodejs NPM
	# digital_forensic_npm=""
	npm_installer "Digital-Forensic" "ICS-Security" "$digital_forensic_npm"

	# install Ruby GEM
	# digital_forensic_gem=""
	gem_installer "Digital-Forensic" "ICS-Security" "$digital_forensic_gem"

	# install Golang
	# digital_forensic_golang=""
	go_installer "Digital-Forensic" "ICS-Security" "$digital_forensic_golang"

 	# install icspector
	if [ ! -d "/usr/share/icspector" ]; then
		local name="icspector"
		git clone https://github.com/microsoft/ics-forensics-tools /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages 2>/dev/null || true
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/src;python3 driver.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Digital-Forensic" "ICS-Security" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# ---------------------------------------Blue-Team-ICS-Security-------------------------------------- #${RESET}"

	# install Repository Tools
	# apt_installer 

	# install Python3 pip
	blue_team_pip="conpot"
	pip_installer "Blue-Team" "ICS-Security" "$blue_team_pip"

	# install Nodejs NPM
	# blue_team_npm=""
	npm_installer "Blue-Team" "ICS-Security" "$blue_team_npm"

	# install Ruby GEM
	# blue_team_gem=""
	gem_installer "Blue-Team" "ICS-Security" "$blue_team_gem"

	# install Golang
	# blue_team_golang=""
	go_installer "Blue-Team" "ICS-Security" "$blue_team_golang"

	exit
}


digital_forensic()
{
	echo -e "${YELLOW}# --------------------------------Reverse-Engineering-Digital-Forensic------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer ghidra foremost qpdf kafkacat gdb pspy llvm zydis-tools

	# install Python3 pip
	reverse_engineering_pip="capstone decompyle3 uncompyle6 Depix andriller radare2 peepdf-3 pngcheck qiling fwhunt-scan"
	pip_installer "Reverse-Engineering" "Digital-Forensic" "$reverse_engineering_pip"

	# install Nodejs NPM
	# reverse_engineering_npm=""
	npm_installer "Reverse-Engineering" "Digital-Forensic" "$reverse_engineering_npm"

	# install Ruby GEM
	# reverse_engineering_gem=""
	gem_installer "Reverse-Engineering" "Digital-Forensic" "$reverse_engineering_gem"

	# install Golang
	# reverse_engineering_golang=""
	go_installer "Reverse-Engineering" "Digital-Forensic" "$reverse_engineering_golang"

	# install sysmonforlinux
	if [ ! -d "/usr/share/sysmonforlinux" ]; then
		local name="sysmonforlinux"
		wget https://github.com/Sysinternals/SysmonForLinux/releases/download/1.3.3.0/sysmonforlinux_1.3.3_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		menu_entry "Reverse-Engineering" "Digital-Forensic" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install bindiff
	if [ ! -d "/usr/share/bindiff" ]; then
		local name="bindiff"
		wget https://github.com/google/bindiff/releases/download/v8/bindiff_8_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		menu_entry "Reverse-Engineering" "Digital-Forensic" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install jpexs-decompiler
	if [ ! -f "/usr/bin/ffdec" ]; then
		local name="ffdec"
		wget https://github.com/jindrapetrik/jpexs-decompiler/releases/download/version22.0.2/ffdec_22.0.2.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		menu_entry "Reverse-Engineering" "Digital-Forensic" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# ----------------------------------Malware-Analysis-Digital-Forensic-------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer autopsy exiftool inetsim outguess steghide steghide-doc hexyl audacity stenographer stegosuite dnstwist rkhunter tesseract-ocr feh strace sonic bpftool pev readpe 

	# install Python3 pip
	malware_analysis_pip="stegcracker dnschef-ng stego-lsb ghidriff stegoveritas stegano xortool stringsifter oletools dnfile dotnetfile malchive mwcp chepy unipacker rekall ioc-fanger ioc-scan"
	pip_installer "Malware-Analysis" "Digital-Forensic" "$malware_analysis_pip"

	# install Nodejs NPM
	malware_analysis_npm="box-js f5stegojs"
	npm_installer "Malware-Analysis" "Digital-Forensic" "$malware_analysis_npm"

	# install Ruby GEM
	malware_analysis_gem="pedump zsteg"
	gem_installer "Malware-Analysis" "Digital-Forensic" "$malware_analysis_gem"

	# install Golang
	malware_analysis_golang="
go install github.com/alphasoc/flightsim/v2@latest;ln -fs ~/go/bin/flightsim /usr/bin/flightsim
go install github.com/tomchop/unxor@latest;ln -fs ~/go/bin/unxor /usr/bin/unxor"
	go_installer "Malware-Analysis" "Digital-Forensic" "$malware_analysis_golang"

	# install dangerzone
	if [ ! -d "/usr/share/dangerzone" ]; then
		local name="dangerzone"
		gpg --keyserver hkps://keys.openpgp.org \
    		--no-default-keyring --keyring ./fpf-apt-tools-archive-keyring.gpg \
    		--recv-keys "DE28 AB24 1FA4 8260 FAC9 B8BA A7C9 B385 2260 4281"
		mkdir -p /etc/apt/keyrings/;mv fpf-apt-tools-archive-keyring.gpg /etc/apt/keyrings
		apt update;apt_installer $name
		success "Success installing Dangerzone"
	else
		success "Success installed Dangerzone"
	fi

	# install stegocracker
	if [ ! -d "/usr/share/stegocracker" ]; then
		local name="stegocracker"
		git clone https://github.com/W1LDN16H7/StegoCracker /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cd /usr/share/$name;python3 setup.py install;bash install.sh 
		menu_entry "Malware-Analysis" "Digital-Forensic" "stego" "$exec_shell 'stego -h'"
		success "Successfully Installed StegoCracker"
	fi

	# install openstego
	if [ ! -d "/usr/share/openstego" ]; then
		local name="openstego"
		wget https://github.com/syvaidya/openstego/releases/download/openstego-0.8.6/openstego_0.8.6-1_all.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;apt --fix-broken install -qy;rm -f /tmp/$name.deb
		menu_entry "Malware-Analysis" "Digital-Forensic" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install stegosaurus
	if [ ! -d "/usr/share/stegosaurus" ]; then
		local name="stegosaurus"
		mkdir -p /usr/share/$name
		wget https://github.com/AngelKitty/stegosaurus/releases/latest/download/stegosaurus -O /usr/share/$name/stegosaurus
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/stegosaurus /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Malware-Analysis" "Digital-Forensic" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install audiostego
	if [ ! -d "/usr/share/audiostego" ]; then
		local name="audiostego"
		apt_installer libboost-all-dev
		git clone https://github.com/danielcardeenas/AudioStego /usr/share/$name
		cd /usr/share/$name;mkdir build;cd build;cmake ..;make
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/build/hideme /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Malware-Analysis" "Digital-Forensic" "$name" "$exec_shell sudo $name -h"
		success "Successfully Installed $name"
	fi

	# install cloacked-pixel
	if [ ! -d "/usr/share/cloacked-pixel" ]; then
		local name="cloacked-pixel"
		git clone https://github.com/livz/cloacked-pixel /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python2 lsb.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Malware-Analysis" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install trace-forensic-toolkit
	if [ ! -d "/usr/share/trace" ]; then
		local name="trace"
		git clone https://github.com/Gadzhovski/TRACE-Forensic-Toolkit /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 main.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Malware-Analysis" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install xorj
	if [ ! -d "/usr/share/xorj" ]; then
		local name="xorj"
        mkdir -p $name
		wget https://github.com/ae27ff/XorJ/releases/download/v1.5.2-beta/XorJ-1.5.2-SNAPSHOT.jar /usr/share/$name/XorJ-1.5.2-SNAPSHOT.jar
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;java -jar XorJ-1.5.2-SNAPSHOT.jar "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Malware-Analysis" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install steganabara
	if [ ! -d "/usr/share/steganabara" ]; then
		local name="steganabara"
		git clone https://github.com/quangntenemy/Steganabara /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;./run "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Malware-Analysis" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install stegsolve
	if [ ! -d "/usr/share/stegsolve" ]; then
		local name="stegsolve"
		mkdir -p /usr/share/$name
		wget http://www.caesum.com/handbook/Stegsolve.jar -O /usr/share/$name/stegsolve.jar
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;java -jar stegsolve.jar "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Malware-Analysis" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install openpuff
	if [ ! -d "/usr/share/openpuff" ]; then
		local name="openpuff"
		wget https://embeddedsw.net/zip/OpenPuff_release.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;wine OpenPuff.exe "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Malware-Analysis" "Digital-Forensic" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install mp3stego
	if [ ! -d "/usr/share/mp3stego" ]; then
		local name="mp3stego"
		git clone https://github.com/fabienpe/MP3Stego /usr/share/$name
		chmod 755 /usr/share/$name/MP3Stego/*
		cat > /usr/bin/$name-encode << EOF
#!/bin/bash
cd /usr/share/$name/MP3Stego;wine Encode.exe "\$@"
EOF
		chmod +x /usr/bin/$name-encode
		menu_entry "Malware-Analysis" "Digital-Forensic" "$name-encode" "$exec_shell ${name}-encode"
		cat > /usr/bin/$name-decode << EOF
#!/bin/bash
cd /usr/share/$name/MP3Stego;wine Decode.exe "\$@"
EOF
		chmod +x /usr/bin/$name-decode
		menu_entry "Malware-Analysis" "Digital-Forensic" "$name-decode" "$exec_shell ${name}-decode"
		success "Successfully Installed $name"
	fi

	# install theZoo
	if [ ! -d "/usr/share/theZoo" ]; then
		local name="theZoo"
		git https://github.com/ytisf/theZoo /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 theZoo.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Malware-Analysis" "Digital-Forensic" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install kdrill
	if [ ! -d "/usr/share/kdrill" ]; then
		local name="kdrill"
		git https://github.com/ExaTrack/Kdrill /usr/share/$name
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 Kdrill.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Malware-Analysis" "Digital-Forensic" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install jsteg-slink
	if [ ! -d "/usr/share/jsteg-slink" ]; then
		local name="jsteg-slink"
		mkdir -p /usr/share/$name
		wget https://github.com/lukechampine/jsteg/releases/latest/download/jsteg-linux-amd64 -O /usr/share/$name/jsteg
		chmod +x /usr/bin/jsteg
		ln -fs /usr/share/$name/jsteg /usr/bin/jsteg
		menu_entry "Malware-Analysis" "Digital-Forensic" "JSteg" "$exec_shell 'sudo jsteg -h'"
		wget https://github.com/lukechampine/jsteg/releases/latest/download/slink-linux-amd64 -O /usr/share/$name/slink
		ln -fs /usr/share/$name/slink /usr/bin/slink
		chmod +x /usr/bin/slink
		menu_entry "Malware-Analysis" "Digital-Forensic" "Slink" "$exec_shell 'sudo slink -h'"
		chmod 755 /usr/share/jsteg-slink/*
		success "Successfully Installed $name"
	fi

	# install ssak
	if [ ! -d "/usr/share/ssak" ]; then
		local name="ssak"
		git clone https://github.com/mmtechnodrone/SSAK /usr/share/$name
		chmod 755 /usr/share/$name/programs/64/*
		ln -fs /usr/share/$name/programs/64/cjpeg /usr/bin/cjpeg
		chmod +x /usr/bin/cjpeg
		menu_entry "Malware-Analysis" "Digital-Forensic" "cjpeg" "$exec_shell 'sudo cjpeg -h'"
		ln -fs /usr/share/$name/programs/64/djpeg /usr/bin/djpeg
		chmod +x /usr/bin/djpeg
		menu_entry "Malware-Analysis" "Digital-Forensic" "djpeg" "$exec_shell 'sudo djpeg -h'"
		ln -fs /usr/share/$name/programs/64/histogram /usr/bin/histogram
		chmod +x /usr/bin/histogram
		menu_entry "Malware-Analysis" "Digital-Forensic" "histogram" "$exec_shell 'sudo histogram -h'"
		ln -fs /usr/share/$name/programs/64/jphide /usr/bin/jphide
		chmod +x /usr/bin/jphide
		menu_entry "Malware-Analysis" "Digital-Forensic" "jphide" "$exec_shell 'sudo jphide -h'"
		ln -fs /usr/share/$name/programs/64/jpseek /usr/bin/jpseek
		chmod +x /usr/bin/jpseek
		menu_entry "Malware-Analysis" "Digital-Forensic" "jpseek" "$exec_shell 'sudo jpseek -h'"
		ln -fs /usr/share/$name/programs/64/outguess_0.13 /usr/bin/outguess
		chmod +x /usr/bin/outguess
		menu_entry "Malware-Analysis" "Digital-Forensic" "outguess" "$exec_shell 'sudo outguess -h'"
		ln -fs /usr/share/$name/programs/64/stegbreak /usr/bin/stegbreak
		chmod +x /usr/bin/stegbreak
		menu_entry "Malware-Analysis" "Digital-Forensic" "stegbreak" "$exec_shell 'sudo stegbreak -h'"
		ln -fs /usr/share/$name/programs/64/stegcompare /usr/bin/stegcompare
		chmod +x /usr/bin/stegcompare
		menu_entry "Malware-Analysis" "Digital-Forensic" "stegcompare" "$exec_shell 'sudo stegcompare -h'"
		ln -fs /usr/share/$name/programs/64/stegdeimage /usr/bin/stegdeimage
		chmod +x /usr/bin/stegdeimage
		menu_entry "Malware-Analysis" "Digital-Forensic" "stegdeimage" "$exec_shell 'sudo stegdeimage -h'"
		ln -fs /usr/share/$name/programs/64/stegdetect /usr/bin/stegdetect
		chmod +x /usr/bin/stegdetect
		menu_entry "Malware-Analysis" "Digital-Forensic" "stegdetect" "$exec_shell 'sudo stegdetect -h'"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -----------------------------------Threat-Hunting-Digital-Forensic--------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer sigma-align httpry logwatch nebula cacti tcpdump procmon sigma ja3 arkime bpftrace auditd audispd-plugins 

	# install Python3 pip
	threat_hunting_pip="pastehunter libcsce phishing-tracker"
	pip_installer "Threat-Hunting" "Digital-Forensic" "$threat_hunting_pip"

	# install Nodejs NPM
	# threat_hunting_npm=""
	npm_installer "Threat-Hunting" "Digital-Forensic" "$threat_hunting_npm"

	# install Ruby GEM
	# threat_hunting_gem=""
	gem_installer "Threat-Hunting" "Digital-Forensic" "$threat_hunting_gem"

	# install Golang
	threat_hunting_golang="
go install github.com/Danny-Dasilva/CycleTLS/cycletls@latest;ln -fs ~/go/bin/cycletls /usr/bin/cycletls
go install github.com/datadog/stratus-red-team/v2/cmd/stratus@latest;ln -fs ~/go/bin/cycletls /usr/bin/cycletls"
	go_installer "Threat-Hunting" "Digital-Forensic" "$threat_hunting_golang"

	# install matano
	if [ ! -d "/usr/share/matano" ]; then
		local name="matano"
		wget https://github.com/matanolabs/matano/releases/download/nightly/matano-linux-x64.sh -O /tmp/$name.sh
		chmod +x /tmp/$name.sh;cd /tmp;bash $name.sh;rm -f $name.sh
		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install apt-hunter
	if [ ! -d "/usr/share/apt-hunter" ]; then
		local name="apt-hunter"
		git clone https://github.com/ahmedkhlief/APT-Hunter /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 APT-Hunter.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install kuiper
	if [ ! -d "/usr/share/kuiper" ]; then
		local name="kuiper"
		git clone https://github.com/DFIRKuiper/Kuiper /usr/share/$name
		chmod 755 /usr/share/$name/*
  		cd /usr/share/$name;docker-compose pull
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;docker-compose up -d "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install pspy
	if [ ! -d "/usr/share/pspy" ]; then
		local name="pspy"
		mkdir -p /usr/share/$name
		wget https://github.com/DominicBreuker/pspy/releases/latest/download/pspy64 -O /usr/share/$name/pspy64
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/pspy64 /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install vmclarity
	if [ ! -d "/usr/share/vmclarity" ]; then
		local name="vmclarity"
		mkdir -p /usr/share/$name
		wget https://github.com/openclarity/vmclarity/releases/download/v0.7.2/vmclarity-cli-v0.7.2-linux-amd64.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xzf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/vmclarity-cli /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install velociraptor
	if [ ! -d "/usr/share/velociraptor" ]; then
		local name="velociraptor"
		mkdir -p /usr/share/$name
		wget https://github.com/Velocidex/velociraptor/releases/download/v0.73/velociraptor-v0.73.1-linux-amd64 -O /usr/share/$name/velociraptor
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/velociraptor /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install hayabusa
	if [ ! -d "/usr/share/hayabusa" ]; then
		local name="hayabusa"
		wget https://github.com/Yamato-Security/hayabusa/releases/download/v2.16.0/hayabusa-2.16.0-linux-intel.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		ln -fs /usr/share/$name/hayabusa-2.16.0-lin-x64-gnu /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install aiengine
	if [ ! -d "/usr/share/aiengine" ]; then
		local name="aiengine"
		apt_installer libpcap-dev libboost-all-dev libpcre3-dev libpcre2-dev libjson-c-dev python3-dev
		git clone https://bitbucket.org/camp0/aiengine /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;./autogen.sh;./configure;make
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		ln -fs /usr/share/$name/aiengine /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install tracee
	if [ ! -d "/usr/share/tracee" ]; then
		local name="tracee"
		mkdir -p /usr/share/$name
		wget https://github.com/aquasecurity/tracee/releases/download/v0.22.5/tracee-x86_64.v0.22.5.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		ln -fs /usr/share/$name/dist/tracee /usr/bin/$name
		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install memprocfs
	if [ ! -d "/usr/share/memprocfs" ]; then
		local name="memprocfs"
		mkdir -p /usr/share/$name
		wget https://github.com/ufrisk/MemProcFS/releases/download/v5.14/MemProcFS_files_and_binaries_v5.14.1-linux_x64-20250119.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		ln -fs /usr/share/$name/memprocfs /usr/bin/$name
		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install sysinternalsebpf
	if [ ! -d "/usr/share/sysinternalsebpf" ]; then
		local name="sysinternalsebpf"
		wget https://github.com/Sysinternals/SysinternalsEBPF/releases/download/1.3.0.0/sysinternalsebpf_1.3.0-0_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install capa
	if [ ! -d "/usr/share/capa" ]; then
		local name="capa"
		mkdir -p /usr/share/$name
  		wget https://github.com/mandiant/capa/releases/download/v9.1.0/capa-v9.1.0-linux.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		ln -fs /usr/share/$name/capa /usr/bin/$name
		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# ----------------------------------Incident-Response-Digital-Forensic------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer thehive 

	# install Python3 pip
	incident_response_pip="dissect aws_ir intelmq otx-misp threat_intel"
	pip_installer "Incident-Response" "Digital-Forensic" "$incident_response_pip"

	# install Nodejs NPM
	# incident_response_npm=""
	npm_installer "Incident-Response" "Digital-Forensic" "$incident_response_npm"

	# install Ruby GEM
	# incident_response_gem=""
	gem_installer "Incident-Response" "Digital-Forensic" "$incident_response_gem"

	# install Golang
	# incident_response_golang=""
	go_installer "Incident-Response" "Digital-Forensic" "$incident_response_golang"

	# install grr
	if [ ! -d "/usr/share/grr" ]; then
		local name="grr"
		wget https://github.com/google/grr/releases/latest/download/grr-server_3.4.7-1_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		success "Successfully Installed $name"
	fi

 	# install fastfinder
	if [ ! -d "/usr/share/fastfinder" ]; then
		local name="fastfinder"
		mkdir -p /usr/share/$name
		wget https://github.com/codeyourweb/fastfinder/releases/download/2.0.0/fastfinder_v2.0.0-linux.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/fastfinder /usr/bin/$name
  		chmod +x /usr/bin/$name
  		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install cortex
	if [ ! -d "/usr/share/cortex" ]; then
		local name="cortex"
		wget https://github.com/TheHive-Project/Cortex/releases/download/3.1.8/cortex_3.1.8-1_all.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		success "Successfully Installed $name"
	fi

 	# install catalyst
	if [ ! -d "/usr/share/catalyst" ]; then
		local name="catalyst"
  		mkdir -p /usr/share/$name
		wget https://github.com/SecurityBrewery/catalyst/releases/download/v0.14.1/catalyst_Linux_x86_64.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		ln -fs /usr/share/$name/catalyst /usr/bin/$name
  		chmod +x /usr/bin/$name
  		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

  	# install uac
	if [ ! -d "/usr/share/uac" ]; then
		local name="uac"
  		mkdir -p /usr/share/$name
		wget https://github.com/tclahr/uac/releases/download/v3.0.0/uac-3.0.0.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		ln -fs /usr/share/$name/uac /usr/bin/$name
  		menu_entry "Threat-Hunting" "Digital-Forensic" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# ---------------------------------Threat-Intelligence-Digital-Forensic------------------------------ #${RESET}"

	# install Repository Tools
	apt_installer opentaxii 

	# install Python3 pip
	threat_intelligence_pip="threatingestor stix stix-validator stix2 stix2-matcher stix2-elevator attackcti iocextract threatbus apiosintDS sigmatools msticpy"
	pip_installer "Threat-Intelligence" "Digital-Forensic" "$threat_intelligence_pip"

	# install Nodejs NPM
	# threat_intelligence_npm=""
	npm_installer "Threat-Intelligence" "Digital-Forensic" "$threat_intelligence_npm"

	# install Ruby GEM
	# threat_intelligence_gem=""
	gem_installer "Threat-Intelligence" "Digital-Forensic" "$threat_intelligence_gem"

	# install Golang
	# threat_intelligence_golang=""
	go_installer "Threat-Intelligence" "Digital-Forensic" "$threat_intelligence_golang"

	# install opencti
	if [ ! -d "/usr/share/opencti" ]; then
		local name="opencti"
		mkdir -p /usr/share/$name
		wget https://github.com/OpenCTI-Platform/opencti/releases/download/6.3.4/opencti-release-6.3.4.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		cp /usr/share/$name/config/default.json /usr/share/$name/config/production.json
		pip3 install -r /usr/share/$name/src/python/requirements.txt --break-system-packages
		cd /usr/share/$name
		yarn install
		yarn build
		yarn serv
		pip3 install -r /usr/share/$name/worker/requirements.txt --break-system-packages
		cp /usr/share/$name/worker/config.yml.sample /usr/share/$name/worker/config.yml
		cat > /usr/bin/$name << EOF
cd /usr/share/$name/worker;python3 worker.py > /dev/null &
sleep 5;firefox "http://127.0.0.1:4000" > /dev/null &
EOF
		chmod +x /usr/bin/$name
		menu_entry "Threat-Intelligence" "Digital-Forensic" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install misp
	if [ ! -d "/var/www/misp" ]; then
		local name="misp"
		git clone https://github.com/MISP/MISP /var/www/$name
		# Configure MariaDB
		mysql -u root -e "CREATE DATABASE misp;"
		mysql -u root -e "GRANT ALL PRIVILEGES ON misp.* TO 'unk9misp'@'localhost' IDENTIFIED BY '00980098';"
		mysql -u root -e "FLUSH PRIVILEGES;"
		# Configure Apache
		cp /var/www/$name/INSTALL/apache/misp.conf /etc/apache2/sites-available/misp.conf
		a2ensite misp.conf
		a2enmod rewrite
		systemctl restart apache2
		# Configure PHP
		sed -i 's/max_execution_time = 30/max_execution_time = 300/' /etc/php/7.4/apache2/php.ini
		sed -i 's/memory_limit = 128M/memory_limit = 2048M/' /etc/php/7.4/apache2/php.ini
		sed -i 's/upload_max_filesize = 2M/upload_max_filesize = 100M/' /etc/php/7.4/apache2/php.ini
		sed -i 's/post_max_size = 8M/post_max_size = 100M/' /etc/php/7.4/apache2/php.ini
		# Install and configure Redis
		systemctl enable redis-serverکsystemctl start redis-server
		# Configure MISP
		cp /var/www/$name/INSTALL/initial_admin_password.txt /var/www/$name/app/Config
		chown -R www-data:www-data /var/www/$name;chmod -R 755 /var/www/$name
		cat > /etc/apache2/sites-available/$name.conf << EOF
<VirtualHost *:80>
    ServerAdmin admin@$name.local
    DocumentRoot /var/www/$name
    ServerName $name.local
    ServerAlias www.$name.local

    <Directory /var/www/$name>
        Options FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>

    ErrorLog \${APACHE_LOG_DIR}/$name_error.log
    CustomLog \${APACHE_LOG_DIR}/$name_access.log combined
</VirtualHost>
EOF
		cd /etc/apache2/sites-available
		a2ensite $name.conf;a2enmod rewrite
		systemctl restart apache2
		echo "127.0.0.1    $name.local" | tee -a /etc/hosts
		cat > /usr/bin/$name << EOF
#!/bin/bash
sudo service apache2 start;sudo service mysql start
firefox $name.local > /dev/null &
EOF
		chmod +x /usr/bin/$name
		menu_entry "Threat-Intelligence" "Digital-Forensic" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	exit
}

# blue team tools
blue_team()
{
	echo -e "${YELLOW}# --------------------------------------------Model-Blue-Team---------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer debsecan 

	# install Python3 pip
	# harden_pip=""
	# pip_installer "Harden" "Blue-Team" "$harden_pip"

	# install Nodejs NPM
	# harden_npm=""
	# npm_installer "Harden" "Blue-Team" "$harden_npm"

	# install Ruby GEM
	# harden_gem=""
	# gem_installer "Harden" "Blue-Team" "$harden_gem"

	# install Golang
	# harden_golang=""
	# go_installer "Harden" "Blue-Team" "$harden_golang"

 	# install vuls
	if [ ! -d "/usr/share/vuls" ]; then
		local name="vuls"
		apt install -y git make gcc sqlite3 wget ca-certificates golang-go 

		# Fix GOROOT
		unset GOROOT
		export GOPROXY='https://proxy.golang.org|direct'

		# env Define
		export GOPATH="$HOME/go"
		export GOBIN="$GOPATH/bin"
		export PATH="$PATH:$GOBIN"

		# Create DIR
		mkdir -p "/usr/share/$name"
		cd "/usr/share/$name"

		# Install Vuls components
        for TOOL in go-cve-dictionary goval-dictionary gost go-kev go-cti vuls; do
            if ! command -v "$TOOL" &>/dev/null; then
                printf "[*] Installing %s ...\n" "$TOOL"

                if [[ "$TOOL" == "vuls" ]]; then
                    REPO="future-architect"
                else
                    REPO="vulsio"
                fi

                if [[ ! -d "$TOOL/.git" ]]; then
                    git clone --depth 1 "https://github.com/$REPO/$TOOL.git" /usr/share/$TOOL
                fi

                make -C "$TOOL" install
                sudo install -m 755 "$GOBIN/$TOOL" /usr/local/bin/
            fi
        done

        menu_entry "Harden" "Blue-Team" "$name" "$exec_shell $name -h"
        success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -------------------------------------------Harden-Blue-Team---------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer fail2ban fscrypt encfs age pwgen apparmor ufw firewalld firejail sshguard cilium-cli buildah ansible ansible-core 

	# install Python3 pip
	harden_pip="kernel-hardening-checker"
	pip_installer "Harden" "Blue-Team" "$harden_pip"

	# install Nodejs NPM
	harden_npm="fleetctl"
	npm_installer "Harden" "Blue-Team" "$harden_npm"

	# install Ruby GEM
	# harden_gem=""
	gem_installer "Harden" "Blue-Team" "$harden_gem"

	# install Golang
	# harden_golang=""
	go_installer "Harden" "Blue-Team" "$harden_golang"

	# install chef
	if [ ! -d "/usr/share/chef-os-hardening" ]; then
		local name="chef"
		curl -L https://omnitruck.chef.io/install.sh | bash
  		mkdir -p /usr/share/chef-os-hardening/cookbooks
    		chown -R "$(whoami)":"$(whoami)" /usr/share/chef-os-hardening/cookbooks
      		cd /usr/share/chef-os-hardening/cookbooks
		knife cookbook site install chef-os-hardening
  		chef gem install berkshelf
  		cat <<'EOF' | sudo tee /usr/share/chef-os-hardening/cookbooks/Berksfile > /dev/null
source 'https://supermarket.chef.io'
cookbook 'chef-os-hardening', '~> 4.0.0'
EOF
  		berks install --path /usr/share/chef-os-hardening/cookbooks/Berksfile
  		cat <<'EOF' | sudo tee /usr/share/chef-os-hardening/node.json > /dev/null
{
  "run_list": [
    "recipe[chef-os-hardening]"
  ]
}
EOF
		chef-client -z -j /usr/share/chef-os-hardening/node.json
  		ansible-galaxy collection install ansible_hardening.hardening
		menu_entry "Harden" "Blue-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install chain-bench
	if [ ! -d "/usr/share/chain-bench" ]; then
  		local name="chain-bench"
		mkdir -p /usr/share/$name
		wget https://github.com/aquasecurity/chain-bench/releases/download/v0.1.10/chain-bench_0.1.10_Linux-64bit.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		ln -fs /usr/share/$name/chain-bench /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Harden" "Blue-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install harbian-audit
	if [ ! -d "/usr/share/harbian-audit" ]; then
		local name="harbian-audit"
		git clone https://github.com/hardenedlinux/harbian-audit /usr/share/$name
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/bin;bash hardening.sh
EOF
  		menu_entry "Harden" "Blue-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -------------------------------------------Detect-Blue-Team---------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer bubblewrap suricata zeek tripwire aide clamav chkrootkit sentrypeer cyberchef snort rspamd prometheus stenographer cacti 

	# install Python3 pip
	detect_pip="adversarial-robustness-toolbox metabadger flare-capa sigma ja3"
	pip_installer "Detect" "Blue-Team" "$detect_pip"

	# install Nodejs NPM
	# detect_npm=""
	npm_installer "Detect" "Blue-Team" "$detect_npm"

	# install Ruby GEM
	# detect_gem="" 
	gem_installer "Detect" "Blue-Team" "$detect_gem"

	# install Golang
	detect_golang="
go install github.com/crissyfield/troll-a@latest;ln -fs ~/go/bin/troll-a /usr/bin/troll-a"
	go_installer "Detect" "Blue-Team" "$detect_golang"

	# install wazuh
	if [ ! -f "/etc/apt/sources.list.d/wazuh.list" ]; then
		local name="wazuh"
		# install Indexer
		cd /tmp;curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh;curl -sO https://packages.wazuh.com/4.7/config.yml
		sed -i "s|<indexer-node-ip>|$LAN|g" /tmp/config.yml;sed -i "s|wazuh-manager-ip|$LAN|g" /tmp/config.yml;sed -i "s|dashboard-node-ip|$LAN|g" /tmp/config.yml
		bash wazuh-install.sh --generate-config-files
		curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh
		bash wazuh-install.sh --wazuh-indexer node-1;bash wazuh-install.sh --start-cluster
		ADMIN_PASSWORD=$(tar -axf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt -O | grep -P "\'admin\'" -A 1)
		curl -k -u admin:$ADMIN_PASSWORD https://$LAN:9200
		curl -k -u admin:$ADMIN_PASSWORD https://$LAN:9200/_cat/nodes?v
		# install Server
		cd /tmp;bash wazuh-install.sh --wazuh-server wazuh-1
		# install Dashboard
		cd /tmp;bash wazuh-install.sh --wazuh-dashboard dashboard
		# install Linux Agent
		curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && chmod 644 /usr/share/keyrings/wazuh.gpg
		echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | tee -a /etc/apt/sources.list.d/wazuh.list
		apt-get update;apt-get install -y wazuh-agent
		success "Successfully Installed $name https://$LAN -> USER:PASS = admin:$ADMIN_PASSWORD"
	fi

	# install opensearch
	if [ ! -d "/usr/share/opensearch" ]; then
		local name="opensearch"
		wget https://artifacts.opensearch.org/releases/bundle/opensearch/2.11.1/opensearch-2.11.1-linux-x64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		success "Successfully Installed $name"
	fi

	# install osquery
	if [ ! -d "/usr/share/osquery" ]; then
		local name="osquery"
		wget https://github.com/osquery/osquery/releases/download/5.15.0/osquery-dbgsym_5.15.0-1.linux_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		success "Successfully Installed $name"
	fi

	# install falco
	if [ ! -f "/etc/apt/sources.list.d/falcosecurity.list" ]; then
		local name="falco"
		curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | gpg --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg
		cat > /etc/apt/sources.list.d/falcosecurity.list << EOF
deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main
EOF
		apt-get update -y;apt-get install -y dkms make "linux-headers-$(uname -r)" dialog;apt-get install -y $name
		success "Successfully Installed $name"
	fi

	# install modsecurity
	if [ ! -d "/usr/share/modsecurity-crs" ]; then
		local name="modsecurity"
		git clone https://github.com/SpiderLabs/owasp-modsecurity-crs /usr/share/$name-crs
		cp /etc/modsecurity/modsecurity.conf-recommended /etc/modsecurity/modsecurity.conf
		mv /usr/share/$name-crs/crs-setup.conf.example /usr/share/$name-crs/crs-setup.conf
		cat > /etc/apache2/mods-enabled/security2.conf << EOF
<IfModule security2_module>
        # Default Debian dir for modsecurity's persistent data
        SecDataDir /var/cache/modsecurity
        # Include all the *.conf files in /etc/modsecurity.
        # Keeping your local configuration in that directory
        # will allow for an easy upgrade of THIS file and
        # make your life easier
        IncludeOptional /etc/modsecurity/*.conf
        # Include OWASP ModSecurity CRS rules if installed
        IncludeOptional /usr/share/modsecurity-crs/*.conf
        IncludeOptional /usr/share/modsecurity-crs/rules/*.conf
</IfModule>
EOF
		chmod 755 /etc/apache2/mods-enabled/security2.conf
		cat > /usr/bin/$name-enable << EOF
sed -i "s|SecRuleEngine DetectionOnly|SecRuleEngine On|g" /etc/modsecurity/modsecurity.conf
sudo service apache2 start
EOF
		cat > /usr/bin/$name-disable << EOF
sed -i "s|SecRuleEngine On|SecRuleEngine DetectionOnly|g" /etc/modsecurity/modsecurity.conf
sudo service apache2 stop
EOF
		chmod +x /usr/bin/$name-disable;chmod +x /usr/bin/$name-enable
		menu_entry "Detect" "Blue-Team" "$name-enable" "$exec_shell ${name}-enable -h"
		menu_entry "Detect" "Blue-Team" "$name-disable" "$exec_shell ${name}-disable -h"
		success "Successfully Installed $name"
	fi

	# install siegma
	if [ ! -d "/usr/share/siegma" ]; then
		local name="siegma"
		git clone https://github.com/3CORESec/SIEGMA /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 siegma.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Detect" "Blue-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install ndpi
	if [ ! -d "/usr/share/ndpi" ]; then
		local name="ndpi"
		apt_installer libpcap-dev libgcrypt20-dev libtool
		git clone https://github.com/ntop/nDPI /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;make;make install
  		cd /usr/share/$name/example;make
		ln -fs /usr/share/$name/ndpiReader /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Detect" "Blue-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install bluespawn
	if [ ! -d "/usr/share/bluespawn" ]; then
		local name="bluespawn"
		mkdir -p /usr/share/$name
		wget https://github.com/ION28/BLUESPAWN/releases/download/v0.5.1-alpha/BLUESPAWN-client-x64.exe -O /usr/share/$name/BLUESPAWN.exe
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;wine BLUESPAWN.exe "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Detect" "Blue-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

 	# install cve2capec
	if [ ! -d "/usr/share/cve2capec" ]; then
		local name="cve2capec"
		git clone https://github.com/Galeax/CVE2CAPEC /usr/share/$name
		chmod 755 /usr/share/$name/*
		pip3 install -r /usr/share/$name/requirements.txt --break-system-packages
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;python3 capec2technique.py "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Detect" "Blue-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install ntop (apt repo package)
	if [ ! -f "/etc/apt/sources.list.d/ntop.list" ] && [ ! -d "/usr/share/ntop" ]; then
		local name="ntop"
		apt-get install -y wget add-apt-repository universe
		wget -q https://packages.ntop.org/apt-stable/24.04/all/apt-ntop-stable.deb -O /tmp/apt-ntop-stable.deb
		dpkg -i /tmp/apt-ntop-stable.deb 2>/dev/null || apt install -y /tmp/apt-ntop-stable.deb
		rm -f /tmp/apt-ntop-stable.deb
		success "Successfully Installed $name"
	fi

	# install aiengine
	if [ ! -d "/usr/share/aiengine" ]; then
		local name="aiengine"
		apt_installer libpcap-dev libboost-all-dev libpcre3-dev libpcre2-dev libjson-c-dev python3-dev
		git clone https://bitbucket.org/camp0/aiengine /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;./autogen.sh;./configure;make
		ln -fs /usr/share/$name/aiengine /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Detect" "Blue-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install hubble
	if [ ! -d "/usr/share/hubble" ]; then
		local name="hubble"
		wget https://github.com/cilium/hubble/releases/latest/download/hubble-linux-amd64.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/hubble /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Detect" "Blue-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install ossec
	if [ ! -f "/etc/apt/sources.list.d/atomic.list" ]; then
		local name="ossec"
		wget -q -O - https://www.atomicorp.com/RPM-GPG-KEY.atomicorp.txt | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/atomicorp.gpg > /dev/null
		echo "deb https://updates.atomicorp.com/channels/atomic/debian bookworm main" >>  /etc/apt/sources.list.d/atomic.list
		apt-get update;apt-get install -y ossec-hids-server ossec-hids-agent
		success "Successfully Installed $name"
	fi

	# install cilium
	if [ ! -d "/usr/share/cilium" ]; then
		local name="cilium"
		mkdir -p /usr/share/$name
		wget https://github.com/cilium/cilium-cli/releases/latest/download/cilium-linux-amd64.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		ln -fs /usr/share/$name/cilium /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Detect" "Blue-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install shuffle
	if [ ! -d "/usr/share/shuffle" ]; then
		local name="shuffle"
		git clone https://github.com/Shuffle/Shuffle /usr/share/$name
		cat > /usr/bin/$name << EOF
#!/bin/bash
service docker start
cd /usr/share/$name;docker-compose up -d
firefox http://127.0.0.1:3001 > /dev/null &
EOF
		chmod +x /usr/bin/$name
		menu_entry "Detect" "Blue-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install elasticsearch
	if [ ! -d "/usr/share/elasticsearch" ]; then
		local name="elasticsearch"
		wget https://artifacts.elastic.co/downloads/elasticsearch/elasticsearch-8.12.2-amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		success "Successfully Installed $name"
	fi

	# install kibana
	if [ ! -d "/usr/share/kibana" ]; then
		local name="kibana"
		wget https://artifacts.elastic.co/downloads/kibana/kibana-8.17.1-amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		success "Successfully Installed $name"
	fi

	# install logstash
	if [ ! -d "/usr/share/logstash" ]; then
		local name="logstash"
		wget https://artifacts.elastic.co/downloads/logstash/logstash-8.12.2-amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		success "Successfully Installed $name"
	fi

	# install zabbix
	if [ ! -d "/usr/share/zabbix" ]; then
		local name="zabbix"
		wget https://repo.zabbix.com/zabbix/6.4/debian/pool/main/z/zabbix-release/zabbix-release_6.4-1+debian12_all.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb
		apt update;apt install -y zabbix-server-mysql zabbix-frontend-php zabbix-apache-conf zabbix-sql-scripts zabbix-agent
		mysql -u root -p -h localhost -e "create database zabbix character set utf8mb4 collate utf8mb4_bin;create user zabbix@localhost identified by 'password';grant all privileges on zabbix.* to zabbix@localhost;set global log_bin_trust_function_creators = 1;quit;"
		zcat /usr/share/zabbix-sql-scripts/mysql/server.sql.gz | mysql --default-character-set=utf8mb4 -uzabbix -p zabbix
		mysql -u root -p -h localhost -e "set global log_bin_trust_function_creators = 0;quit;"
		sed -i "s|DBPassword=password|DBPassword=unk12341234|g" /etc/zabbix/zabbix_server.conf
		systemctl restart zabbix-server zabbix-agent apache2
		systemctl enable zabbix-server zabbix-agent apache2
		success "Successfully Installed Zabbix -> http://$LAN/zabbix"
	fi


	echo -e "${YELLOW}# -------------------------------------------Isolate-Blue-Team--------------------------------------- #${RESET}"

	# install Repository Tools
	apt_installer openvpn wireguard 

	# install Python3 pip
	# isolate_pip=""
	pip_installer "Isolate" "Blue-Team" "$isolate_pip"

	# install Nodejs NPM
	# isolate_npm=""
	npm_installer "Isolate" "Blue-Team" "$isolate_npm"

	# install Ruby GEM
	# isolate_gem=""
	gem_installer "Isolate" "Blue-Team" "$isolate_gem"

	# install Golang
	isolate_golang="
go install github.com/casbin/casbin/v2@latest;ln -fs ~/go/bin/casbin /usr/bin/casbin"
	go_installer "Isolate" "Blue-Team" "$isolate_golang"

 	# install jumpserver
	if [ ! -d "/usr/share/jumpserver" ]; then
		local name="jumpserver"
		curl -sSL https://github.com/jumpserver/jumpserver/releases/latest/download/quick_start.sh | bash
		menu_entry "Isolate" "Blue-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

  	# install iamlive
	if [ ! -d "/usr/share/iamlive" ]; then
		local name="iamlive"
		wget https://github.com/iann0036/iamlive/releases/download/v1.1.15/iamlive-v1.1.15-linux-amd64.tar.gz -O /tmp/$name.tar.gz
  		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		menu_entry "Isolate" "Blue-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install guacamole (per https://guacamole.apache.org/doc/gug/guacamole-native.html and configuring-guacamole.html)
	if [ ! -d "/usr/share/guacamole" ]; then
		local name="guacamole"
		local guac_ver="1.5.5"
		# Build dependencies for guacamole-server (required: cairo, libjpeg-turbo, libpng, libtool, uuid; optional: freerdp, pango, libssh2, libvncserver for RDP/SSH/VNC)
		apt_installer libcairo2-dev libjpeg-turbo8-dev libpng-dev libtool-bin uuid-dev \
			libfreerdp2-dev libpango1.0-dev libssh2-1-dev libvncserver-dev libssl-dev libtelnet-dev
		# guacamole-server: build from source
		mkdir -p /usr/share/guacamole-server
		wget -q "https://archive.apache.org/dist/guacamole/${guac_ver}/source/guacamole-server-${guac_ver}.tar.gz" -O /tmp/guacamole-server.tar.gz
		tar --strip-components=1 -xzf /tmp/guacamole-server.tar.gz -C /usr/share/guacamole-server
		rm -f /tmp/guacamole-server.tar.gz
		cd /usr/share/guacamole-server
		./configure --with-init-dir=/etc/init.d --with-systemd-dir=/lib/systemd/system
		make -j"$(nproc)" && make install
		ldconfig
		# guacd must be started before Tomcat deploys the web app
		systemctl daemon-reload
		systemctl enable guacd
		systemctl start guacd
		# guacamole-client: deploy prebuilt .war to Tomcat (CATALINA_HOME/webapps)
		wget -q "https://archive.apache.org/dist/guacamole/${guac_ver}/binary/guacamole-${guac_ver}.war" -O /var/lib/tomcat10/webapps/guacamole.war
		# GUACAMOLE_HOME: /etc/guacamole (default) or ~/.guacamole of the user running Tomcat
		mkdir -p /etc/guacamole
		mkdir -p /usr/share/tomcat10/.guacamole
		cat > /etc/guacamole/guacamole.properties << 'GUACPROP'
guacd-hostname: localhost
guacd-port: 4822
user-mapping: /etc/guacamole/user-mapping.xml
GUACPROP
		ln -sf /etc/guacamole/guacamole.properties /usr/share/tomcat10/.guacamole/
		# user-mapping.xml: username (not userlocal), connection/param use name= (per configuring-guacamole.html)
		cat > /etc/guacamole/user-mapping.xml << EOF
<user-mapping>
    <authorize username="admin" password="password">
        <connection name="MyServer">
            <protocol>rdp</protocol>
            <param name="hostname">$LAN</param>
            <param name="port">3389</param>
        </connection>
    </authorize>
</user-mapping>
EOF
		ln -sf /etc/guacamole/user-mapping.xml /usr/share/tomcat10/.guacamole/
		systemctl restart tomcat10
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -------------------------------------------Deceive-Blue-Team--------------------------------------- #${RESET}"

	# install Repository Tools
	# apt_installer 

	# install Python3 pip
	deceive_pip="thug conpot honeypots heralding"
	pip_installer "Deceive" "Blue-Team" "$deceive_pip"

	# install Nodejs NPM
	# deceive_npm=""
	npm_installer "Deceive" "Blue-Team" "$deceive_npm"

	# install Ruby GEM
	# deceive_gem=""
	gem_installer "Deceive" "Blue-Team" "$deceive_gem"

	# install Golang
	# deceive_golang=""
	go_installer "Deceive" "Blue-Team" "$deceive_golang"

	# install honeytrap
	if [ ! -f "/usr/bin/honeytrap" ]; then
		local name="honeytrap"
		docker pull honeytrap/honeytrap
		cat > /usr/bin/$name << EOF
#!/bin/bash
docker run -p 8022:8022 honeytrap/honeytrap:latest "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Deceive" "Blue-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install cowrie
	if [ ! -f "/usr/bin/cowrie" ]; then
		local name="thug"
		docker pull cowrie/cowrie
		cat > /usr/bin/$name << EOF
#!/bin/bash
docker run -p 2222:2222 cowrie/cowrie:latest "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Deceive" "Blue-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install sshesame
	if [ ! -d "/usr/share/sshesame" ]; then
		local name="sshesame"
		mkdir -p /usr/share/$name
		wget https://github.com/jaksi/sshesame/releases/latest/download/sshesame-linux-amd64 -O /usr/share/$name/sshesame
		chmod +x /usr/share/$name/sshesame
		ln -fs /usr/share/$name/sshesame /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Detect" "Blue-Team" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install tpotce
	if [ ! -d "/home/${USERS}/tpotce" ]; then
		local name="tpotce"
		bash -c "$(curl -sL https://github.com/telekom-security/tpotce/raw/master/install.sh)"
		menu_entry "Deceive" "Blue-Team" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -------------------------------------------Evict-Blue-Team----------------------------------------- #${RESET}"

	# install Repository Tools
	# apt_installer 

	# install Python3 pip
	# evict_pip=""
	pip_installer "Evict" "Blue-Team" "$evict_pip"

	# install Nodejs NPM
	# evict_npm=""
	npm_installer "Evict" "Blue-Team" "$evict_npm"

	# install Ruby GEM
	# evict_gem=""
	gem_installer "Evict" "Blue-Team" "$evict_gem"

	# install Golang
	# evict_golang=""
	go_installer "Evict" "Blue-Team" "$evict_golang"

	exit
}

# security audit tools
security_audit()
{
	echo -e "${YELLOW}# ----------------------------Preliminary-Audit-Assessment-Security-Audit---------------------------- #${RESET}"

	# install Repository Tools
	apt_installer flawfinder afl++ gvm openvas lynis cppcheck findbugs sudo-rs ansible ansible-core auditd audispd-plugins 

	# install Python3 pip
	preliminary_audit_assessment_pip="google-generativeai scancode-toolkit mythril"
	pip_installer "Preliminary-Audit-Assessment" "Security-Audit" "$preliminary_audit_assessment_pip"

	# install Nodejs NPM
	preliminary_audit_assessment_npm="snyk @sandworm/audit"
	npm_installer "Preliminary-Audit-Assessment" "Security-Audit" "$preliminary_audit_assessment_npm"

	# install Ruby GEM
	preliminary_audit_assessment_gem="brakeman bundler-audit"
	gem_installer "Preliminary-Audit-Assessment" "Security-Audit" "$preliminary_audit_assessment_gem"

	# install Golang
	preliminary_audit_assessment_golang="
go install github.com/google/osv-scanner/cmd/osv-scanner@latest;ln -fs ~/go/bin/osv-scanner /usr/bin/osv-scanner
go install github.com/projectdiscovery/vulnx/v2/cmd/vulnx@latest;ln -fs ~/go/bin/vulnx /usr/bin/vulnx
go install github.com/go-delve/delve/cmd/dlv@latest;ln -fs ~/go/bin/dlv /usr/bin/dlv"
	go_installer "Preliminary-Audit-Assessment" "Security-Audit" "$preliminary_audit_assessment_golang"

	# install bearer
	if [ ! -f "/usr/local/bin/bearer" ]; then
		local name="bearer"
		wget https://github.com/Bearer/bearer/releases/download/v1.37.0/bearer_1.37.0_linux-amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		success "Successfully Installed $name"
	fi

	# install checkstyle
	if [ ! -d "/usr/share/checkstyle" ]; then
		local name="checkstyle"
		mkdir -p /usr/share/$name
		wget https://github.com/checkstyle/checkstyle/releases/latest/download/checkstyle-10.13.0-all.jar -O /usr/share/$name/checkstyle.jar
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;java -jar checkstyle.jar "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Preliminary-Audit-Assessment" "Security-Audit" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install aflplusplus
	if [ ! -d "/usr/share/afl" ]; then
		local name="afl"
		apt_installer llvm-dev python3-dev flex bison libglib2.0-dev libpixman-1-dev
		git clone https://github.com/AFLplusplus/AFLplusplus /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;make distrib;make install
		menu_entry "Preliminary-Audit-Assessment" "Security-Audit" "$name-cc" "$exec_shell ${name}-cc -h"
		success "Successfully Installed $name"
	fi

	# install vuls
	if [ ! -d "/usr/share/vuls" ]; then
		local name="vuls"
		mkdir -p /usr/share/$name
		wget https://github.com/future-architect/vuls/releases/download/v0.25.4/vuls_0.25.4_linux_amd64.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/vuls /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Preliminary-Audit-Assessment" "Security-Audit" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install vulhub
	if [ ! -d "/usr/share/vulhub" ]; then
		local name="vulhub"
		mkdir -p /usr/share/$name
		wget https://github.com/vulhub/vulhub/archive/master.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;ls "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Preliminary-Audit-Assessment" "Security-Audit" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install syzkaller
	if [ ! -d "/usr/share/syzkaller" ]; then
		local name="syzkaller"
		git clone https://github.com/google/syzkaller /usr/share/$name
		chmod 755 /usr/share/$name/*
		cd /usr/share/$name;make
		ln -fs /usr/share/$name/syzkaller/bin/linux_amd64/syz-fuzzer /usr/bin/syz-fuzzer
		ln -fs /usr/share/$name/syzkaller/bin/linux_amd64/syz-stress /usr/bin/syz-stress
		ln -fs /usr/share/$name/syzkaller/bin/linux_amd64/syz-executor /usr/bin/syz-executor
		chmod +x /usr/bin/syz-fuzzer;chmod +x /usr/bin/syz-stress;chmod +x /usr/bin/syz-executor
		menu_entry "Preliminary-Audit-Assessment" "Security-Audit" "syz-fuzzer" "$exec_shell 'syz-fuzzer -h'"
		success "Successfully Installed $name"
	fi

	# install honggfuzz
	if [ ! -d "/usr/share/honggfuzz" ]; then
		local name="honggfuzz"
		git clone https://github.com/google/honggfuzz /usr/share/$name
		chmod 755 /usr/share/$name/*;cd /usr/share/$name;make
		ln -fs /usr/share/$name/honggfuzz /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Preliminary-Audit-Assessment" "Security-Audit" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install cmder
	if [ ! -d "/usr/share/cmder" ]; then
		local name="cmder"
		mkdir -p /usr/share/$name
		wget https://github.com/cmderdev/cmder/releases/latest/download/cmder.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /usr/share/$name;rm -f /tmp/$name.zip
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;wine Cmder.exe "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Preliminary-Audit-Assessment" "Security-Audit" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install open-policy-agent
	if [ ! -d "/usr/share/opa" ]; then
		local name="opa"
		mkdir -p /usr/share/$name
		wget https://github.com/open-policy-agent/opa/releases/latest/download/opa_linux_amd64 -O /usr/share/$name/opa
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/opa /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Preliminary-Audit-Assessment" "Security-Audit" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# ------------------------------Planning-and-Preparation-Security-Audit------------------------------ #${RESET}"

	# install Repository Tools
	# apt_installer 

	# install Python3 pip
	# planning_and_preparation_pip=""
	pip_installer "Planning-and-Preparation" "Security-Audit" "$planning_and_preparation_pip"

	# install Nodejs NPM
	planning_and_preparation_npm="solidity-code-metrics"
	npm_installer "Planning-and-Preparation" "Security-Audit" "$planning_and_preparation_npm"

	# install Ruby GEM
	# planning_and_preparation_gem=""
	gem_installer "Planning-and-Preparation" "Security-Audit" "$planning_and_preparation_gem"

	# install Golang
	# planning_and_preparation_golang=""
	go_installer "Planning-and-Preparation" "Security-Audit" "$planning_and_preparation_golang"


	echo -e "${YELLOW}# ----------------------------Establishing-Audit-Objectives-Security-Audit--------------------------- #${RESET}"

	# install Repository Tools
	# apt_installer 

	# install Python3 pip
	# establishing_audit_objectives_pip=""
	pip_installer "Establishing-Audit-Objectives" "Security-Audit" "$establishing_audit_objectives_pip"

	# install Nodejs NPM
	# establishing_audit_objectives_npm=""
	npm_installer "Establishing-Audit-Objectives" "Security-Audit" "$establishing_audit_objectives_npm"

	# install Ruby GEM
	# establishing_audit_objectives_gem=""
	gem_installer "Establishing-Audit-Objectives" "Security-Audit" "$establishing_audit_objectives_gem"

	# install Golang
	# establishing_audit_objectives_golang=""
	go_installer "Establishing-Audit-Objectives" "Security-Audit" "$establishing_audit_objectives_golang"

	# install selefra
	if [ ! -d "/usr/share/selefra" ]; then
		local name="selefra"
		mkdir -p /usr/share/$name
		wget https://github.com/selefra/selefra/releases/latest/download/selefra_linux_amd64.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/selefra /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Preliminary-Audit-Assessment" "Security-Audit" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install wordpress
	if [ ! -d "/var/www/wordpress" ]; then
		local name="wordpress"
		service apache2 start;service mysql start
		wget https://wordpress.org/latest.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /var/www;rm -f /tmp/$name.zip
		chown -R www-data:www-data /var/www/$name;chmod -R 755 /var/www/$name
		cat > /etc/apache2/sites-available/$name.conf << EOF
<VirtualHost *:80>
    ServerAdmin admin@$name.local
    DocumentRoot /var/www/$name
    ServerName $name.local
    ServerAlias www.$name.local

    <Directory /var/www/$name>
        Options FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>

    ErrorLog \${APACHE_LOG_DIR}/$name_error.log
    CustomLog \${APACHE_LOG_DIR}/$name_access.log combined
</VirtualHost>
EOF
		cd /etc/apache2/sites-available
		a2ensite $name.conf;a2enmod rewrite
		systemctl restart apache2
		# hosts
		if ! grep -q "$name.local" /etc/hosts; then
			echo "127.0.0.1    $name.local" | tee -a /etc/hosts
		fi
		# Drop user and database
		mysql -f -s -u root -h localhost -e "DROP DATABASE IF EXISTS ${name}_db;DROP USER IF EXISTS '${name}_usr'@'localhost';CREATE DATABASE ${name}_db CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;CREATE USER '${name}_usr'@'localhost' IDENTIFIED BY '00980098';GRANT ALL PRIVILEGES ON ${name}_db.* TO '${name}_usr'@'localhost';FLUSH PRIVILEGES;"
		cat > /usr/bin/$name << EOF
#!/bin/bash
sudo service apache2 start;sudo service mysql start
firefox $name.local > /dev/null &
EOF
		chmod +x /usr/bin/$name
  		menu_entry "Preliminary-Audit-Assessment" "Security-Audit" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install joomla
	if [ ! -d "/var/www/joomla" ]; then
		local name="joomla"
		service apache2 start;service mysql start
		mkdir -p /var/www/$name
		wget https://downloads.joomla.org/cms/joomla5/5-1-2/Joomla_5-1-2-Stable-Full_Package.zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /var/www/$name;rm -f /tmp/$name.zip
		chown -R www-data:www-data /var/www/$name;chmod -R 755 /var/www/$name
		cat > /etc/apache2/sites-available/$name.conf << EOF
<VirtualHost *:80>
    ServerAdmin admin@$name.local
    DocumentRoot /var/www/$name
    ServerName $name.local
    ServerAlias www.$name.local

    <Directory /var/www/$name>
        Options FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>

    ErrorLog \${APACHE_LOG_DIR}/$name_error.log
    CustomLog \${APACHE_LOG_DIR}/$name_access.log combined
</VirtualHost>
EOF
		cd /etc/apache2/sites-available
		a2ensite $name.conf;a2enmod rewrite
		systemctl restart apache2
		# hosts
		if ! grep -q "$name.local" /etc/hosts; then
			echo "127.0.0.1    $name.local" | tee -a /etc/hosts
		fi
    		# Drop user and database
		mysql -f -s -u root -h localhost -e "DROP DATABASE IF EXISTS ${name}_db;DROP USER IF EXISTS '${name}_usr'@'localhost';CREATE DATABASE ${name}_db CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;CREATE USER '${name}_usr'@'localhost' IDENTIFIED BY '00980098';GRANT ALL PRIVILEGES ON ${name}_db.* TO '${name}_usr'@'localhost';FLUSH PRIVILEGES;"
		cat > /usr/bin/$name << EOF
#!/bin/bash
sudo service apache2 start;sudo service mysql start
firefox $name.local > /dev/null &
EOF
		chmod +x /usr/bin/$name
    		menu_entry "Preliminary-Audit-Assessment" "Security-Audit" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi

	# install drupal
	if [ ! -d "/var/www/drupal" ]; then
		local name="drupal"
		service apache2 start;service mysql start
		wget https://www.drupal.org/download-latest/zip -O /tmp/$name.zip
		unzip /tmp/$name.zip -d /var/www;rm -f /tmp/$name.zip
		mv -f /var/www/drupal-* /var/www/drupal
		chown -R www-data:www-data /var/www/$name;chmod -R 755 /var/www/$name
		cat > /etc/apache2/sites-available/$name.conf << EOF
<VirtualHost *:80>
    ServerAdmin admin@$name.local
    DocumentRoot /var/www/$name
    ServerName $name.local
    ServerAlias www.$name.local

    <Directory /var/www/$name>
        Options FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>

    ErrorLog \${APACHE_LOG_DIR}/$name_error.log
    CustomLog \${APACHE_LOG_DIR}/$name_access.log combined
</VirtualHost>
EOF
		cd /etc/apache2/sites-available
		a2ensite $name.conf;a2enmod rewrite
		systemctl restart apache2
		# hosts
		if ! grep -q "$name.local" /etc/hosts; then
			echo "127.0.0.1    $name.local" | tee -a /etc/hosts
		fi
		# Initialize MySQL
		mysql -f -s -u root -h localhost -e "DROP DATABASE IF EXISTS ${name}_db;DROP USER IF EXISTS '${name}_usr'@'localhost';CREATE DATABASE ${name}_db CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;CREATE USER '${name}_usr'@'localhost' IDENTIFIED BY '00980098';GRANT ALL PRIVILEGES ON ${name}_db.* TO '${name}_usr'@'localhost';FLUSH PRIVILEGES;"
		cat > /usr/bin/$name << EOF
#!/bin/bash
sudo service apache2 start;sudo service mysql start
firefox $name.local > /dev/null &
EOF
		chmod +x /usr/bin/$name
    		menu_entry "Preliminary-Audit-Assessment" "Security-Audit" "$name" "$exec_shell $name -h"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -------------------------------Performing-the-Review-Security-Audit-------------------------------- #${RESET}"

	# install Repository Tools
	# apt_installer 

	# install Python3 pip
	performing_the_review_pip="ruff"
	pip_installer "Performing-the-Review" "Security-Audit" "$performing_the_review_pip"

	# install Nodejs NPM
	# performing_the_review_npm=""
	npm_installer "Performing-the-Review" "Security-Audit" "$performing_the_review_npm"

	# install Ruby GEM
	performing_the_review_gem="rubocop"
	gem_installer "Performing-the-Review" "Security-Audit" "$performing_the_review_gem"

	# install Golang
	# performing_the_review_golang=""
	go_installer "Performing-the-Review" "Security-Audit" "$performing_the_review_golang"

	# install postman
	if [ ! -d "/usr/share/Postman" ]; then
		local name="Postman"
		mkdir -p /usr/share/$name
		wget https://dl.pstmn.io/download/latest/linux_64 -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/Postman /usr/bin/postman
		chmod +x /usr/bin/$name
		menu_entry "Web" "Penetration-Testing" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install graphql-playground
	if [ ! -d "/usr/share/graphql-playground" ]; then
		local name="graphql-playground"
		mkdir -p /usr/share/$name
		wget https://github.com/graphql/graphql-playground/releases/latest/download/graphql-playground-electron_1.8.10_amd64.deb -O /tmp/$name.deb
		chmod +x /tmp/$name.deb;dpkg -i /tmp/$name.deb;rm -f /tmp/$name.deb
		menu_entry "Performing-the-Review" "Security-Audit" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install driftctl
	if [ ! -d "/usr/share/driftctl" ]; then
		local name="driftctl"
		mkdir -p /usr/share/$name
		wget https://github.com/snyk/driftctl/releases/latest/download/driftctl_linux_amd64 -O /usr/share/$name/$name
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/$name /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Performing-the-Review" "Security-Audit" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install clairctl
	if [ ! -d "/usr/share/clairctl" ]; then
		local name="clairctl"
		mkdir -p /usr/share/$name
		wget https://github.com/jgsqware/clairctl/releases/latest/download/clairctl-linux-amd64 -O /usr/share/$name/$name
		chmod 755 /usr/share/$name/*
		ln -fs /usr/share/$name/$name /usr/bin/$name
		chmod +x /usr/bin/$name
		menu_entry "Performing-the-Review" "Security-Audit" "$name" "$exec_shell $name"
		success "Successfully Installed $name"
	fi

	# install clion
	if [ ! -d "/usr/share/clion" ]; then
		local name="clion"
		mkdir -p /usr/share/$name
		wget https://download-cdn.jetbrains.com/cpp/CLion-2024.1.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/bin/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/bin;bash clion.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Performing-the-Review" "Security-Audit" "$name" "/usr/bin/$name"
		success "Successfully Installed $name"
	fi

	# install phpstorm
	if [ ! -d "/usr/share/phpstorm" ]; then
		local name="phpstorm"
		mkdir -p /usr/share/$name
		wget https://download-cdn.jetbrains.com/webide/PhpStorm-2024.1.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/bin/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/bin;bash phpstorm.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Performing-the-Review" "Security-Audit" "$name" "/usr/bin/$name"
		success "Successfully Installed $name"
	fi

	# install goland
	if [ ! -d "/usr/share/goland" ]; then
		local name="goland"
		mkdir -p /usr/share/$name
		wget https://download-cdn.jetbrains.com/go/goland-2024.1.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/bin/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/bin;bash goland.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Performing-the-Review" "Security-Audit" "$name" "/usr/bin/$name"
		success "Successfully Installed $name"
	fi

	# install pycharm
	if [ ! -d "/usr/share/pycharm" ]; then
		local name="pycharm"
		mkdir -p /usr/share/$name
		wget https://download-cdn.jetbrains.com/python/pycharm-professional-2024.1.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/bin/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/bin;bash pycharm.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Performing-the-Review" "Security-Audit" "$name" "/usr/bin/$name"
		success "Successfully Installed $name"
	fi

	# install webstorm
	if [ ! -d "/usr/share/webstorm" ]; then
		local name="webstorm"
		mkdir -p /usr/share/$name
		wget https://download-cdn.jetbrains.com/webstorm/WebStorm-2024.1.tar.gz -O /tmp/$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/bin/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/bin;bash webstorm.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Performing-the-Review" "Security-Audit" "$name" "/usr/bin/$name"
		success "Successfully Installed $name"
	fi

	# install idea
	if [ ! -d "/usr/share/idea" ]; then
		local name="idea"
		mkdir -p /usr/share/$name
		wget https://download-cdn.jetbrains.com/idea/ideaIU-2024.1.tar.gz -O /tmp/IDE$name.tar.gz
		tar --strip-components=1 -xvf /tmp/$name.tar.gz -C /usr/share/$name;rm -f /tmp/$name.tar.gz
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name/bin;bash idea.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		menu_entry "Performing-the-Review" "Security-Audit" "$name" "/usr/bin/$name"
		success "Successfully Installed $name"
	fi


	echo -e "${YELLOW}# -----------------------------Preparing-the-Audit-Report-Security-Audit----------------------------- #${RESET}"

	# install Repository Tools
	# apt_installer 

	# install Python3 pip
	# preparing_the_audit_report_pip=""
	pip_installer "Preparing-the-Audit-Report" "Security-Audit" "$preparing_the_audit_report_pip"

	# install Nodejs NPM
	# preparing_the_audit_report_npm=""
	npm_installer "Preparing-the-Audit-Report" "Security-Audit" "$preparing_the_audit_report_npm"

	# install Ruby GEM
	# preparing_the_audit_report_gem=""
	gem_installer "Preparing-the-Audit-Report" "Security-Audit" "$preparing_the_audit_report_gem"

	# install Golang
	# preparing_the_audit_report_golang=""
	go_installer "Preparing-the-Audit-Report" "Security-Audit" "$preparing_the_audit_report_golang"


	echo -e "${YELLOW}# ------------------------------Issuing-the-Review-Report-Security-Audit----------------------------- #${RESET}"

	# install Repository Tools
	# apt_installer 

	# install Python3 pip
	# issuing_the_review_report_pip=""
	pip_installer "Issuing-the-Review-Report" "Security-Audit" "$issuing_the_review_report_pip"

	# install Nodejs NPM
	# issuing_the_review_report_npm=""
	npm_installer "Issuing-the-Review-Report" "Security-Audit" "$issuing_the_review_report_npm"

	# install Ruby GEM
	# issuing_the_review_report_gem=""
	gem_installer "Issuing-the-Review-Report" "Security-Audit" "$issuing_the_review_report_gem"

	# install Golang
	# issuing_the_review_report_golang=""
	go_installer "Issuing-the-Review-Report" "Security-Audit" "$issuing_the_review_report_golang"

	exit
}

# main menu
main()
{
	if [ -f /etc/os-release ]; then
		. /etc/os-release
		case "$ID" in
			kali)
				# exec env
				exec_shell="/usr/share/kali-menu/exec-in-shell"

				# debian repo added
				if ! grep -q "deb.debian.org/debian" /etc/apt/sources.list; then
					echo "deb http://deb.debian.org/debian bookworm main contrib non-free non-free-firmware" | tee -a /etc/apt/sources.list
					apt update
				fi

				# microsoft repo added
				if [ ! -f "/etc/apt/sources.list.d/vscode.list" ]; then
					wget -qO- https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor > packages.microsoft.gpg
					sudo install -o root -g root -m 644 packages.microsoft.gpg /etc/apt/trusted.gpg.d/
					rm -f packages.microsoft.gpg
					echo "deb [arch=amd64] https://packages.microsoft.com/repos/code stable main" | sudo tee /etc/apt/sources.list.d/vscode.list > /dev/null
					apt update
				fi

				;;
			ubuntu)
				# exec env
				exec_shell="/usr/share/ubuntu-menu/exec-in-shell"

				# debian repo added
				if ! grep -q "deb.debian.org/debian" /etc/apt/sources.list; then
					echo "deb http://deb.debian.org/debian bookworm main contrib non-free non-free-firmware" | tee -a /etc/apt/sources.list
					gpg --no-default-keyring --keyring /tmp/debian-archive.gpg --keyserver keyserver.ubuntu.com --recv-keys 648ACFD622F3D138 0E98404D386FA1D9 DCC9EFBF77E11517
					gpg --no-default-keyring --keyring /tmp/debian-archive.gpg --export | tee /etc/apt/trusted.gpg.d/debian-archive.gpg > /dev/null
					rm -f /tmp/debian-archive.gpg
					apt update
				fi

				# microsoft repo added
				if [ ! -f "/etc/apt/sources.list.d/vscode.list" ]; then
					wget -qO- https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor > packages.microsoft.gpg
					sudo install -o root -g root -m 644 packages.microsoft.gpg /etc/apt/trusted.gpg.d/
					rm -f packages.microsoft.gpg
					echo "deb [arch=amd64] https://packages.microsoft.com/repos/code stable main" | sudo tee /etc/apt/sources.list.d/vscode.list > /dev/null
					apt update
				fi

				# kali repo added
				if [ ! -f "/etc/apt/sources.list.d/kali.list" ]; then
					curl -fsSL https://archive.kali.org/archive-key.asc | tee /etc/apt/trusted.gpg.d/kali-archive-keyring.asc
					echo "deb http://http.kali.org/kali kali-rolling main non-free contrib" | tee /etc/apt/sources.list.d/kali.list
					apt-get -y install kali-archive-keyring
					apt update
				fi
    
				# install snap
				snap install powershell --classic;snap install rustup --classic

				;;
			*) error "Unsupported OS detected: $ID"
			;;
		esac

		# A working terminal-exec wrapper for the menu launchers: kali-menu's
		# exec-in-shell exists on a Kali XFCE desktop; on Ubuntu/GNOME or a
		# minimal install it does not, so fall back to a portable wrapper that
		# runs the command in the terminal and keeps the window open.
		if [ ! -x "$exec_shell" ]; then
			cat > /usr/local/bin/unk9vvn-exec-in-shell <<'WRAP'
#!/bin/bash
"$@"
echo
read -rp "Press Enter to close..."
WRAP
			chmod +x /usr/local/bin/unk9vvn-exec-in-shell
			exec_shell="/usr/local/bin/unk9vvn-exec-in-shell"
		fi

		# XFCE (Kali) uses the custom nested menu, so entries are scoped to XFCE.
		# On Ubuntu's default GNOME they must stay unscoped or they get hidden;
		# the tools then appear as searchable entries in the app grid.
		if [ "$ID" = "kali" ]; then
			menu_only_show_in="XFCE"
		else
			menu_only_show_in=""
		fi

		# Base packages across dev, virtualization, web, multimedia and desktop.
		# Installed one-by-one so a single broken or conflicting package cannot
		# abort the whole set (common on rolling Kali). python2 (removed from the
		# archives) and rustup (conflicts with the distro cargo/rustc) are omitted.
		APT_PACKAGES=(
		    build-essential g++ gcc clang cmake automake autoconf pkg-config
		    mingw-w64 golang qtchooser default-jdk
		    nodejs npm python3 python3-full python3-pip pypy3-venv
		    dotnet-sdk-6.0 mono-complete mono-devel rlwrap
		    docker.io docker-compose open-vm-tools
		    apache2 mariadb-server php tomcat10
		    imagemagick exiftool exiv2 pngcrush ffmpeg zipalign xxd
		    gnome-terminal apt-utils htop nload bleachbit remmina
		    filezilla thunderbird code cmatrix wine winetricks winbind
		    redis-tools p7zip p7zip-full rar zip
		)
		for pkg in "${APT_PACKAGES[@]}"; do
		    if apt-get install -qy "$pkg"; then
		        success "Installed $pkg"
		    else
		        warning "Skipped (unavailable or conflicting): $pkg"
		    fi
		done

		# install Python2 pip (only when a python2 interpreter is actually
		# present; python2 is gone from current archives, so this is normally
		# skipped instead of erroring out)
		if command -v python2.7 >/dev/null 2>&1 && [ ! -f "/usr/local/bin/pip2" ]; then
			wget https://bootstrap.pypa.io/pip/2.7/get-pip.py -O /tmp/get-pip.py;python2.7 /tmp/get-pip.py;rm -f /tmp/get-pip.py;apt reinstall -qy python3-pip
		fi

		# upgrade pips
		command -v pip2 >/dev/null 2>&1 && pip2 install --upgrade pip
		pip3 install --upgrade pip --break-system-packages

	fi

	# install linux-elite
	if [ ! -d "/usr/share/linux-elite" ]; then
		local name="linux-elite"
		mkdir -p /usr/share/$name
		curl -s -o /usr/share/$name/$name.sh https://raw.githubusercontent.com/unk9vvn/unk9vvn.github.io/main/linux-elite.sh
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;bash $name.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		success "Successfully Installed $name"
	elif [ "$(curl -s https://raw.githubusercontent.com/unk9vvn/unk9vvn.github.io/main/version | tr -d '[:space:]')" != "$ver" ]; then
		local name="linux-elite"
		curl -s -o /usr/share/$name/$name.sh https://raw.githubusercontent.com/unk9vvn/unk9vvn.github.io/main/linux-elite.sh
		chmod 755 /usr/share/$name/*
		cat > /usr/bin/$name << EOF
#!/bin/bash
cd /usr/share/$name;bash $name.sh "\$@"
EOF
		chmod +x /usr/bin/$name
		success "Successfully Updating $name"
		if bash -n /usr/share/$name/$name.sh 2>/dev/null; then
			bash /usr/share/$name/$name.sh
		else
			warning "Updated $name failed a syntax check (incomplete download?); not running it"
		fi
	fi
}


menu
main
logo

# menu entity
select opt in "Penetrating-Testing" "Red-Team" "ICS-Security" "Digital-Forensic" "Blue-Team" "Security-Audit" Exit
do
	case $opt in
		"Penetrating-Testing")
			info "Running Penetrating-Testing..."
			penetrating_testing
			;;
		"Red-Team")
			info "Running Red-Team..."
			red_team
			;;
		"ICS-Security")
			info "Running ICS-Security..."
			ics_security
			;;
		"Digital-Forensic")
			info "Running Digital-Forensic..."
			digital_forensic
			;;
		"Blue-Team")
			info "Running Blue-Team..."
			blue_team
			;;
		"Security-Audit")
			info "Running Security-Audit..."
			security_audit
			;;
		"Exit")
			info "Exiting..."
			exit 0
			;;
		*) error "invalid option...";;
	esac
done
