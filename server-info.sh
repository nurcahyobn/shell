
#!/usr/bin/env bash

# ==========================================
# SERVER INFORMATION / QUICK AUDIT
# Compatible: Ubuntu / Debian
# ==========================================

set -u

line() {
    printf '%s\n' "--------------------------------------------------"
}

section() {
    echo
    line
    echo " $1"
    line
}

echo "SERVER INFORMATION REPORT"
echo "Generated: $(date '+%Y-%m-%d %H:%M:%S %Z')"

section "HOSTNAME & OPERATING SYSTEM"
hostnamectl 2>/dev/null || hostname
cat /etc/os-release 2>/dev/null | grep -E '^(PRETTY_NAME|VERSION_ID)='
echo "Kernel       : $(uname -r)"
echo "Architecture : $(uname -m)"
echo "Uptime       : $(uptime -p 2>/dev/null || uptime)"

section "VIRTUALIZATION"
systemd-detect-virt 2>/dev/null || echo "Unknown"
echo "Hypervisor   : $(systemd-detect-virt --vm 2>/dev/null || echo Unknown)"
echo "KVM device   :"
ls -l /dev/kvm 2>/dev/null || echo "Not available"

section "CPU"
lscpu 2>/dev/null | grep -E \
'^(Architecture|CPU\(s\)|Model name|Thread|Core|Socket|Virtualization):'

section "MEMORY"
free -h

section "STORAGE"
lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINTS
echo
df -hT

section "NETWORK"
ip -br addr 2>/dev/null
echo
ip route 2>/dev/null
echo
echo "Public IP:"
curl -4 -s --max-time 5 https://api.ipify.org || echo "Unable to detect"

section "LISTENING PORTS"
ss -tulpn 2>/dev/null

section "SSH CONFIGURATION"
sshd -T 2>/dev/null | grep -E \
'^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|allowtcpforwarding) ' \
|| echo "Unable to read SSH effective configuration"

section "FIREWALL"
if command -v ufw >/dev/null 2>&1; then
    ufw status verbose
else
    echo "UFW not installed"
fi

section "RUNNING SERVICES"
systemctl list-units --type=service --state=running --no-pager 2>/dev/null

section "DOCKER"
if command -v docker >/dev/null 2>&1; then
    docker version --format 'Docker: {{.Server.Version}}' 2>/dev/null
    docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
else
    echo "Docker not installed"
fi

section "DISK INODES"
df -ih

section "FAILED SYSTEMD SERVICES"
systemctl --failed --no-pager 2>/dev/null

section "END OF REPORT"
echo "Server audit completed."
