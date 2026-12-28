#!/usr/bin/env bash
# POC-001: Linux Security Audit Tool
# Purpose: Read-only baseline security checks.
# No system configuration is modified.

set -u
umask 077

REPORT_DIR="${PWD}/reports"
TIMESTAMP="$(date -u +'%Y%m%dT%H%M%SZ')"

mkdir -p "$REPORT_DIR"
REPORT="${REPORT_DIR}/linux-security-audit-${TIMESTAMP}.txt"

section() {
    echo
    echo "========== $1 =========="
}

{
    echo "LINUX SECURITY AUDIT REPORT"
    echo "Date (UTC): $(date -u)"
    echo "Hostname: $(hostname)"
    echo "Kernel: $(uname -r)"
    echo "User: $(id)"
    echo "================================"
} | tee "$REPORT"

section "1. Operating System" | tee -a "$REPORT"
if [ -r /etc/os-release ]; then
    grep -E '^(NAME|VERSION|PRETTY_NAME)=' /etc/os-release | tee -a "$REPORT"
else
    echo "OS information unavailable" | tee -a "$REPORT"
fi

section "2. Accounts with UID 0" | tee -a "$REPORT"
awk -F: '$3 == 0 {print $1 " UID=" $3}' /etc/passwd | tee -a "$REPORT"

section "3. SSH Configuration" | tee -a "$REPORT"
if [ -r /etc/ssh/sshd_config ]; then
    grep -Ei '^[[:space:]]*(PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|PermitEmptyPasswords|MaxAuthTries)[[:space:]]' \
        /etc/ssh/sshd_config | tee -a "$REPORT" || \
        echo "No explicit matching directives found" | tee -a "$REPORT"
else
    echo "SSH server configuration not available" | tee -a "$REPORT"
fi

if command -v sshd >/dev/null 2>&1; then
    echo "Effective SSH settings:" | tee -a "$REPORT"
    sshd -T 2>/dev/null |
        grep -Ei '^(permitrootlogin|passwordauthentication|pubkeyauthentication|permitemptypasswords|maxauthtries) ' |
        tee -a "$REPORT" || true
fi

section "4. Listening Network Ports" | tee -a "$REPORT"
if command -v ss >/dev/null 2>&1; then
    ss -tuln | tee -a "$REPORT"
else
    echo "ss utility unavailable" | tee -a "$REPORT"
fi

section "5. Firewall Status" | tee -a "$REPORT"
if command -v ufw >/dev/null 2>&1; then
    ufw status verbose 2>&1 | tee -a "$REPORT"
elif command -v firewall-cmd >/dev/null 2>&1; then
    firewall-cmd --state 2>&1 | tee -a "$REPORT"
else
    echo "UFW/firewalld command unavailable; inspect other firewall frameworks if used." |
        tee -a "$REPORT"
fi

section "6. Kernel Security Parameters" | tee -a "$REPORT"
for key in \
    kernel.randomize_va_space \
    kernel.kptr_restrict \
    kernel.dmesg_restrict \
    fs.protected_hardlinks \
    fs.protected_symlinks
do
    value="$(sysctl -n "$key" 2>/dev/null || echo UNKNOWN)"
    echo "$key = $value" | tee -a "$REPORT"
done

section "7. Package Manager" | tee -a "$REPORT"
if command -v apt-get >/dev/null 2>&1; then
    echo "APT detected. For pending updates, separately run:" | tee -a "$REPORT"
    echo "sudo apt update && apt list --upgradable" | tee -a "$REPORT"
elif command -v dnf >/dev/null 2>&1; then
    echo "DNF detected. Review updates using: sudo dnf check-update" | tee -a "$REPORT"
elif command -v yum >/dev/null 2>&1; then
    echo "YUM detected. Review updates using: sudo yum check-update" | tee -a "$REPORT"
else
    echo "Package manager not identified" | tee -a "$REPORT"
fi

section "8. Audit Summary" | tee -a "$REPORT"
echo "Review unexpected UID 0 accounts, SSH exposure, listening ports," |
    tee -a "$REPORT"
echo "firewall policy and kernel parameter values." | tee -a "$REPORT"
echo "This report is an educational baseline, not a compliance certification." |
    tee -a "$REPORT"

echo
echo "Audit completed."
echo "Report: $REPORT"
echo "No system settings were modified."
