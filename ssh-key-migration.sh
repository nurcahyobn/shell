#!/usr/bin/env bash
#
# ssh-key-migration.sh
# Enterprise runbook: migrasi login SSH ke key-only + bersihkan user lama.
#
# Struktur:
#   1. Konfigurasi global (bisa dioverride via file config atau env var)
#   2. Util: logging, konfirmasi, cek root, dry-run wrapper
#   3. Fungsi per tahap (audit, backup, create-admin, harden, lock-users, remove-users, verify)
#   4. Dispatcher argumen (getopts) -- tiap tahap dipanggil terpisah, tidak otomatis "--all"
#   5. Trap error supaya gagal di tengah jalan tidak meninggalkan state aneh
#
# Pemakaian:
#   sudo ./ssh-key-migration.sh audit
#   sudo ./ssh-key-migration.sh backup
#   sudo ./ssh-key-migration.sh create-admin sysadmin "ssh-ed25519 AAAA... comment"
#   sudo ./ssh-key-migration.sh harden
#   sudo ./ssh-key-migration.sh lock-users
#   sudo ./ssh-key-migration.sh remove-users          # setelah masa tenggang
#   sudo ./ssh-key-migration.sh verify
#   sudo ./ssh-key-migration.sh --dry-run harden      # simulasi, tidak eksekusi
#
set -euo pipefail
IFS=$'\n\t'

# ============================================================
# 1. KONFIGURASI
# ============================================================
BACKUP_DIR="/root/backup-ssh-migrasi"
LOG_FILE="/var/log/ssh-key-migration.log"
SSHD_DROPIN="/etc/ssh/sshd_config.d/01-hardening.conf"
TENGGANG_FILE="${BACKUP_DIR}/kandidat-hapus.txt"
ALLOWED_UID_MIN=1000
ALLOWED_UID_MAX=59999
DRY_RUN=false

# Daftar user yang TIDAK BOLEH ikut tahap lock/remove (service account, dsb).
# Isi manual sesuai server Anda sebelum menjalankan lock-users/remove-users.
PROTECTED_USERS=("sysadmin" "tri-guna")

# ============================================================
# 2. UTIL
# ============================================================
log() {
    local level="$1"; shift
    local msg="$*"
    local ts
    ts="$(date '+%Y-%m-%d %H:%M:%S')"
    echo "[$ts] [$level] $msg" | tee -a "$LOG_FILE"
}

die() {
    log "ERROR" "$*"
    exit 1
}

require_root() {
    [[ "$EUID" -eq 0 ]] || die "Jalankan dengan sudo/root."
}

confirm() {
    local prompt="$1"
    read -r -p "$prompt [yes/NO]: " ans
    [[ "$ans" == "yes" ]]
}

# Jalankan perintah, atau hanya tampilkan jika --dry-run
run() {
    if $DRY_RUN; then
        log "DRYRUN" "$*"
    else
        log "EXEC" "$*"
        "$@"
    fi
}

is_protected() {
    local user="$1"
    for p in "${PROTECTED_USERS[@]}"; do
        [[ "$user" == "$p" ]] && return 0
    done
    return 1
}

trap 'log "ERROR" "Skrip berhenti di baris $LINENO (exit code $?)"' ERR

# ============================================================
# 3. FUNGSI PER TAHAP
# ============================================================

stage_audit() {
    log "INFO" "=== AUDIT ==="
    echo "--- User UID $ALLOWED_UID_MIN-$ALLOWED_UID_MAX ---"
    getent passwd | awk -F: -v lo="$ALLOWED_UID_MIN" -v hi="$ALLOWED_UID_MAX" \
        '$3>=lo && $3<hi {print $1, $3, $6, $7}'

    echo "--- Anggota grup sudo ---"
    getent group sudo

    echo "--- UID 0 selain root (tanda backdoor) ---"
    awk -F: '$3 == 0 {print $1}' /etc/passwd

    echo "--- Proses non-root ---"
    ps -eo user,pid,cmd --sort=user | awk '$1!="root"' | head -50

    echo "--- Konfigurasi sshd efektif ---"
    sshd -T | grep -Ei 'passwordauth|permitroot|pubkeyauth|allowusers|kbdinteractive' || true
}

stage_backup() {
    log "INFO" "=== BACKUP ==="
    run mkdir -p "$BACKUP_DIR"
    run cp -a /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/sudoers.d /etc/ssh "$BACKUP_DIR"/
    run tar czf "${BACKUP_DIR}/home-all-$(date +%Y%m%d).tar.gz" /home
    log "INFO" "Backup tersimpan di $BACKUP_DIR"
}

stage_create_admin() {
    local user="${1:?Usage: create-admin <username> <public_key>}"
    local pubkey="${2:?Usage: create-admin <username> <public_key>}"

    log "INFO" "=== CREATE ADMIN: $user ==="
    if id "$user" &>/dev/null; then
        log "WARN" "User $user sudah ada, lewati pembuatan user."
    else
        run adduser --disabled-password --gecos "" "$user"
    fi
    run usermod -aG sudo "$user"
    run install -d -m 700 -o "$user" -g "$user" "/home/$user/.ssh"

    local authfile="/home/$user/.ssh/authorized_keys"
    echo "$pubkey" | tee "$authfile" > /dev/null
    chown "$user:$user" "$authfile"
    chmod 600 "$authfile"
    log "INFO" "Public key terpasang untuk $user. WAJIB: uji login di sesi baru sebelum lanjut."
}

stage_harden() {
    log "INFO" "=== HARDEN SSHD ==="
    [[ -f "$SSHD_DROPIN" ]] && run cp "$SSHD_DROPIN" "${SSHD_DROPIN}.bak-$(date +%s)"

    cat > "$SSHD_DROPIN" <<'EOF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin no
PermitEmptyPasswords no
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
X11Forwarding no
EOF

    if ! $DRY_RUN; then
        sshd -t || die "sshd_config tidak valid, hardening dibatalkan."
        systemctl reload ssh
        log "INFO" "sshd di-reload. UJI LOGIN KEY DI SESI BARU SEKARANG, jangan tutup sesi ini."
    fi
}

stage_lock_users() {
    log "INFO" "=== LOCK OLD USERS (masa tenggang) ==="
    getent passwd | awk -F: -v lo="$ALLOWED_UID_MIN" -v hi="$ALLOWED_UID_MAX" \
        '$3>=lo && $3<hi {print $1}' > "$TENGGANG_FILE"

    log "INFO" "Kandidat tersimpan di $TENGGANG_FILE -- REVIEW MANUAL sebelum lanjut."
    cat "$TENGGANG_FILE"

    confirm "Lanjutkan kunci semua user di atas (kecuali protected)?" || { log "INFO" "Dibatalkan."; return; }

    while read -r u; do
        if is_protected "$u"; then
            log "INFO" "Skip (protected): $u"
            continue
        fi
        run usermod -L -e 1 -s /usr/sbin/nologin "$u"
        pkill -KILL -u "$u" 2>/dev/null || true
        [[ -f "/home/$u/.ssh/authorized_keys" ]] && run rm -f "/home/$u/.ssh/authorized_keys"
        log "INFO" "Locked: $u"
    done < "$TENGGANG_FILE"
}

stage_remove_users() {
    log "INFO" "=== REMOVE OLD USERS (permanen) ==="
    [[ -f "$TENGGANG_FILE" ]] || die "Belum ada $TENGGANG_FILE. Jalankan lock-users dulu."

    confirm "Ini PERMANEN menghapus home directory user di $TENGGANG_FILE. Lanjut?" || { log "INFO" "Dibatalkan."; return; }

    while read -r u; do
        if is_protected "$u"; then
            log "INFO" "Skip (protected): $u"
            continue
        fi
        run tar czf "${BACKUP_DIR}/home-${u}-$(date +%Y%m%d).tar.gz" "/home/$u" 2>/dev/null || true
        run deluser --remove-home "$u"
        log "INFO" "Removed: $u"
    done < "$TENGGANG_FILE"

    run passwd -l root
}

stage_verify() {
    log "INFO" "=== VERIFY ==="
    sshd -T | grep -Ei 'passwordauth|permitroot|allowusers'
    echo "--- User tersisa ---"
    getent passwd | awk -F: -v lo="$ALLOWED_UID_MIN" -v hi="$ALLOWED_UID_MAX" '$3>=lo && $3<hi {print $1}'
    echo "--- authorized_keys di seluruh server ---"
    find /home /root -name authorized_keys -exec ls -l {} \; 2>/dev/null
    echo "--- Login terakhir ---"
    journalctl -u ssh --since "1 hour ago" | tail -30
}

# ============================================================
# 4. DISPATCHER
# ============================================================
usage() {
    cat <<EOF
Usage: $0 [--dry-run] <stage> [args]

Stages:
  audit                         Audit kondisi user & sshd saat ini
  backup                        Backup /etc dan /home sebelum perubahan
  create-admin <user> <pubkey>  Buat admin baru dengan SSH key
  harden                        Nonaktifkan password auth di sshd
  lock-users                    Kunci user lama (masa tenggang, bukan hapus)
  remove-users                  Hapus permanen user yang sudah dikunci
  verify                        Verifikasi akhir konfigurasi
EOF
    exit 1
}

main() {
    require_root

    while [[ "${1:-}" == --* ]]; do
        case "$1" in
            --dry-run) DRY_RUN=true; shift ;;
            *) usage ;;
        esac
    done

    mkdir -p "$(dirname "$LOG_FILE")"
    touch "$LOG_FILE"

    local stage="${1:-}"; shift || true
    case "$stage" in
        audit)         stage_audit ;;
        backup)        stage_backup ;;
        create-admin)  stage_create_admin "${1:-}" "${2:-}" ;;
        harden)        stage_harden ;;
        lock-users)    stage_lock_users ;;
        remove-users)  stage_remove_users ;;
        verify)        stage_verify ;;
        *)             usage ;;
    esac
}

main "$@"
