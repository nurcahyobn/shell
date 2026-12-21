#!/usr/bin/env bash
#
# lockdown_users.sh
# ------------------
# Menonaktifkan SEMUA user login di server kecuali user yang di-whitelist
# (default: jpkm_brida + root). Dibuat untuk skenario: admin sudah membuat
# akses baru untuk jpkm_brida, dan semua user lama harus langsung dimatikan
# aksesnya (password login, key login, maupun sesi yang sedang aktif).
#
# AMAN secara desain:
#   - Default jalan dalam mode DRY-RUN (tidak mengubah apa pun), tampilkan
#     dulu apa yang AKAN dilakukan.
#   - User sistem (UID < 1000), root, dan user di whitelist TIDAK disentuh.
#   - Setiap aksi dicatat ke log file.
#
# Jalankan:
#   sudo ./lockdown_users.sh            # dry-run, cuma preview
#   sudo ./lockdown_users.sh --apply    # eksekusi beneran
#
# Whitelist bisa ditambah lewat variabel KEEP_USERS di bawah, atau via
# argumen: sudo ./lockdown_users.sh --apply --keep user1 --keep user2

set -euo pipefail

LOG_FILE="/var/log/lockdown_users.log"
APPLY=false
KEEP_USERS=("jpkm_brida" "root")

log() {
    local msg="[$(date '+%Y-%m-%d %H:%M:%S')] $*"
    echo "$msg" | tee -a "$LOG_FILE"
}

# --- Parse argumen ---
while [[ $# -gt 0 ]]; do
    case "$1" in
        --apply)
            APPLY=true
            shift
            ;;
        --keep)
            KEEP_USERS+=("$2")
            shift 2
            ;;
        *)
            echo "Argumen tidak dikenal: $1"
            exit 1
            ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "Script ini harus dijalankan sebagai root (sudo)."
    exit 1
fi

log "===== Mulai lockdown_users.sh (mode: $([ "$APPLY" = true ] && echo APPLY || echo DRY-RUN)) ====="
log "Whitelist user yang TIDAK akan disentuh: ${KEEP_USERS[*]}"

is_whitelisted() {
    local u="$1"
    for w in "${KEEP_USERS[@]}"; do
        [[ "$u" == "$w" ]] && return 0
    done
    return 1
}

# --- Ambil daftar user "manusia" (UID >= 1000, punya login shell valid) ---
mapfile -t ALL_USERS < <(awk -F: '($3>=1000) && ($7!~/(nologin|false)$/) {print $1}' /etc/passwd)

# Tambahkan juga user yang UID-nya >=1000 tapi shell-nya sudah nologin,
# supaya tetap di-expire/lock kalau belum di-lock (jaga-jaga).
mapfile -t ALL_USERS_INCL_NOLOGIN < <(awk -F: '($3>=1000){print $1}' /etc/passwd)

TARGET_USERS=()
for u in "${ALL_USERS_INCL_NOLOGIN[@]}"; do
    if ! is_whitelisted "$u"; then
        TARGET_USERS+=("$u")
    fi
done

if [[ ${#TARGET_USERS[@]} -eq 0 ]]; then
    log "Tidak ada user lain yang perlu dinonaktifkan. Selesai."
    exit 0
fi

log "User yang akan DINONAKTIFKAN: ${TARGET_USERS[*]}"

for u in "${TARGET_USERS[@]}"; do
    log "--- Memproses user: $u ---"

    if [[ "$APPLY" = false ]]; then
        log "[DRY-RUN] usermod -L $u              # kunci password"
        log "[DRY-RUN] usermod -e 1 $u            # expire akun (tanggal 1970, langsung expired)"
        log "[DRY-RUN] usermod -s /usr/sbin/nologin $u   # ganti shell jadi nologin"
        log "[DRY-RUN] mv ~$u/.ssh/authorized_keys -> authorized_keys.disabled  # matikan key login"
        log "[DRY-RUN] pkill -KILL -u $u           # putuskan sesi SSH yang masih aktif"
        continue
    fi

    # 1. Kunci password (tidak bisa login pakai password sama sekali)
    usermod -L "$u" 2>/dev/null || true

    # 2. Expire akun (paling tegas — walau ada key valid, PAM akan menolak
    #    karena akun dianggap sudah expired)
    usermod -e 1 "$u" 2>/dev/null || true

    # 3. Ganti shell jadi nologin, supaya walau ada cara masuk (su, cron, dll)
    #    tidak dapat shell interaktif
    if command -v nologin >/dev/null 2>&1; then
        NOLOGIN_PATH="$(command -v nologin)"
    else
        NOLOGIN_PATH="/usr/sbin/nologin"
    fi
    usermod -s "$NOLOGIN_PATH" "$u" 2>/dev/null || true

    # 4. Matikan public-key login dengan merename authorized_keys
    HOME_DIR=$(getent passwd "$u" | cut -d: -f6)
    if [[ -n "$HOME_DIR" && -f "$HOME_DIR/.ssh/authorized_keys" ]]; then
        mv -f "$HOME_DIR/.ssh/authorized_keys" "$HOME_DIR/.ssh/authorized_keys.disabled_$(date +%s)" 2>/dev/null || true
        log "Authorized_keys $u dinonaktifkan."
    fi

    # 5. Putuskan paksa semua sesi/proses user ini yang sedang berjalan
    #    (termasuk sesi SSH yang sedang login sekarang)
    if pgrep -u "$u" >/dev/null 2>&1; then
        pkill -KILL -u "$u" 2>/dev/null || true
        log "Sesi aktif milik $u diputus paksa."
    fi

    log "User $u selesai dinonaktifkan."
done

# --- Langkah paling penting & paling cepat: kunci di level sshd ---
# Ini yang membuat efeknya INSTAN untuk semua metode (password & key),
# tanpa bergantung urutan proses per-user di atas.
SSHD_CONFIG="/etc/ssh/sshd_config"
ALLOW_LINE="AllowUsers ${KEEP_USERS[*]}"

if [[ "$APPLY" = false ]]; then
    log "[DRY-RUN] Akan menambahkan/memperbarui baris di $SSHD_CONFIG:"
    log "[DRY-RUN]   $ALLOW_LINE"
    log "[DRY-RUN] lalu: systemctl reload sshd"
else
    if grep -q '^AllowUsers' "$SSHD_CONFIG"; then
        sed -i "s/^AllowUsers.*/$ALLOW_LINE/" "$SSHD_CONFIG"
    else
        echo "$ALLOW_LINE" >> "$SSHD_CONFIG"
    fi
    sshd -t && systemctl reload sshd
    log "sshd_config diperbarui -> hanya ${KEEP_USERS[*]} yang boleh SSH. sshd di-reload."
fi

log "===== Selesai ====="
if [[ "$APPLY" = false ]]; then
    log "Ini baru DRY-RUN. Jalankan ulang dengan '--apply' untuk eksekusi beneran."
fi
