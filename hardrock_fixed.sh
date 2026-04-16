#!/bin/bash
# ============================================================
#  Lynis Hardening Script dengan Rollback & Change Report
#  Dinas Komunikasi dan Informatika Provinsi Jawa Barat
#
#  Kondisi sistem:
#  - Ubuntu Server (cloud worker)
#  - Cloud security group aktif
#  - PAM third party aktif (auth complexity dilewati)
#  - Akun lokal: root + service accounts
#
#  Fitur:
#  - Backup otomatis sebelum setiap perubahan
#  - Rollback per section atau semua sekaligus
#  - Laporan perubahan (sebelum vs sesudah)
#  - Dry-run mode (simulasi tanpa perubahan nyata)
#
#  PENTING: Jalankan sebagai root. Test di non-production dulu.
#
#  Changelog:
#  - [FIX] UFW: tambah ADDITIONAL_UFW_PORTS + deteksi port aktif
#  - [FIX] dist-upgrade: simulate dulu + konfirmasi interaktif
#  - [FIX] ip_forward: skip jika container runtime terdeteksi
#  - [FIX] harden_ssh: hapus duplikat entry setelah sed
#  - [FIX] find compiler: grouping parentheses (-o operator)
#  - [FIX] Compiler restriction: prompt konfirmasi dulu
#  - [FIX] rkhunter --update: cek konektivitas internet dulu
#  - [FIX] update-initramfs: dilewati (tidak relevan di cloud)
#  - [FIX] Rollback: warning bahwa packages tidak di-uninstall
#  - [FIX] basename: quoting konsisten
#  - [FIX] lsof: ganti grep deleted dengan parameter +L1 agar jauh lebih cepat
# ============================================================

set -euo pipefail

# ── Warna ──────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
NC='\033[0m'

# ── Path & variabel global ──────────────────────────────────
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
LOGFILE="/var/log/hardening_diskominfo_${TIMESTAMP}.log"
BACKUP_DIR="/root/hardening_backup_${TIMESTAMP}"
CHANGES_LOG="${BACKUP_DIR}/changes_report.log"
ROLLBACK_MANIFEST="${BACKUP_DIR}/rollback_manifest.txt"
DRY_RUN=false

# ── [FIX] Konfigurasi UFW: port tambahan worker ────────────
# Tambahkan port yang dibutuhkan worker ini sebelum UFW diaktifkan.
# Contoh: "8080/tcp" "9100/tcp" "443/tcp"
# Kosongkan array jika tidak ada port tambahan.
ADDITIONAL_UFW_PORTS=(
    # "8080/tcp"   # HTTP app
    # "9100/tcp"   # Node Exporter (Prometheus)
    # "443/tcp"    # HTTPS
)

# ── Logger ──────────────────────────────────────────────────
log()    { echo -e "${GREEN}[OK]${NC}    $1" | tee -a "$LOGFILE"; }
warn()   { echo -e "${YELLOW}[WARN]${NC}  $1" | tee -a "$LOGFILE"; }
info()   { echo -e "${BLUE}[INFO]${NC}  $1" | tee -a "$LOGFILE"; }
err()    { echo -e "${RED}[ERR]${NC}    $1" | tee -a "$LOGFILE"; }
change() { echo -e "${MAGENTA}[CHANGE]${NC} $1" | tee -a "$LOGFILE" | tee -a "$CHANGES_LOG"; }
dryrun() { echo -e "${CYAN}[DRYRUN]${NC} $1" | tee -a "$LOGFILE"; }

# ── Catat perubahan sebelum & sesudah ──────────────────────
record_change() {
    local label="$1"
    local before="$2"
    local after="$3"
    {
        echo "──────────────────────────────────────────"
        echo "  Perubahan : $label"
        echo "  Sebelum   : $before"
        echo "  Sesudah   : $after"
        echo "  Waktu     : $(date '+%Y-%m-%d %H:%M:%S')"
    } >> "$CHANGES_LOG"
    change "$label  |  $before  →  $after"
}

# ── Daftarkan file ke manifest rollback ────────────────────
register_backup() {
    local original_path="$1"
    local backup_path="$2"
    echo "${original_path}|${backup_path}" >> "$ROLLBACK_MANIFEST"
}

# ── Backup satu file dan daftarkan ke manifest ─────────────
backup_file() {
    local src="$1"
    local dest_name="${2:-$(basename "$src")}"
    local section="${3:-general}"
    if [[ -f "$src" ]]; then
        local dest="${BACKUP_DIR}/${section}_${dest_name}"
        cp "$src" "$dest"
        register_backup "$src" "$dest"
        info "Backup: $src → $dest"
    fi
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo "Script harus dijalankan sebagai root."
        exit 1
    fi
}

init_dirs() {
    mkdir -p "$BACKUP_DIR"
    touch "$LOGFILE" "$CHANGES_LOG" "$ROLLBACK_MANIFEST"
    {
        echo "============================================================"
        echo "  LAPORAN PERUBAHAN - Diskominfo Jabar"
        echo "  Tanggal : $(date '+%Y-%m-%d %H:%M:%S')"
        echo "  Host    : $(hostname)"
        echo "  Mode    : $( $DRY_RUN && echo 'DRY-RUN' || echo 'LIVE' )"
        echo "============================================================"
        echo ""
    } >> "$CHANGES_LOG"
}

# ============================================================
# ROLLBACK ENGINE
# ============================================================
rollback_section() {
    local section_filter="${1:-}"

    if [[ ! -f "$ROLLBACK_MANIFEST" ]]; then
        err "Manifest rollback tidak ditemukan: $ROLLBACK_MANIFEST"
        return 1
    fi

    # [FIX] Ingatkan operator bahwa rollback packages tidak uninstall
    warn "============================================================"
    warn "CATATAN ROLLBACK:"
    warn "  Rollback hanya MEMULIHKAN CONFIG FILE ke kondisi semula."
    warn "  Package yang diinstall (fail2ban, auditd, aide, dll)"
    warn "  TIDAK di-uninstall secara otomatis."
    warn "  Jika perlu, jalankan manual: apt-get remove <package>"
    warn "============================================================"
    echo ""

    info "Memulai rollback${section_filter:+ section: $section_filter}..."
    local count=0

    while IFS='|' read -r original backup; do
        if [[ -n "$section_filter" ]] && \
           [[ "$backup" != *"/${section_filter}_"* ]]; then
            continue
        fi
        if [[ -f "$backup" ]]; then
            cp "$backup" "$original"
            log "Dipulihkan: $original"
            (( count++ )) || true
        else
            warn "File backup tidak ada: $backup"
        fi
    done < "$ROLLBACK_MANIFEST"

    # Reload service yang terdampak
    if [[ -z "$section_filter" ]] || [[ "$section_filter" == "ssh" ]]; then
        sshd -t 2>/dev/null && systemctl reload sshd 2>/dev/null && \
            log "sshd direload." || warn "Reload sshd gagal."
    fi

    if [[ -z "$section_filter" ]] || [[ "$section_filter" == "kernel" ]]; then
        rm -f /etc/sysctl.d/99-hardening-diskominfo.conf 2>/dev/null || true
        sysctl --system >> "$LOGFILE" 2>&1 && log "sysctl dipulihkan." || true
        for proto in dccp sctp rds tipc usb-storage; do
            rm -f "/etc/modprobe.d/disable-${proto}.conf" 2>/dev/null || true
        done
        log "Modprobe blacklist dihapus."
    fi

    if [[ -z "$section_filter" ]] || [[ "$section_filter" == "audit" ]]; then
        rm -f /etc/audit/rules.d/hardening-diskominfo.rules 2>/dev/null && \
            systemctl restart auditd 2>/dev/null || true
        log "Audit rules dihapus."
    fi

    echo ""
    log "Rollback selesai. $count file dipulihkan."
    warn "Reboot mungkin diperlukan untuk menerapkan perubahan kernel."
}

menu_rollback() {
    local backups=()
    while IFS= read -r -d '' d; do
        backups+=("$d")
    done < <(find /root -maxdepth 1 -name "hardening_backup_*" -type d -print0 2>/dev/null | sort -z)

    if [[ ${#backups[@]} -eq 0 ]]; then
        err "Tidak ada backup hardening ditemukan di /root."
        return 1
    fi

    echo ""
    echo -e "${CYAN}  Backup tersedia:${NC}"
    local i=1
    for b in "${backups[@]}"; do
        local ts
        ts=$(basename "$b" | sed 's/hardening_backup_//')
        echo "  $i) $b  ($(date -d "${ts:0:8} ${ts:9:2}:${ts:11:2}:${ts:13:2}" '+%d %b %Y %H:%M:%S' 2>/dev/null || echo "$ts"))"
        (( i++ )) || true
    done
    echo ""
    read -rp "  Pilih backup [1-${#backups[@]}]: " BNUM
    local selected="${backups[$((BNUM-1))]}"

    if [[ ! -d "$selected" ]]; then
        err "Pilihan tidak valid."
        return 1
    fi

    ROLLBACK_MANIFEST="${selected}/rollback_manifest.txt"
    LOGFILE="${selected}/rollback_$(date +%Y%m%d_%H%M%S).log"
    touch "$LOGFILE"

    echo ""
    echo -e "${CYAN}  Pilih scope rollback:${NC}"
    echo "  1) Semua section sekaligus"
    echo "  2) SSH saja"
    echo "  3) Kernel & sysctl saja"
    echo "  4) Auth / login.defs saja"
    echo "  5) Banner saja"
    echo "  6) Auditing saja"
    echo ""
    read -rp "  Pilih [1-6]: " SCOPE

    case "$SCOPE" in
        1) rollback_section "" ;;
        2) rollback_section "ssh" ;;
        3) rollback_section "kernel" ;;
        4) rollback_section "auth" ;;
        5) rollback_section "banner" ;;
        6) rollback_section "audit" ;;
        *) err "Pilihan tidak valid." ;;
    esac
}

# ============================================================
# SECTION 1: PACKAGE MANAGEMENT
# [PKGS-7392] [PKGS-7346] [PKGS-7370] [PKGS-7394] [PKGS-7410]
# ============================================================
section_packages() {
    info "=== SECTION 1: Package Management ==="

    local before_kernels
    before_kernels=$(dpkg --list | grep linux-image | grep -c "^ii" || echo "0")

    if $DRY_RUN; then
        dryrun "apt-get update && upgrade"
        dryrun "dist-upgrade: simulate dulu, konfirmasi interaktif sebelum apply"
        dryrun "Bersihkan package rc-state & kernel lama"
        dryrun "Install: libpam-tmpdir apt-listchanges fail2ban ufw debsums apt-show-versions acct sysstat auditd rkhunter aide"
        dryrun "AIDE: hanya install, aide --init TIDAK dijalankan (inisialisasi manual)"
        return
    fi

    apt-get update -qq
    apt-get upgrade -y
    record_change "System packages" "outdated" "updated (upgrade)"

    # [FIX] dist-upgrade: simulate dulu, minta konfirmasi eksplisit
    echo ""
    warn "── dist-upgrade simulation ──────────────────────────────────"
    apt-get dist-upgrade --simulate 2>&1 | tee -a "$LOGFILE" | grep -E "^(Inst|Remv|Conf)" | head -40 || true
    warn "────────────────────────────────────────────────────────────"
    echo ""
    read -rp "  Lanjutkan dist-upgrade? Perubahan di atas akan diterapkan. (y/N): " CONFIRM_DIST
    if [[ "$CONFIRM_DIST" =~ ^[Yy]$ ]]; then
        apt-get dist-upgrade -y
        record_change "dist-upgrade" "outdated" "applied"
    else
        warn "dist-upgrade dilewati oleh operator."
        record_change "dist-upgrade" "-" "dilewati (operator skip)"
    fi

    dpkg --list | grep "^rc" | awk '{print $2}' | xargs -r dpkg --purge
    apt-get autoremove -y --purge
    record_change "Package tersisa (rc)" "ada" "dibersihkan"

    CURRENT_KERNEL=$(uname -r)
    OLD_KERNELS=$(dpkg --list | grep linux-image | grep -v "$CURRENT_KERNEL" | \
        awk '{print $2}' | grep -v linux-image-generic || true)
    if [[ -n "$OLD_KERNELS" ]]; then
        echo "$OLD_KERNELS" | head -n -1 | xargs -r apt-get remove -y --purge
        apt-get autoremove -y
        local after_kernels
        after_kernels=$(dpkg --list | grep linux-image | grep -c "^ii" || echo "0")
        record_change "Kernel lama" "${before_kernels} kernel" \
            "${after_kernels} kernel (aktif: $CURRENT_KERNEL)"
    fi

    apt-get install -y \
        libpam-tmpdir apt-listchanges fail2ban ufw \
        debsums apt-show-versions acct sysstat auditd rkhunter aide
    record_change "Security tools" "tidak terinstall" \
        "libpam-tmpdir fail2ban ufw debsums apt-show-versions acct sysstat auditd rkhunter aide"

    # AIDE: install saja, JANGAN jalankan aide --init secara otomatis.
    # Inisialisasi database baseline harus dilakukan MANUAL setelah sistem
    # selesai dikonfigurasi: aide --init && mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db
    if command -v aide &>/dev/null; then
        record_change "AIDE" "tidak terinstall" \
            "terinstall (aide --init BELUM dijalankan — inisialisasi manual diperlukan)"
        warn "AIDE terinstall. Jalankan secara manual setelah hardening selesai:"
        warn "  aide --init && mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db"
    fi

    log "Section packages selesai."
}

# ============================================================
# SECTION 2: AUTH - HANYA AKUN LOKAL
# [AUTH-9282] [AUTH-9284] [AUTH-9286]
# ============================================================
section_auth() {
    info "=== SECTION 2: Hardening Akun Lokal ==="

    backup_file /etc/login.defs "login.defs" "auth"

    local before_maxdays before_mindays before_warnage
    before_maxdays=$(grep "^PASS_MAX_DAYS" /etc/login.defs | awk '{print $2}' || echo "tidak diset")
    before_mindays=$(grep "^PASS_MIN_DAYS" /etc/login.defs | awk '{print $2}' || echo "tidak diset")
    before_warnage=$(grep "^PASS_WARN_AGE" /etc/login.defs | awk '{print $2}' || echo "tidak diset")

    if $DRY_RUN; then
        dryrun "PASS_MAX_DAYS: $before_maxdays → 90"
        dryrun "PASS_MIN_DAYS: $before_mindays → 1"
        dryrun "PASS_WARN_AGE: $before_warnage → 14"
        dryrun "SHA_CRYPT rounds → min=5000 max=10000"
        dryrun "chage per akun lokal aktif (uid>=1000)"
        return
    fi

    sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t90/'  /etc/login.defs
    sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS\t1/'   /etc/login.defs
    sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE\t14/'  /etc/login.defs
    grep -q "^SHA_CRYPT_MIN_ROUNDS" /etc/login.defs || \
        echo "SHA_CRYPT_MIN_ROUNDS 5000"  >> /etc/login.defs
    grep -q "^SHA_CRYPT_MAX_ROUNDS" /etc/login.defs || \
        echo "SHA_CRYPT_MAX_ROUNDS 10000" >> /etc/login.defs

    record_change "PASS_MAX_DAYS" "$before_maxdays hari" "90 hari"
    record_change "PASS_MIN_DAYS" "$before_mindays hari" "1 hari"
    record_change "PASS_WARN_AGE" "$before_warnage hari" "14 hari"
    record_change "SHA_CRYPT rounds" "default" "min=5000 max=10000"

    while IFS=: read -r username _ uid _ _ _ shell; do
        if [[ $uid -ge 1000 && \
              "$shell" != "/usr/sbin/nologin" && \
              "$shell" != "/bin/false" ]]; then
            local before_chage
            before_chage=$(chage -l "$username" 2>/dev/null | \
                grep "Maximum" | awk -F: '{print $2}' | xargs || echo "?")
            chage --maxdays 90 --mindays 1 --warndays 14 "$username" 2>/dev/null && \
                record_change "chage: $username" "max=$before_chage" \
                    "max=90 min=1 warn=14" || \
                warn "Gagal set chage: $username"
        fi
    done < /etc/passwd

    info "Akun terkunci (review & pertimbangkan hapus):"
    passwd -S -a 2>/dev/null | grep " L " | \
        awk '{print "  - "$1}' | tee -a "$CHANGES_LOG" || true

    info "Akun dengan shell aktif:"
    awk -F: '$7 != "/usr/sbin/nologin" && $7 != "/bin/false" \
        {print "  - "$1" ("$7")"}' /etc/passwd | tee -a "$CHANGES_LOG"

    log "Section auth selesai."
}

# ============================================================
# SECTION 3: SSH HARDENING
# [SSH-7408]
# MaxSessions 2 dan ClientAlive settings dipertahankan
# sesuai keputusan engineer (remote akses terkontrol).
# ============================================================
section_ssh() {
    info "=== SECTION 3: SSH Hardening ==="

    SSHD_CONFIG="/etc/ssh/sshd_config"
    backup_file "$SSHD_CONFIG" "sshd_config" "ssh"

    # [FIX] harden_ssh: setelah sed replace, hapus baris duplikat
    # yang muncul jika ada entry aktif + entry komentar dengan key sama.
    harden_ssh() {
        local key="$1"
        local new_val="$2"
        local old_val
        old_val=$(grep -Ei "^${key}\s" "$SSHD_CONFIG" | \
                  awk '{print $2}' 2>/dev/null || echo "default")

        if $DRY_RUN; then
            dryrun "SSH $key: $old_val → $new_val"
            return
        fi

        if grep -qE "^#?${key}" "$SSHD_CONFIG"; then
            # Replace semua matching lines (aktif & komentar)
            sed -i "s|^#\?${key}.*|${key} ${new_val}|" "$SSHD_CONFIG"
            # Hapus duplikat: pertahankan baris pertama, hapus sisanya
            local tmp_file
            tmp_file=$(mktemp)
            awk -v key="${key}" '
                $0 ~ "^"key" " {
                    if (!seen[key]++) { print; next }
                    else { next }
                }
                { print }
            ' "$SSHD_CONFIG" > "$tmp_file" && mv "$tmp_file" "$SSHD_CONFIG"
        else
            echo "${key} ${new_val}" >> "$SSHD_CONFIG"
        fi
        record_change "SSH: $key" "$old_val" "$new_val"
    }

    harden_ssh "AllowTcpForwarding"   "no"
    harden_ssh "ClientAliveCountMax"  "2"
    harden_ssh "Compression"          "no"
    harden_ssh "LogLevel"             "VERBOSE"
    harden_ssh "MaxAuthTries"         "3"
    harden_ssh "MaxSessions"          "2"
    harden_ssh "PermitRootLogin"      "prohibit-password"
    harden_ssh "TCPKeepAlive"         "no"
    harden_ssh "X11Forwarding"        "no"
    harden_ssh "AllowAgentForwarding" "no"
    harden_ssh "LoginGraceTime"       "30"
    harden_ssh "ClientAliveInterval"  "300"
    harden_ssh "Banner"               "/etc/issue.net"

    if ! $DRY_RUN; then
        if sshd -t -f "$SSHD_CONFIG"; then
            systemctl reload sshd
            log "SSH direload."
        else
            err "Konfigurasi SSH tidak valid! Memulihkan backup..."
            cp "${BACKUP_DIR}/ssh_sshd_config" "$SSHD_CONFIG"
            err "Backup SSH dipulihkan."
        fi
    fi

    info "CATATAN: Port SSH tidak diubah otomatis untuk mencegah lockout."
    log "Section SSH selesai."
}

# ============================================================
# SECTION 4: KERNEL & SYSCTL HARDENING
# [KRNL-5820] [KRNL-6000]
# ============================================================
section_kernel() {
    info "=== SECTION 4: Kernel & Sysctl Hardening ==="

    backup_file /etc/security/limits.conf "limits.conf" "kernel"

    SYSCTL_CONF="/etc/sysctl.d/99-hardening-diskominfo.conf"

    # [FIX] Deteksi container runtime sebelum set ip_forward=0
    local skip_ip_forward=false
    if command -v docker &>/dev/null || \
       command -v containerd &>/dev/null || \
       systemctl is-active kubelet &>/dev/null 2>&1; then
        skip_ip_forward=true
        warn "Container runtime terdeteksi (Docker/containerd/K8s)."
        warn "net.ipv4.ip_forward TIDAK akan diset ke 0 untuk menjaga container networking."
    fi

    if $DRY_RUN; then
        dryrun "Buat $SYSCTL_CONF (network + kernel hardening)"
        if $skip_ip_forward; then
            dryrun "  [SKIP] net.ipv4.ip_forward — container runtime aktif"
        else
            dryrun "  net.ipv4.ip_forward = 0"
        fi
        dryrun "limits.conf: tambah '* hard/soft core 0'"
        dryrun "Blacklist: dccp sctp rds tipc usb-storage"
        return
    fi

    local params=(
        "kernel.randomize_va_space"
        "kernel.dmesg_restrict"
        "fs.suid_dumpable"
        "net.ipv4.tcp_syncookies"
    )
    # Tambahkan ip_forward ke tracking hanya jika akan diubah
    if ! $skip_ip_forward; then
        params=("net.ipv4.ip_forward" "${params[@]}")
    fi

    declare -A before_sysctl
    for p in "${params[@]}"; do
        before_sysctl[$p]=$(sysctl -n "$p" 2>/dev/null || echo "tidak ada")
    done

    # Tulis sysctl config
    cat > "$SYSCTL_CONF" << EOF
# Hardening Kernel - Diskominfo Jabar

# Network security
$(if ! $skip_ip_forward; then echo "net.ipv4.ip_forward = 0"; fi)
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0

# Kernel hardening
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.perf_event_paranoid = 3
kernel.yama.ptrace_scope = 1
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
kernel.core_pattern = |/bin/false
EOF

    sysctl -p "$SYSCTL_CONF" >> "$LOGFILE" 2>&1

    for p in "${params[@]}"; do
        local after_val
        after_val=$(sysctl -n "$p" 2>/dev/null || echo "tidak ada")
        if [[ "${before_sysctl[$p]}" != "$after_val" ]]; then
            record_change "sysctl: $p" "${before_sysctl[$p]}" "$after_val"
        fi
    done
    record_change "sysctl config" "tidak ada" "$SYSCTL_CONF dibuat"

    if $skip_ip_forward; then
        record_change "sysctl: net.ipv4.ip_forward" \
            "$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo '?')" \
            "TIDAK DIUBAH — container runtime aktif"
    fi

    local before_core
    before_core=$(grep "hard core" /etc/security/limits.conf 2>/dev/null || echo "tidak diset")
    grep -q "hard core 0" /etc/security/limits.conf || \
        echo -e "* hard core 0\n* soft core 0" >> /etc/security/limits.conf
    record_change "Core dump" "$before_core" "* hard/soft core 0"

    for proto in dccp sctp rds tipc; do
        MODPROBE_CONF="/etc/modprobe.d/disable-${proto}.conf"
        echo "install $proto /bin/true"  > "$MODPROBE_CONF"
        echo "blacklist $proto"         >> "$MODPROBE_CONF"
        modprobe -r "$proto" 2>/dev/null || true
        record_change "Protokol: $proto" "enabled" "blacklisted"
    done

    echo "install usb-storage /bin/true" > /etc/modprobe.d/disable-usb-storage.conf
    echo "blacklist usb-storage"        >> /etc/modprobe.d/disable-usb-storage.conf
    modprobe -r usb_storage 2>/dev/null || true
    record_change "USB storage" "enabled" "blacklisted"

    log "Section kernel selesai."
}

# ============================================================
# SECTION 5: AUDITING & LOGGING
# [ACCT-9622] [ACCT-9626] [ACCT-9628] [LOGG-2154] [LOGG-2190]
# ============================================================
section_auditing() {
    info "=== SECTION 5: Auditing & Logging ==="

    AUDIT_RULES="/etc/audit/rules.d/hardening-diskominfo.rules"

    if $DRY_RUN; then
        dryrun "Enable + start: acct sysstat auditd"
        dryrun "Buat audit rules: $AUDIT_RULES"
        return
    fi

    for svc in acct sysstat auditd; do
        local before_state
        before_state=$(systemctl is-active "$svc" 2>/dev/null || echo "inactive")
        systemctl enable "$svc" 2>/dev/null && \
        systemctl start  "$svc" 2>/dev/null && \
            record_change "Service: $svc" "$before_state" "active + enabled" || \
            warn "$svc tidak tersedia."
    done

    if command -v auditctl &>/dev/null; then
        local before_rules="tidak ada"
        [[ -f "$AUDIT_RULES" ]] && before_rules="sudah ada"

        cat > "$AUDIT_RULES" << 'EOF'
# Audit Rules - Diskominfo Jabar

-w /etc/passwd  -p wa -k identity
-w /etc/shadow  -p wa -k identity
-w /etc/group   -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k sudoers

-w /var/log/auth.log -p wa -k auth_log
-w /var/log/faillog  -p wa -k auth_log

-w /etc/ssh/sshd_config -p wa -k sshd_config

-w /etc/cron.d/      -p wa -k cron
-w /etc/crontab      -p wa -k cron
-w /var/spool/cron/  -p wa -k cron

-w /bin/su        -p x -k privilege_escalation
-w /usr/bin/sudo  -p x -k privilege_escalation

-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=4294967295 -k mounts
-a always,exit -F arch=b64 -F euid=0 -S execve -k rootcmd
EOF
        systemctl restart auditd 2>/dev/null || true
        record_change "Audit rules" "$before_rules" "$AUDIT_RULES dibuat"
    fi

    info "File terhapus yang masih dipakai proses:"
    lsof +L1 2>/dev/null | head -20 | tee -a "$CHANGES_LOG" || true

    log "Section auditing selesai."
}

# ============================================================
# SECTION 6: LEGAL BANNER - DISKOMINFO JABAR
# [BANN-7126] [BANN-7130]
# ============================================================
section_banners() {
    info "=== SECTION 6: Legal Banner - Diskominfo Jabar ==="

    # Backup semua file banner yang akan diubah
    backup_file /etc/issue                                       "issue"              "banner"
    backup_file /etc/issue.net                                   "issue.net"          "banner"
    backup_file /etc/motd                                        "motd"               "banner"
    backup_file /etc/update-motd.d/00-header                    "motd-00-header"     "banner"
    backup_file /etc/update-motd.d/10-help-text                 "motd-10-help-text"  "banner"
    backup_file /etc/update-motd.d/50-motd-news                 "motd-50-news"       "banner"
    backup_file /etc/update-motd.d/91-contract-ua-esm-status    "motd-91-esm"        "banner"
    backup_file /etc/update-motd.d/95-hwe-eol                   "motd-95-hwe"        "banner"

    local before_issue
    before_issue=$(head -1 /etc/issue 2>/dev/null || echo "kosong")

    BANNER=$(cat << 'EOF'
╔══════════════════════════════════════════════════════════════════╗
║     DINAS KOMUNIKASI DAN INFORMATIKA PROVINSI JAWA BARAT         ║
╠══════════════════════════════════════════════════════════════════╣
║                                                                  ║
║  PERINGATAN: SISTEM INI ADALAH MILIK PEMERINTAH                  ║
║                                                                  ║
║  Akses ke sistem ini HANYA diperbolehkan bagi personel yang      ║
║  telah mendapat otorisasi resmi dari Diskominfo Provinsi         ║
║  Jawa Barat.                                                     ║
║                                                                  ║
║  Setiap akses, aktivitas, dan transaksi pada sistem ini          ║
║  dipantau, direkam, dan dapat digunakan sebagai alat bukti       ║
║  hukum sesuai dengan peraturan perundang-undangan yang berlaku.  ║
║                                                                  ║
║  Akses tanpa izin merupakan pelanggaran hukum dan dapat          ║
║  dikenakan sanksi pidana berdasarkan:                            ║
║  - UU No. 11 Tahun 2008 jo. UU No. 19 Tahun 2016                 ║
║    tentang Informasi dan Transaksi Elektronik (ITE)              ║
║  - Peraturan perundang-undangan lain yang berlaku                ║
║                                                                  ║
║  Dengan melanjutkan akses, Anda menyatakan telah mendapat        ║
║  otorisasi dan menyetujui ketentuan penggunaan sistem ini.       ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
EOF
)

    if $DRY_RUN; then
        dryrun "Tulis banner Diskominfo Jabar → /etc/issue, /etc/issue.net, /etc/motd"
        dryrun "Buat /etc/update-motd.d/00-diskominfo-banner (tampil saat SSH login)"
        dryrun "Nonaktifkan motd snippet: 00-header, 10-help-text, 50-motd-news, 91-esm, 95-hwe-eol"
        return
    fi

    # ── Pre-login banner [BANN-7126] ──────────────────────────
    echo "$BANNER" > /etc/issue
    echo "$BANNER" > /etc/issue.net
    record_change "/etc/issue"     "$before_issue" "Banner resmi Diskominfo Jabar"
    record_change "/etc/issue.net" "$before_issue" "Banner resmi Diskominfo Jabar"

    # ── Post-login MOTD [BANN-7130] ───────────────────────────
    echo "$BANNER" > /etc/motd
    record_change "/etc/motd" "default Ubuntu MOTD" "Banner resmi Diskominfo Jabar"

    MOTD_SCRIPT="/etc/update-motd.d/00-diskominfo-banner"
    cat > "$MOTD_SCRIPT" << 'MOTDEOF'
#!/bin/sh
cat /etc/motd
MOTDEOF
    chmod 755 "$MOTD_SCRIPT"
    register_backup "$MOTD_SCRIPT" "${BACKUP_DIR}/banner_motd-00-diskominfo-banner"
    record_change "/etc/update-motd.d/00-diskominfo-banner" "tidak ada" "dibuat (tampilkan banner saat login SSH)"

    # [FIX] Quoting konsisten pada basename dan loop
    for snippet in \
        /etc/update-motd.d/00-header \
        /etc/update-motd.d/10-help-text \
        /etc/update-motd.d/50-motd-news \
        /etc/update-motd.d/91-contract-ua-esm-status \
        /etc/update-motd.d/95-hwe-eol; do
        if [[ -f "$snippet" ]]; then
            chmod -x "$snippet" 2>/dev/null || true
            record_change "$(basename "$snippet")" "executable" "non-executable (dinonaktifkan)"
        fi
    done

    log "Banner pre-login & post-login (MOTD) dipasang."
}

# ============================================================
# SECTION 7: FILE PERMISSIONS & INTEGRITY
# [FILE-7524] [HOME-9304] [FINT-4350] [HRDN-7222] [HRDN-7230]
# ============================================================
section_permissions() {
    info "=== SECTION 7: File Permissions & Integrity ==="

    if $DRY_RUN; then
        dryrun "Compiler restriction: akan ditanya konfirmasi sebelum chmod o-rx"
        dryrun "chmod 750 home dir akun uid>=1000"
        dryrun "find /tmp -atime +90 -delete"
        dryrun "rkhunter --update (butuh internet) + --propupd"
        dryrun "debsums -s"
        return
    fi

    # ── [FIX] Compiler: konfirmasi dulu sebelum restrict ─────
    echo ""
    warn "Compiler restriction akan membatasi akses gcc/g++ untuk non-root."
    warn "Jika server ini adalah build worker / CI runner, langkah ini AKAN break pipeline."
    read -rp "  Restrict akses compiler? (y/N): " CONFIRM_COMPILER
    if [[ "$CONFIRM_COMPILER" =~ ^[Yy]$ ]]; then
        for compiler in gcc g++ cc; do
            local cpath
            cpath=$(command -v "$compiler" 2>/dev/null || true)
            if [[ -n "$cpath" ]]; then
                local before_perm
                before_perm=$(stat -c "%a" "$cpath" 2>/dev/null || echo "?")
                chmod o-rx "$cpath" 2>/dev/null && \
                    record_change "Compiler: $cpath" \
                        "mode $before_perm" "mode $(stat -c '%a' "$cpath")" || true
            fi
        done

        # [FIX] Grouping parentheses pada find dengan -o operator
        find /usr/bin \( -name "gcc-*" -o -name "g++-*" \) 2>/dev/null | while read -r comp; do
            local before_perm
            before_perm=$(stat -c "%a" "$comp" 2>/dev/null || echo "?")
            chmod o-rx "$comp" 2>/dev/null && \
                record_change "Compiler: $comp" \
                    "mode $before_perm" "mode $(stat -c '%a' "$comp")" || true
        done
        log "Compiler restricted."
    else
        warn "Compiler restriction dilewati oleh operator."
        record_change "Compiler restriction" "-" "dilewati (operator skip)"
    fi

    # ── Home dir permissions ──────────────────────────────────
    while IFS=: read -r username _ uid _ _ homedir _; do
        if [[ $uid -ge 1000 && -d "$homedir" ]]; then
            local before_perm
            before_perm=$(stat -c "%a" "$homedir" 2>/dev/null || echo "?")
            chmod 750 "$homedir" 2>/dev/null && \
                record_change "Home dir: $homedir ($username)" \
                    "mode $before_perm" "mode 750" || \
                warn "Tidak dapat ubah: $homedir"
        fi
    done < /etc/passwd

    # ── /tmp cleanup ──────────────────────────────────────────
    local tmp_count
    tmp_count=$(find /tmp -type f -atime +90 2>/dev/null | wc -l || echo "0")
    find /tmp -type f -atime +90 -delete 2>/dev/null || true
    record_change "File lama /tmp (>90 hari)" "${tmp_count} file" "dihapus"

    # [FIX] rkhunter --update: cek konektivitas internet dulu
    if command -v rkhunter &>/dev/null; then
        if curl -fsS --max-time 5 https://www.rootkit.nl > /dev/null 2>&1 || \
           wget -q --spider --timeout=5 https://www.rootkit.nl > /dev/null 2>&1; then
            rkhunter --update  --quiet 2>/dev/null || true
            rkhunter --propupd --quiet 2>/dev/null || true
            record_change "rkhunter database" "lama" "diupdate"
        else
            warn "rkhunter --update dilewati: tidak ada akses internet ke rootkit.nl"
            rkhunter --propupd --quiet 2>/dev/null || true
            record_change "rkhunter database" "lama" "propupd saja (update gagal, no internet)"
        fi
    fi

    if command -v debsums &>/dev/null; then
        local bad_count
        bad_count=$(debsums -s 2>/dev/null | wc -l || echo "0")
        record_change "debsums check" "-" "$bad_count file bermasalah (lihat log)"
        debsums -s 2>/dev/null | tee -a "$LOGFILE" | head -30 || true
    fi

    log "Section permissions selesai."
}

# ============================================================
# SECTION 8: FAIL2BAN
# [DEB-0880]
# ============================================================
section_fail2ban() {
    info "=== SECTION 8: Fail2ban ==="

    local JAIL_LOCAL="/etc/fail2ban/jail.local"

    if $DRY_RUN; then
        dryrun "Buat $JAIL_LOCAL: bantime=7200 findtime=600 maxretry=3"
        dryrun "systemctl enable + restart fail2ban"
        return
    fi

    if ! command -v fail2ban-client &>/dev/null; then
        warn "fail2ban tidak terinstall. Melewati."
        return
    fi

    local before_state
    before_state=$(systemctl is-active fail2ban 2>/dev/null || echo "inactive")

    if [[ ! -f "$JAIL_LOCAL" ]]; then
        cat > "$JAIL_LOCAL" << 'EOF'
[DEFAULT]
bantime  = 3600
findtime = 600
maxretry = 3
banaction = ufw
backend  = systemd

[sshd]
enabled  = true
port     = 22
logpath  = %(sshd_log)s
maxretry = 3
bantime  = 7200
EOF
        record_change "Fail2ban jail.local" "tidak ada" \
            "dibuat: bantime=7200 findtime=600 maxretry=3"
    else
        info "jail.local sudah ada, tidak ditimpa."
    fi

    systemctl enable fail2ban
    systemctl restart fail2ban
    record_change "Fail2ban service" "$before_state" "active + enabled"
    log "Section fail2ban selesai."
}

# ============================================================
# SECTION 9: BOOT & SERVICE HARDENING
# [BOOT-5264]
# ============================================================
section_boot() {
    info "=== SECTION 9: Service Hardening ==="

    local SERVICES_TO_DISABLE=(avahi-daemon cups bluetooth whoopsie apport)

    for svc in "${SERVICES_TO_DISABLE[@]}"; do
        local before_state
        before_state=$(systemctl is-active "$svc" 2>/dev/null || echo "inactive")

        if $DRY_RUN; then
            dryrun "Service $svc: $before_state → disabled (jika aktif)"
            continue
        fi

        if [[ "$before_state" == "active" ]]; then
            systemctl stop    "$svc" 2>/dev/null || true
            systemctl disable "$svc" 2>/dev/null || true
            record_change "Service: $svc" "active" "stopped + disabled"
        else
            info "Tidak aktif (skip): $svc"
        fi
    done

    # ── [FIX] UFW Firewall [FIRE-4508] [FIRE-4513] [FIRE-4514] ─
    # Tambahkan semua port yang dibutuhkan sebelum UFW diaktifkan.
    if $DRY_RUN; then
        dryrun "UFW: allow SSH (22/tcp)"
        for p in "${ADDITIONAL_UFW_PORTS[@]}"; do
            dryrun "UFW: allow $p (dari ADDITIONAL_UFW_PORTS)"
        done
        dryrun "UFW: → enable (default deny incoming)"
    else
        if command -v ufw &>/dev/null; then
            local before_ufw
            before_ufw=$(ufw status | head -1 | awk '{print $2}' || echo "inactive")

            # Selalu allow SSH dulu agar tidak lockout
            ufw allow 22/tcp comment 'SSH' > /dev/null 2>&1

            # Port tambahan dari konfigurasi di atas
            if [[ ${#ADDITIONAL_UFW_PORTS[@]} -gt 0 ]]; then
                for extra_port in "${ADDITIONAL_UFW_PORTS[@]}"; do
                    ufw allow "$extra_port" comment "worker-port" > /dev/null 2>&1
                    info "UFW: allow $extra_port ditambahkan."
                done
            else
                warn "ADDITIONAL_UFW_PORTS kosong — hanya port 22/tcp yang di-allow."
                warn "Edit variabel ADDITIONAL_UFW_PORTS di atas script jika server butuh port lain."
            fi

            ufw default deny incoming  > /dev/null 2>&1
            ufw default allow outgoing > /dev/null 2>&1
            echo "y" | ufw enable      > /dev/null 2>&1
            systemctl enable ufw       > /dev/null 2>&1

            record_change "UFW firewall [FIRE-4508/4513/4514]" \
                "$before_ufw" "active (default deny-in, allow SSH 22/tcp + port worker)"
            log "UFW aktif. Status:"
            ufw status verbose 2>/dev/null | tee -a "$LOGFILE" | head -30 || true
        else
            warn "UFW tidak terinstall. Jalankan section Packages terlebih dahulu."
        fi
    fi

    warn "GRUB password [BOOT-5122] harus dikonfigurasi manual."
    info "Gunakan: grub-mkpasswd-pbkdf2 → edit /etc/grub.d/40_custom"
    log "Section boot selesai."
}

# ============================================================
# LAPORAN PERUBAHAN
# ============================================================
show_changes_report() {
    local report="${1:-$CHANGES_LOG}"
    if [[ ! -f "$report" ]]; then
        warn "Laporan tidak ditemukan: $report"
        return
    fi
    echo ""
    echo -e "${CYAN}${BOLD}============================================================${NC}"
    echo -e "${CYAN}${BOLD}  RINGKASAN PERUBAHAN - Diskominfo Jabar${NC}"
    echo -e "${CYAN}${BOLD}============================================================${NC}"
    cat "$report"
    echo -e "${CYAN}${BOLD}============================================================${NC}"
    echo "  Full log : $LOGFILE"
    echo "  Backup   : $BACKUP_DIR"
    echo -e "${CYAN}${BOLD}============================================================${NC}"
    echo ""
}

view_existing_report() {
    local reports=()
    while IFS= read -r -d '' f; do
        reports+=("$f")
    done < <(find /root -name "changes_report.log" -print0 2>/dev/null | sort -z)

    if [[ ${#reports[@]} -eq 0 ]]; then
        warn "Tidak ada laporan perubahan ditemukan."
        return
    fi

    echo ""
    echo -e "${CYAN}  Laporan tersedia:${NC}"
    local i=1
    for r in "${reports[@]}"; do
        echo "  $i) $r"
        (( i++ )) || true
    done
    read -rp "  Pilih [1-${#reports[@]}]: " RNUM
    show_changes_report "${reports[$((RNUM-1))]}"
}

# ============================================================
# FINALIZE
# ============================================================
finalize() {
    if ! $DRY_RUN; then
        apt-get clean

        # [FIX] update-initramfs tidak relevan di cloud worker Ubuntu.
        # Dilewati untuk menghindari waktu lama dan risiko perubahan
        # initrd yang tidak diperlukan pada VM cloud.
        info "update-initramfs dilewati (cloud worker, tidak relevan)."
        # Uncomment baris berikut jika dijalankan di bare-metal:
        # update-initramfs -u 2>/dev/null || true
    fi

    show_changes_report

    if ! $DRY_RUN; then
        echo -e "${YELLOW}  REBOOT diperlukan untuk menerapkan perubahan kernel.${NC}"
        echo ""
        echo "  Checklist sebelum reboot:"
        echo "  [ ] SSH masih bisa diakses dari terminal lain"
        echo "  [ ] Review akun terkunci di laporan perubahan"
        echo "  [ ] Konfirmasi security group cloud sesuai"
        echo "  [ ] Konfirmasi port UFW sudah include semua port yang dibutuhkan worker"
        echo ""
        read -rp "  Reboot sekarang? (y/N): " REBOOT_NOW
        [[ "$REBOOT_NOW" =~ ^[Yy]$ ]] && reboot || \
            info "Reboot ditunda. Jalankan 'reboot' ketika siap."
    fi
}

# ============================================================
# MAIN MENU
# ============================================================
main() {
    check_root
    clear
    echo -e "${CYAN}${BOLD}"
    echo "  ╔════════════════════════════════════════════════════════╗"
    echo "  ║   Hardening Script - Diskominfo Jabar                 ║"
    echo "  ║   Berdasarkan hasil scan Lynis                        ║"
    echo "  ║   Fitur: Rollback & Laporan Perubahan                 ║"
    echo "  ╚════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
    echo "  ── HARDENING ────────────────────────────────────────────"
    echo "   1) Jalankan SEMUA section (recommended)"
    echo "   2) Packages & tools"
    echo "   3) Hardening akun lokal"
    echo "   4) SSH hardening"
    echo "   5) Kernel & sysctl"
    echo "   6) Auditing & logging"
    echo "   7) Legal banner Diskominfo Jabar"
    echo "   8) File permissions & integrity"
    echo "   9) Fail2ban"
    echo "  10) Boot & service hardening"
    echo ""
    echo "  ── ROLLBACK & LAPORAN ───────────────────────────────────"
    echo "  11) Rollback (pilih backup & scope section)"
    echo "  12) Lihat laporan perubahan sebelumnya"
    echo "  13) Dry-run (simulasi tanpa perubahan nyata)"
    echo ""
    read -rp "  Pilih [1-13, atau kombinasi mis. 2,4,7]: " CHOICE

    # ── Dry-run mode ─────────────────────────────────────────
    if [[ "$CHOICE" == "13" ]]; then
        DRY_RUN=true
        echo ""
        echo -e "${CYAN}  Mode DRY-RUN aktif — tidak ada perubahan nyata.${NC}"
        echo ""
        read -rp "  Simulasikan section [1-10 atau kombinasi mis. 2,4,7]: " DRYCHOICE
        CHOICE="$DRYCHOICE"
    fi

    # ── Rollback & laporan (tidak bisa dikombinasi) ───────────
    if [[ "$CHOICE" == "11" ]]; then
        menu_rollback
        return
    fi

    if [[ "$CHOICE" == "12" ]]; then
        view_existing_report
        return
    fi

    init_dirs

    # ── Fungsi dispatch per nomor section ────────────────────
    run_section() {
        local num="$1"
        case "$num" in
            1)
                section_packages
                section_auth
                section_ssh
                section_kernel
                section_auditing
                section_banners
                section_permissions
                section_fail2ban
                section_boot
                ;;
            2)  section_packages ;;
            3)  section_auth ;;
            4)  section_ssh ;;
            5)  section_kernel ;;
            6)  section_auditing ;;
            7)  section_banners ;;
            8)  section_permissions ;;
            9)  section_fail2ban ;;
            10) section_boot ;;
            *)  err "Pilihan tidak valid: $num"; return 1 ;;
        esac
    }

    # ── Parse input: bisa single "4" atau multi "2,4,7" ──────
    IFS=',' read -ra SECTIONS <<< "$(echo "$CHOICE" | tr -d ' ')"

    if [[ "${#SECTIONS[@]}" -eq 1 && "${SECTIONS[0]}" == "1" ]]; then
        run_section 1
    else
        mapfile -t SECTIONS_SORTED < <(printf '%s\n' "${SECTIONS[@]}" | sort -un)

        for sec in "${SECTIONS_SORTED[@]}"; do
            if [[ "$sec" == "1" ]]; then
                warn "Pilihan '1' (semua) diabaikan pada mode kombinasi. Pilih section spesifik."
                continue
            fi
            run_section "$sec"
        done
    fi

    finalize
}

main "$@"