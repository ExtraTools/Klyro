#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
cd "$(dirname "$0")"
dir=/opt/klyro-ops
account=klyro-ops
rule=/etc/sudoers.d/klyro-ops
[[ $EUID == 0 ]] || { echo 'Выполните от root.'; exit 1; }
for cmd in useradd userdel visudo sudo python3 ssh-keygen systemctl flock; do command -v "$cmd" >/dev/null; done
[[ -s /etc/ssh/ssh_host_ed25519_key.pub && -x /opt/klyro/klyro-server && -s /var/lib/klyro/klyro-server.db ]] || { echo 'Проверьте установку Klyro Full и ключ SSH Ed25519.'; exit 1; }
exec 8>/run/klyro-ops-setup.lock
flock -n 8 || exit 1
if id "$account" >/dev/null 2>&1 || getent group "$account" >/dev/null || [[ -e $dir || -L $dir || -e $rule || -L $rule ]]; then
    echo 'Уже есть учётная запись или файлы klyro-ops. Повторно ничего не установлено.'
    exit 1
fi
read -r _ _ ip port more <<< "${SSH_CONNECTION:-}"
ip=${1:-$ip}
port=${2:-$port}
python3 -I - "$ip" "$port" <<'PY'
import ipaddress,sys
try:
    if ipaddress.IPv4Address(sys.argv[1]).is_global and 0<int(sys.argv[2])<65536:
        sys.exit(0)
except ValueError:
    pass
sys.exit('Запустите из Termius через публичный IPv4 или укажите IP и порт после имени скрипта.')
PY
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
ssh-keygen -q -t ed25519 -C klyro-actions -N '' -f "$tmp/key"
cat > "$tmp/gate" <<'GATE'
#!/bin/sh
case "${SSH_ORIGINAL_COMMAND-}" in
    status|backup|restart|update) exec /usr/bin/sudo -n -- /opt/klyro-ops/control.py "$SSH_ORIGINAL_COMMAND" ;;
    *) exit 2 ;;
esac
GATE
printf 'restrict,command="/opt/klyro-ops/gate" %s\n' "$(cat "$tmp/key.pub")" > "$tmp/authorized_keys"
echo 'klyro-ops ALL=(root) NOPASSWD: /opt/klyro-ops/control.py status, /opt/klyro-ops/control.py backup, /opt/klyro-ops/control.py restart, /opt/klyro-ops/control.py update' > "$tmp/rule"
chmod 0440 "$tmp/rule"
visudo -cqf "$tmp/rule"
python3 -I - "$tmp" "$ip" "$port" <<'PY'
import base64, json, pathlib, sys
tmp=pathlib.Path(sys.argv[1])
alg,host,*_=pathlib.Path('/etc/ssh/ssh_host_ed25519_key.pub').read_text().split()
if alg!='ssh-ed25519':
    sys.exit('Нужен ключ хоста Ed25519')
info=dict(ip=sys.argv[2],port=int(sys.argv[3]),host=host,key=(tmp/'key').read_text())
(tmp/'secret').write_bytes(base64.b64encode(json.dumps(info).encode())+b'\n')
PY
created=0
rollback(){
    if [[ $created == 1 ]]; then userdel "$account" || true; fi
    rm -f -- "$rule" "$dir/.ssh/authorized_keys" "$dir/gate" "$dir/control.py"
    rmdir "$dir/.ssh" "$dir" 2>/dev/null || true
    rm -rf -- "$tmp"
}
mkdir -m 755 "$dir"
trap rollback EXIT
install -m 755 control.py "$dir/control.py"
install -m 755 "$tmp/gate" "$dir/gate"
install -d -m 755 "$dir/.ssh"
useradd --system -U -M --home-dir "$dir" --shell "$dir/gate" "$account"
created=1
install -m 440 "$tmp/rule" "$rule"
visudo -cq
sudo -u "$account" env SSH_ORIGINAL_COMMAND=status "$dir/gate" | grep -qx 'health=ok'
install -m 644 "$tmp/authorized_keys" "$dir/.ssh/authorized_keys"
trap 'rm -rf -- "$tmp"' EXIT
echo 'Готово. Следующую строку скопируйте только в GitHub Actions Secret KLYRO_VPS. Не пересылайте и не делайте скриншот.'
cat "$tmp/secret"
echo 'Конец секрета. После сохранения очистите буфер обмена и историю терминала.'
