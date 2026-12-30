#!/bin/sh
# Roda DENTRO da VM durante o build (cloud-init), como root. Não rode na sua máquina.
set -eux
export DEBIAN_FRONTEND=noninteractive
SRC=/opt/huawei-sim

apt-get update
apt-get install -y --no-install-recommends python3 python3-asyncssh iproute2 tcpdump snmp iputils-ping traceroute
apt-get install -y --no-install-recommends dhcpcd-base || apt-get install -y --no-install-recommends isc-dhcp-client

# ---- simulador
install -d /etc/huawei-sim /var/lib/huawei-sim
install -m 0644 "$SRC/eve-ng/vm-config.json" /etc/huawei-sim/config.json
install -m 0644 "$SRC/eve-ng/huawei-sim.service" /etc/systemd/system/huawei-sim.service
install -m 0755 "$SRC/eve-ng/huawei-console" /usr/local/bin/huawei-console
systemctl enable huawei-sim.service

# ---- console do nó (serial = telnet do EVE, tty1 = VNC) entra direto na CLI
id console >/dev/null 2>&1 || useradd -r -M -d /var/lib/huawei-sim -s /usr/local/bin/huawei-console console
for unit in serial-getty@ttyS0 getty@tty1; do
  mkdir -p "/etc/systemd/system/$unit.service.d"
  cat > "/etc/systemd/system/$unit.service.d/autologin.conf" <<CONF
[Service]
ExecStart=
ExecStart=-/sbin/agetty --skip-login --noissue --nohostname --noclear --login-program /usr/sbin/runuser --login-options "-u console -- /usr/local/bin/huawei-console" --keep-baud 115200,57600,38400,9600 %I \$TERM
CONF
done
systemctl enable serial-getty@ttyS0.service

# ---- acesso Linux para manutenção: root/huawei-sim por SSH na porta 2200 (a 22 é do simulador)
echo 'root:huawei-sim' | chpasswd
mkdir -p /etc/ssh/sshd_config.d
printf 'Port 2200\nPermitRootLogin yes\nPasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/10-huawei-sim.conf
mkdir -p /etc/systemd/system/ssh.service.d
printf '[Service]\nExecStartPre=\nExecStartPre=/usr/bin/ssh-keygen -A\nExecStartPre=/usr/sbin/sshd -t\n' \
  > /etc/systemd/system/ssh.service.d/10-hostkeys.conf
rm -f /etc/systemd/system/sockets.target.wants/ssh.socket
systemctl disable ssh.socket 2>/dev/null || true
systemctl enable ssh.service 2>/dev/null || true

# ---- placas como eth0..eth8 na ordem do EVE (e0 = GE0/0/0, e1..e8 = GE0/0/1..GE0/0/8)
sed -i 's/^GRUB_CMDLINE_LINUX="/GRUB_CMDLINE_LINUX="net.ifnames=0 biosdevname=0 /' /etc/default/grub
sed -i 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=0/' /etc/default/grub
# console limpo como o de um roteador: sem menu do GRUB, mensagens do kernel e status do systemd
grep -q '^GRUB_TIMEOUT_STYLE=' /etc/default/grub && sed -i 's/^GRUB_TIMEOUT_STYLE=.*/GRUB_TIMEOUT_STYLE=hidden/' /etc/default/grub \
  || echo 'GRUB_TIMEOUT_STYLE=hidden' >> /etc/default/grub
sed -i 's/^GRUB_CMDLINE_LINUX="/GRUB_CMDLINE_LINUX="quiet loglevel=0 systemd.show_status=false rd.udev.log_level=0 /' /etc/default/grub
printf 'kernel.printk = 0 4 1 3\n' > /etc/sysctl.d/10-quiet-console.conf
update-grub

# ---- a rede é configurada pela CLI do simulador: tira cloud-init e configs automáticas
apt-get purge -y cloud-init || true
rm -rf /etc/cloud /var/lib/cloud
rm -f /etc/network/interfaces.d/* /etc/netplan/*.yaml /etc/systemd/network/*.network 2>/dev/null || true
systemctl disable systemd-networkd-wait-online.service 2>/dev/null || true
echo ne8000-sim > /etc/hostname
sed -i '/ne8000-sim/d' /etc/hosts && echo '127.0.1.1 ne8000-sim' >> /etc/hosts

# ---- limpeza: cada nó clonado gera machine-id e chaves próprias
apt-get autoremove -y
apt-get clean
rm -rf /var/lib/apt/lists/* /tmp/* /var/log/*.log /var/lib/huawei-sim/*
rm -f /etc/ssh/ssh_host_*
truncate -s 0 /etc/machine-id
rm -f /var/lib/dbus/machine-id
fstrim -av || true
sync
echo HUAWEI-SIM-BUILD-OK
