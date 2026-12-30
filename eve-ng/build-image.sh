#!/usr/bin/env bash
# Gera a imagem QEMU (qcow2) do simulador para EVE-NG (Community/Pro) e PNETLab.
#
#   ./eve-ng/build-image.sh                     só gera build/virtioa.qcow2 (não precisa de root)
#   sudo ./eve-ng/build-image.sh --install      gera e instala no EVE-NG/PNETLab (rode no servidor do EVE)
#
# Opções:
#   --install            copia para /opt/unetlab/addons/qemu/<pasta>/ e roda fixpermissions
#   --template linux     pasta linux-huawei-ne8000-sim (template "Linux" que já existe; padrão)
#   --template custom    pasta huaweisim-ne8000 + template próprio "Huawei NE8000 (huawei-sim)"
#   --base ARQ.qcow2     usa uma imagem Debian genericcloud já baixada
#
# Como funciona: baixa a imagem cloud oficial do Debian 13, liga numa VM QEMU temporária (sem rede
# externa além do apt), o cloud-init baixa o simulador de um servidor HTTP local e roda
# eve-ng/guest-setup.sh, a VM desliga e o disco é compactado. Precisa de qemu-system-x86_64,
# qemu-img e python3 (o servidor do EVE-NG já tem). Com /dev/kvm leva ~3 min; sem KVM, bem mais.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(dirname "$HERE")"
WORK="${WORK:-$SRC/build}"
BASE_URL="${BASE_URL:-https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2}"
BASE=""
INSTALL=0
TEMPLATE=linux
TIMEOUT_MIN="${TIMEOUT_MIN:-40}"

while [ $# -gt 0 ]; do
  case "$1" in
    --install) INSTALL=1 ;;
    --template) TEMPLATE="$2"; shift ;;
    --base) BASE="$2"; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "opção desconhecida: $1" >&2; exit 2 ;;
  esac
  shift
done
case "$TEMPLATE" in linux|custom) ;; *) echo "--template deve ser linux ou custom" >&2; exit 2 ;; esac

for t in qemu-system-x86_64 qemu-img python3; do
  command -v "$t" >/dev/null || { echo "falta $t (apt install qemu-system-x86 qemu-utils python3)" >&2; exit 1; }
done

mkdir -p "$WORK/seed"
cd "$WORK"

# ---- 1. imagem base
if [ -z "$BASE" ]; then
  BASE="$WORK/debian-base.qcow2"
  if [ ! -s "$BASE" ]; then
    echo ">> baixando $BASE_URL"
    curl -fL --retry 3 -o "$BASE.part" "$BASE_URL" || wget -O "$BASE.part" "$BASE_URL"
    mv "$BASE.part" "$BASE"
  fi
fi

# ---- 2. disco de trabalho
rm -f disk.qcow2
qemu-img convert -O qcow2 "$BASE" disk.qcow2
qemu-img resize disk.qcow2 4G >/dev/null

# ---- 3. pacote do simulador + config da VM + cloud-init (NoCloud por HTTP)
python3 - "$SRC" "$HERE" <<'PY'
import copy, json, sys
src, here = sys.argv[1], sys.argv[2]
sys.path.insert(0, src)
from huawei_sim.__main__ import deep_merge
base = json.load(open(f"{src}/config.json", encoding="utf-8"))
over = json.load(open(f"{here}/vm-overrides.json", encoding="utf-8"))
over.pop("_comment", None)
cfg = deep_merge(base, over)
cfg["initial_config"]["interfaces"].update(over["initial_config"]["interfaces"])
json.dump(cfg, open(f"{here}/vm-config.json", "w", encoding="utf-8"), indent=2, ensure_ascii=False)
PY
tar czf seed/huawei-sim.tgz -C "$SRC" --exclude=__pycache__ --exclude=build \
  huawei_sim eve-ng config.json requirements.txt README.md

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
cat > seed/meta-data <<EOF
instance-id: huawei-sim-build
local-hostname: ne8000-sim
EOF
cat > seed/user-data <<EOF
#cloud-config
growpart: {mode: auto, devices: ['/']}
runcmd:
  - [python3, -c, "import urllib.request as u; u.urlretrieve('http://10.0.2.2:$PORT/huawei-sim.tgz', '/tmp/hs.tgz')"]
  - [sh, -c, "mkdir -p /opt/huawei-sim && tar xzf /tmp/hs.tgz -C /opt/huawei-sim && sh /opt/huawei-sim/eve-ng/guest-setup.sh > /root/huawei-sim-setup.log 2>&1; echo \"rc=\$?\" >> /root/huawei-sim-setup.log; tail -n 40 /root/huawei-sim-setup.log | while IFS= read -r l; do echo \"huawei-sim-setup: \$l\" > /dev/kmsg; done; sync; poweroff -f"]
EOF
: > seed/vendor-data

python3 -m http.server "$PORT" --bind 127.0.0.1 --directory seed >/dev/null 2>&1 &
HTTP_PID=$!
trap 'kill $HTTP_PID 2>/dev/null || true' EXIT

# ---- 4. VM de build
ACCEL=(-accel tcg)
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then ACCEL=(-enable-kvm -cpu host); else
  echo ">> sem /dev/kvm: build em modo emulado (pode levar 20-40 min)"; fi
echo ">> instalando o simulador na VM (log em $WORK/build.log)"
set +e
timeout "${TIMEOUT_MIN}m" qemu-system-x86_64 "${ACCEL[@]}" -m 1024 -smp 2 -no-reboot \
  -drive file=disk.qcow2,if=virtio,format=qcow2,discard=unmap,detect-zeroes=unmap \
  -netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
  -smbios "type=1,serial=ds=nocloud;s=http://10.0.2.2:$PORT/" \
  -serial file:build.log -monitor none -display none
RC=$?
set -e
if ! grep -q HUAWEI-SIM-BUILD-OK build.log; then
  echo "!! a instalação na VM falhou (rc=$RC). Últimas linhas de $WORK/build.log:" >&2
  tail -40 build.log >&2
  exit 1
fi

# ---- 5. disco final compactado
qemu-img convert -O qcow2 -c disk.qcow2 virtioa.qcow2
rm -f disk.qcow2
echo ">> imagem pronta: $WORK/virtioa.qcow2 ($(du -h virtioa.qcow2 | cut -f1))"

# ---- 6. instalação no EVE-NG / PNETLab
[ "$INSTALL" = 1 ] || { echo "   Para instalar: sudo $0 --install   (no servidor do EVE-NG/PNETLab)"; exit 0; }
[ "$(id -u)" = 0 ] || { echo "--install precisa de root" >&2; exit 1; }
[ -d /opt/unetlab/addons/qemu ] || { echo "não achei /opt/unetlab/addons/qemu: isto é um EVE-NG/PNETLab?" >&2; exit 1; }

if [ "$TEMPLATE" = custom ]; then
  DEST=/opt/unetlab/addons/qemu/huaweisim-ne8000
  for arch in intel amd; do
    [ -d "/opt/unetlab/html/templates/$arch" ] && install -m 0644 "$HERE/huaweisim.yml" "/opt/unetlab/html/templates/$arch/huaweisim.yml"
  done
  CT=/opt/unetlab/html/includes/custom_templates.yml
  if ! grep -qs 'name: huaweisim' "$CT"; then
    [ -f "$CT" ] || printf -- '---\n' > "$CT"
    sed -i '/^\.\.\.$/d' "$CT"
    grep -q '^custom_templates:' "$CT" || echo 'custom_templates:' >> "$CT"
    printf '  - name: huaweisim\n    listname: Huawei NE8000 (huawei-sim)\n...\n' >> "$CT"
  fi
else
  DEST=/opt/unetlab/addons/qemu/linux-huawei-ne8000-sim
fi
mkdir -p "$DEST"
install -m 0644 virtioa.qcow2 "$DEST/virtioa.qcow2"
if [ -x /opt/unetlab/wrappers/unl_wrapper ]; then
  /opt/unetlab/wrappers/unl_wrapper -a fixpermissions
fi
echo ">> instalado em $DEST"
