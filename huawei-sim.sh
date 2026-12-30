#!/usr/bin/env bash
# huawei-sim — comandos para Ubuntu 24.04 / Debian
#
#   ./huawei-sim.sh instalar            instala Python/venv e as dependências (uma vez)
#   ./huawei-sim.sh iniciar             sobe no terminal (Ctrl+C para parar)
#   ./huawei-sim.sh iniciar --reset     sobe descartando a configuração salva (volta ao config.json)
#   ./huawei-sim.sh servico             instala como serviço (sobe sozinho no boot) e inicia
#   ./huawei-sim.sh parar | reiniciar | status | logs
#   ./huawei-sim.sh remover-servico     tira o serviço do systemd
#   ./huawei-sim.sh testar              confere se as portas estão respondendo
#   ./huawei-sim.sh firewall            libera as portas no ufw (se estiver ativo)
#   ./huawei-sim.sh atualizar ARQ.zip   atualiza o código mantendo configuração, usuários e venv
#   ./huawei-sim.sh testes              roda os testes automáticos
#
set -euo pipefail

DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
VENV="$DIR/.venv"
PY="$VENV/bin/python"
SERVICE="huawei-sim"
UNIT="/etc/systemd/system/$SERVICE.service"
CONFIG="${HUAWEI_SIM_CONFIG:-config.json}"

verde() { printf '\033[32m%s\033[0m\n' "$*"; }
amarelo() { printf '\033[33m%s\033[0m\n' "$*"; }
erro() { printf '\033[31mErro: %s\033[0m\n' "$*" >&2; exit 1; }

porta() {   # porta <ssh|telnet|coa>
    local py=python3
    [ -x "$PY" ] && py="$PY"
    "$py" - "$DIR/$CONFIG" "$1" <<'EOF'
import json, sys
c = json.load(open(sys.argv[1], encoding="utf-8"))
k = sys.argv[2]
d = {"ssh": 2222, "telnet": 2323}
print(c.get("coa", {}).get("port", 3799) if k == "coa" else c.get("ports", {}).get(k, d[k]))
EOF
}

servico_existe() { [ -f "$UNIT" ]; }
servico_ativo() { systemctl is-active --quiet "$SERVICE" 2>/dev/null; }

precisa_instalar() {
    [ -x "$PY" ] || erro "ambiente não instalado. Rode primeiro: ./huawei-sim.sh instalar"
}

cmd_instalar() {
    if ! command -v python3 >/dev/null || ! python3 -c "import venv, ensurepip" 2>/dev/null; then
        amarelo "Instalando python3, python3-venv e unzip (pede a senha do sudo)..."
        sudo apt update
        sudo apt install -y python3 python3-venv unzip
    fi
    python3 - <<'EOF' || erro "é preciso Python 3.11 ou superior"
import sys
sys.exit(0 if sys.version_info >= (3, 11) else 1)
EOF
    if [ ! -x "$PY" ]; then
        amarelo "Criando o ambiente virtual em $VENV ..."
        python3 -m venv "$VENV"
    fi
    "$PY" -m pip install --quiet --upgrade pip
    "$PY" -m pip install --quiet -r "$DIR/requirements.txt"
    chmod +x "$DIR/huawei-sim.sh"
    verde "Instalado. Para subir: ./huawei-sim.sh iniciar   (ou ./huawei-sim.sh servico)"
}

cmd_iniciar() {
    precisa_instalar
    if servico_ativo; then
        erro "o serviço $SERVICE já está rodando (portas ocupadas). Use: ./huawei-sim.sh parar"
    fi
    cd "$DIR"
    exec "$PY" -m huawei_sim --config "$CONFIG" "$@"
}

cmd_servico() {
    precisa_instalar
    local usuario
    usuario="$(id -un)"
    amarelo "Criando $UNIT (pede a senha do sudo)..."
    sudo tee "$UNIT" >/dev/null <<EOF
[Unit]
Description=huawei-sim (simulador Huawei NE8000)
After=network-online.target
Wants=network-online.target

[Service]
User=$usuario
WorkingDirectory=$DIR
ExecStart=$PY -m huawei_sim --config $CONFIG
KillSignal=SIGTERM
TimeoutStopSec=20
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
    sudo systemctl daemon-reload
    sudo systemctl enable --now "$SERVICE"
    sleep 2
    systemctl --no-pager --lines=8 status "$SERVICE" || true
    verde "Serviço instalado: sobe sozinho no boot. Logs: ./huawei-sim.sh logs"
}

cmd_remover_servico() {
    servico_existe || { amarelo "O serviço não está instalado."; return; }
    sudo systemctl disable --now "$SERVICE" || true
    sudo rm -f "$UNIT"
    sudo systemctl daemon-reload
    verde "Serviço removido."
}

cmd_parar() {
    if servico_existe; then
        sudo systemctl stop "$SERVICE"
        verde "Parado."
    else
        amarelo "Sem serviço instalado. Se está rodando num terminal, use Ctrl+C nele."
    fi
}

cmd_reiniciar() {
    servico_existe || erro "sem serviço instalado. Rode: ./huawei-sim.sh servico"
    sudo systemctl restart "$SERVICE"
    verde "Reiniciado."
}

cmd_status() {
    if servico_existe; then
        systemctl --no-pager --lines=10 status "$SERVICE" || true
    else
        amarelo "Sem serviço instalado."
    fi
    echo
    cmd_testar || true
}

cmd_logs() {
    servico_existe || erro "sem serviço instalado (no terminal, os logs aparecem na própria tela)."
    journalctl -u "$SERVICE" -f -n 50
}

escutando_tcp() {
    if command -v ss >/dev/null; then
        ss -ltn "sport = :$1" 2>/dev/null | grep -q LISTEN
    else
        (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
    fi
}

cmd_testar() {
    local ok=0 p
    for k in ssh telnet; do
        p="$(porta "$k")"
        if escutando_tcp "$p"; then
            verde "  [ok] $k escutando na porta $p"
        else
            amarelo "  [--] $k NÃO está escutando na porta $p"
            ok=1
        fi
    done
    p="$(porta coa)"
    if ! command -v ss >/dev/null; then
        :   # sem ss não dá para conferir UDP
    elif ss -lun "sport = :$p" 2>/dev/null | grep -q ":$p"; then
        verde "  [ok] CoA/DM escutando na porta UDP $p"
    else
        amarelo "  [--] CoA/DM NÃO está escutando na porta UDP $p"
    fi
    echo
    echo "  IPs desta máquina: $(hostname -I 2>/dev/null || echo '?')"
    echo "  Conectar (no próprio PC):  ssh admin@127.0.0.1 -p $(porta ssh)    senha: Huawei@123"
    echo "  Automação/NMS:             IP 127.0.0.1 (ou um dos IPs acima)  porta $(porta ssh)"
    return $ok
}

cmd_firewall() {
    if ! command -v ufw >/dev/null || ! sudo ufw status | grep -q "Status: active"; then
        amarelo "ufw não está ativo: nada a liberar."
        return
    fi
    sudo ufw allow "$(porta ssh)/tcp"
    sudo ufw allow "$(porta telnet)/tcp"
    sudo ufw allow "$(porta coa)/udp"
    verde "Portas liberadas no ufw."
}

cmd_atualizar() {
    local zip="${1:-}"
    [ -n "$zip" ] || erro "informe o zip. Ex.: ./huawei-sim.sh atualizar ~/Downloads/huawei-sim.zip"
    [ -f "$zip" ] || erro "arquivo não encontrado: $zip"
    command -v unzip >/dev/null || sudo apt install -y unzip
    local tmp
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' RETURN
    unzip -q -o "$zip" -d "$tmp"
    local src="$tmp/huawei-sim"
    [ -d "$src/huawei_sim" ] || erro "o zip não parece ser do huawei-sim"
    local estava_ativo=0
    if servico_ativo; then estava_ativo=1; sudo systemctl stop "$SERVICE"; fi
    # mantém: config.json (se já existir), sim_state*.json, chave SSH e .venv
    if [ -f "$DIR/$CONFIG" ]; then
        cp "$src/config.json" "$DIR/config.json.novo"
        rm -f "$src/config.json"
        amarelo "config.json mantido. O da versão nova ficou em config.json.novo (compare se quiser)."
    fi
    rm -rf "$DIR/huawei_sim"
    cp -a "$src/." "$DIR/"
    chmod +x "$DIR/huawei-sim.sh"
    "$PY" -m pip install --quiet -r "$DIR/requirements.txt" 2>/dev/null || cmd_instalar
    local ver
    ver="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$DIR/huawei_sim/__init__.py")"
    verde "Atualizado para a versão $ver."
    if [ "$estava_ativo" = 1 ]; then sudo systemctl start "$SERVICE"; verde "Serviço reiniciado."; fi
}

cmd_testes() {
    precisa_instalar
    cd "$DIR"
    "$PY" -W ignore -m unittest tests.test_e2e tests.test_features tests.test_golden tests.test_radius_acl \
        tests.test_cli_users
}

ajuda() { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; }

acao="${1:-ajuda}"
shift || true
case "$acao" in
    instalar) cmd_instalar ;;
    iniciar|start) cmd_iniciar "$@" ;;
    servico) cmd_servico ;;
    remover-servico) cmd_remover_servico ;;
    parar|stop) cmd_parar ;;
    reiniciar|restart) cmd_reiniciar ;;
    status) cmd_status ;;
    logs) cmd_logs ;;
    testar) cmd_testar ;;
    firewall) cmd_firewall ;;
    atualizar) cmd_atualizar "$@" ;;
    testes) cmd_testes ;;
    ajuda|-h|--help|help) ajuda ;;
    *) ajuda; erro "comando desconhecido: $acao" ;;
esac
