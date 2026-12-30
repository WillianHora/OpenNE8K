# Instalar no EVE-NG ou PNETLab

Este guia usa a **imagem pronta** do simulador. Não precisa compilar nada. Para gerar a sua própria imagem, veja a seção "EVE-NG / PNETLab" do [README](../README.md).

## Antes de começar

- Servidor EVE-NG (Community ou Pro) ou PNETLab, com acesso `root` por SSH.
- Virtualização aninhada (KVM) ativa, se o servidor for uma VM.
- Cerca de 300 MB livres, e 1 GB de RAM para cada nó.

Todos os comandos abaixo rodam **no servidor do EVE-NG/PNETLab, como root**.

## 1. Baixar a imagem

A pasta precisa começar com `huaweisim-`, e o arquivo precisa se chamar `virtioa.qcow2`.

```bash
VERSAO=2026.12.30
URL=https://github.com/WillianHora/OpenNE8K/releases/download/v$VERSAO
PASTA=/opt/unetlab/addons/qemu/huaweisim-ne8000-$VERSAO

mkdir -p $PASTA && cd $PASTA
wget $URL/huaweisim-ne8000-$VERSAO.qcow2
wget $URL/huaweisim-ne8000-$VERSAO.qcow2.sha256
sha256sum -c huaweisim-ne8000-$VERSAO.qcow2.sha256      # precisa mostrar OK (ou SUCESSO)
mv huaweisim-ne8000-$VERSAO.qcow2 virtioa.qcow2
rm huaweisim-ne8000-$VERSAO.qcow2.sha256
```

**Servidor sem internet:** baixe os arquivos no seu computador, pela página de [Releases](https://github.com/WillianHora/OpenNE8K/releases), e copie com `scp` para a mesma pasta, já com o nome `virtioa.qcow2`.

## 2. Instalar o template

O template faz o nó aparecer na lista como **Huawei NE8000 (huawei-sim)**, com os nomes de porta certos.

```bash
YML=https://raw.githubusercontent.com/WillianHora/OpenNE8K/main/eve-ng/huaweisim.yml
for arch in intel amd; do
  D=/opt/unetlab/html/templates/$arch
  [ -d $D ] && wget -O $D/huaweisim.yml $YML
done

CT=/opt/unetlab/html/includes/custom_templates.yml
if ! grep -qs 'name: huaweisim' $CT; then
  [ -f $CT ] || printf -- '---\n' > $CT
  sed -i '/^\.\.\.$/d' $CT
  grep -q '^custom_templates:' $CT || echo 'custom_templates:' >> $CT
  printf '  - name: huaweisim\n    listname: Huawei NE8000 (huawei-sim)\n...\n' >> $CT
fi
```

**Se preferir não mexer nos templates:** use o template "Linux", que já existe. No passo 1, troque a pasta por `/opt/unetlab/addons/qemu/linux-huawei-ne8000-sim` e, ao criar o nó, escolha **4 placas** e **Console: telnet**.

## 3. Corrigir as permissões

```bash
/opt/unetlab/wrappers/unl_wrapper -a fixpermissions
```

## 4. Criar o nó no lab

1. Recarregue a página do EVE-NG/PNETLab.
2. No lab, adicione um nó e escolha **Huawei NE8000 (huawei-sim)**.
3. Mantenha 1 vCPU, 1024 MB de RAM e 4 placas. Para usar mais portas, aumente até 9.
4. Ligue as portas:

| Placa | Interface | Uso |
|---|---|---|
| e0 | `GigabitEthernet0/0/0` | gerência; pega IP por DHCP |
| e1 | `GigabitEthernet0/0/1` | uplink (BGP) |
| e2 | `GigabitEthernet0/0/2` | acesso dos assinantes: PPPoE na VLAN 100 |
| e3 a e8 | `GigabitEthernet0/0/3` a `0/0/8` | livres |

5. Inicie o nó e abra o console. A CLI aparece em menos de um minuto.

## 5. Primeiro acesso

| Acesso | Porta | Usuário e senha |
|---|---|---|
| CLI (console, SSH ou Telnet) | 22 / 23 | `admin` / `Huawei@123` |
| Linux da VM, para manutenção | 2200 | `root` / `huawei-sim` |

> **As senhas são públicas.** Use a imagem só em laboratório e não exponha o nó à internet. Troque a do Linux com `passwd`. As da CLI ficam em `cli_users`, no `/etc/huawei-sim/config.json` (depois rode `systemctl restart huawei-sim`).

Veja o IP que a gerência recebeu:

```
display ip interface brief
```

Sem DHCP na rede, configure um IP fixo:

```
system-view
interface GigabitEthernet0/0/0
 ip address 192.168.36.11 24
 quit
ip route-static 0.0.0.0 0 192.168.36.1
commit
```

## 6. Testar

**BGP**, com um vizinho em `172.16.0.1` ligado na e1:

```
system-view
interface GigabitEthernet0/0/1
 ip address 172.16.0.2 30
 quit
bgp 65000
 peer 172.16.0.1 as-number 65001
 commit
 return
display bgp peer
```

**PPPoE**, com um MikroTik cuja `ether1` está ligada na e2:

```
/interface vlan add name=vlan100 vlan-id=100 interface=ether1
/interface pppoe-client add name=pppoe-out1 interface=vlan100 user=teste@isp1 password=Huawei@123 add-default-route=yes disabled=no
```

No simulador, confira com `display access-user`.

Para RADIUS/ERP, SNMP e NetStream, veja o [README](../README.md).

## Atualizar para uma versão nova

Instale a versão nova em outra pasta, repetindo os passos 1 e 3, e escolha a imagem nova ao criar o nó. **Não substitua nem apague a imagem de uma versão em uso:** o disco de cada nó depende dela, e a troca corrompe o nó.

## Problemas comuns

| Sintoma | O que verificar |
|---|---|
| O nó não aparece na lista ou aparece desabilitado | nome da pasta (`huaweisim-...`) e do arquivo (`virtioa.qcow2`); recarregue a página |
| O nó não liga | rode o `fixpermissions` do passo 3; confira se `/dev/kvm` existe no servidor |
| Console em branco | espere um minuto e tecle Enter; no template "Linux", o console precisa ser **telnet** |
| Gerência sem IP | a e0 precisa estar ligada a uma rede com DHCP (Cloud/pnet), ou use IP fixo |
| O serviço não responde | entre no Linux pela porta 2200 e veja `journalctl -u huawei-sim` |
