# OpenNE8K — Simulador do Huawei VRP8 (NE40E / NetEngine 8000): roteador BGP e BRAS PPPoE

Simulador do **VRP8**, o sistema dos roteadores Huawei NE40E e NetEngine 8000, para uso em laboratório. Reproduz a CLI (views, `?`, Tab, `commit` em duas etapas, rollback e mensagens de erro) e funciona nos dois papéis do equipamento:

- **Roteador:** BGP real com outros roteadores (IPv4 e IPv6), rotas estáticas, subinterfaces dot1q/QinQ e ACL.
- **BRAS:** servidor PPPoE, AAA/RADIUS com CoA, pools IPv4/IPv6 e controle de banda.

Também tem SNMP, NetStream/NetFlow e syslog para monitoramento. Serve para estudar o VRP8, testar automações e validar integrações com RADIUS, ERP e monitoramento sem precisar da imagem oficial nem mexer na rede de produção.

O pacote e os scripts usam o nome `huawei-sim`.

> Projeto independente, sem vínculo com a Huawei. Não é um equipamento real nem substitui a homologação no NE8000. Os formatos de saída imitam o VRP8, mas podem diferir em detalhes da versão da sua rede. Veja a seção "Ajustar ao seu NE8000".

## O que ele simula

| Recurso | Como acessar | Para que serve |
|---|---|---|
| CLI VRP8 com `?`, Tab, histórico e `---- More ----` | SSH porta **2222** / Telnet porta **2323** | estudar a CLI e testar automações (Netmiko, Paramiko, telnet) |
| **Servidor PPPoE real** nas placas da VM (PAP/CHAP, IP e DNS do pool, tráfego roteado) | cliente PPPoE (MikroTik, roteador) na interface de acesso | assinante de verdade discando no lab |
| AAA, domínios, pools IPv4/IPv6, banda por qos-profile | `display access-user`, `cut access-user` | sessões, autenticação, IP do pool, banda |
| Autenticação RADIUS (PAP) + Accounting Start/Interim/Stop/**On/Off** | o simulador é o **NAS** e fala com o RADIUS do ERP | ERP vê o cliente online, consumo, tempo |
| Failover entre servidores RADIUS (peso, `master-backup`/`loading-share`, estado up/down) | `display radius-server configuration` | testar RADIUS secundário |
| Fila de accounting: Start/Stop guardados durante quedas e reenviados em ordem | `display radius-server packet` | testar sessões órfãs no `radacct` |
| CoA e Disconnect (RFC 5176), com Message-Authenticator | UDP **3799** | ERP troca plano / bloqueia / derruba |
| Rotatividade (quedas e reconexões) | `churn` no `config.json` | testar como o ERP e o monitoramento acompanham |
| SNMP v1/v2c (IF-MIB com contadores 64 bits, BGP4-MIB, CPU/memória Huawei) + traps | UDP **1161** | gráficos de link, NOC, alarmes |
| **BGP** real (sessões TCP, IPv4 e IPv6, MD5) anunciando os pools do BRAS | TCP **179** + CLI `bgp` | testar peering, anúncio de pools, monitoramento de sessão |
| **NetFlow/NetStream** v5, v9 e IPFIX gerado pelo tráfego dos assinantes | UDP para o coletor (`ip netstream export host`) | coletor de fluxo, top talkers, AS de destino |
| Syslog | UDP 514 (opcional) | NOC, alarmes |
| Vários BRAS no mesmo processo | `instances` no config.json | gerência de vários concentradores |

## Usando a CLI

### Ajuda (`?`) e autocompletar (Tab)

Funciona como no equipamento, em qualquer view:

```
<BRAS-LAB-01>display ?                 lista os próximos comandos com descrição
<BRAS-LAB-01>display access-user ?     mostra username, user-id, verbose, |, <cr> ...
<BRAS-LAB-01>dis acc?                  lista as palavras que começam com "acc"
[~BRAS-LAB-01-aaa]local-user x level ? mostra o tipo do parâmetro: INTEGER<0-3>
<BRAS-LAB-01>dis acc<Tab>              completa para "dis access-user "
<BRAS-LAB-01>display i<Tab><Tab>       alterna entre interface / ip / ipv6
[~BRAS-LAB-01-aaa]domain i<Tab>         completa com o nome de um domínio já criado ("domain isp1 ")
```

O Tab também completa nomes já configurados: domínios, authentication-scheme, accounting-scheme, grupos RADIUS, pools IPv4/IPv6, prefixos IPv6, local-users, qos-profiles, peers BGP e ACLs. Vale inclusive para o que foi criado e ainda não teve `commit`.

- **Setas ↑/↓**: histórico de comandos. **Ctrl+U** apaga a linha. **Ctrl+C** cancela.
- **Paginação**: saídas maiores que `screen_length` (padrão 24) param em `---- More ----`. Espaço avança uma página, Enter avança uma linha e qualquer outra tecla encerra. `screen-length 0 temporary` desliga (o Netmiko já faz isso sozinho).
- **Erros como no VRP**: `Unrecognized command`, `Incomplete command`, `Wrong parameter` e `Ambiguous command`, sempre com o `^` na posição certa. Um parâmetro inválido não derruba mais a sessão.

### Usuários SSH/Telnet e níveis

Há dois tipos de usuário que entram na CLI:

- **`cli_users` do `config.json`** (ex.: `admin`): sempre entram, mesmo no modo estrito, para não trancar o laboratório. Aceita `"senha"` (nível 3) ou `{"password": "...", "level": N}`.
- **`local-user` do AAA**, como no NE8000: criados pela CLI. Valem logo depois do `commit`.

```
system-view
aaa
 local-user tecnico password cipher Tec@2026
 local-user tecnico service-type ssh telnet
 local-user tecnico level 3
 commit
```

| Nível | Pode |
|---|---|
| 0 | `ping`, `tracert`, `quit`, `screen-length` |
| 1 | + todos os `display` |
| 2 | + `system-view` e configuração, `cut access-user`, `test-aaa` |
| 3 a 15 | + `local-user`, `ssh user`, `user-interface`, `save`, `rollback`, `free user-interface` |

Comandos acima do nível do usuário ficam ocultos no `?` e retornam `Unrecognized command`, como no VRP. Sem a linha `level`, o usuário entra com nível 0.

- **Bloquear:** `local-user tecnico state block` recusa o login sem apagar o usuário. `state active` libera de novo.
- **Motivo da recusa:** aparece no log de eventos (`cli-login-failed`, campo `reason`), por exemplo `wrong password`, `user is blocked` ou `service-type telnet is not configured for the user`.
- **Sessões abertas:** `display users` lista cada VTY com usuário, IP, tipo (SSH/TEL) e tempo ocioso, com `+` na sua. `free user-interface vty N` derruba uma sessão, por exemplo para testar como uma automação reage a uma queda.
- **Limites:** são 21 VTYs no máximo. A partir daí, o login recebe `The number of VTY users reaches the upper limit`. `user-interface vty 0 4` / `idle-timeout M S` desconecta sessões ociosas (desligado por padrão).

**Modo estrito** (`"strict_login": true` no `config.json`). O login de `local-user` passa a exigir o que o NE8000 exige:

```
stelnet server enable
telnet server enable
ssh user tecnico
ssh user tecnico authentication-type password
ssh user tecnico service-type stelnet
user-interface vty 0 4
 authentication-mode aaa
 protocol inbound all
```

Sem o modo estrito, esses comandos são aceitos e aparecem na configuração, mas não bloqueiam o login. A exigência exata do `ssh user` varia conforme a versão e a configuração do VRP (por exemplo, `ssh authentication-type default password`). Por isso o modo estrito vem desligado; confira no seu NE8000.

### Commit em duas etapas e rollback

- Alterações ficam na configuração candidata (prompt `[*...]`) até o `commit`. Sair sem commit pergunta `[Y/N/C]`.
- `commit trial [segundos]` (60 a 65535, padrão 600) aplica e desfaz sozinho se não for confirmado com `commit` dentro do prazo. `abort trial` desfaz na hora e `display configuration trial status` mostra o tempo restante. É o fluxo indicado para mudanças arriscadas, como as que podem cortar o próprio acesso.
- `commit label NOME`, `abort` (descarta e volta para a user view), `display configuration candidate [changes]`.
- `display configuration commit list`, `rollback configuration to commit-id N`, `rollback configuration to label NOME` e `rollback configuration last N`, todos na user view.
- O commit **reaplica as suas alterações sobre a configuração atual**. Mudanças feitas nesse meio-tempo por outra sessão são mantidas. Se alguma alteração não puder mais ser aplicada, por exemplo porque outra pessoa apagou o pool, o commit avisa com `Warning: "..." was not applied`.

### Comandos

- **Consulta:** `display version | clock | users | this | device | license | cpu-usage | memory-usage`, `display current-configuration [configuration aaa|ip-pool|radius-server|qos-profile|ipv6|interface]`, `display interface brief`, `display ip interface brief` (IPs de cada interface, como gerência e loopback).
- **Assinantes:** `display access-user [username|user-id|domain|ip-address|mac-address|interface X] [verbose]`, `display access-user statistics`, `display access-user online-total`, `display aaa online-fail-record [username X]`, `display aaa offline-record [username X]`.
- **Recursos:** `display ip pool [name X [used]]`, `display ipv6 pool [name X]`, `display ipv6 prefix [name X]`, `display domain [name X]`, `display local-user [username X]`, `display qos-profile configuration [X]`.
- **RADIUS:** `display radius-server configuration [group X]` (peso, algoritmo, origem e estado up/down de cada servidor), `display radius-server packet [group X]` (contadores de auth, acct, fila de accounting e CoA/DM), `display radius-server authorization`, `test-aaa usuario senha radius-template|radius-group GRUPO`.
- **ACL:** `display acl 3000`, `display acl all`.
- **Filtros:** `| include`, `| exclude`, `| begin`, `| count`.
- **Acesso:** `display users`, `display ssh user-information [usuário]`, `display ssh server status`, `display telnet server status`, `display current-configuration configuration user-interface`.
- **Configuração:** `sysname`, `aaa`, `domain` (`authentication-scheme`, `accounting-scheme`, `ip-pool`, `ipv6-pool`, `radius-server group`), `authentication-scheme`/`authentication-mode local|radius|none` (até 3, em ordem), `accounting-scheme`/`accounting-mode`/`accounting interim interval N [second] [traffic] [hash]` (minutos, ou segundos com `second`; 0 desliga), `accounting send-update`, `local-user ... password|service-type|level`, `ip pool X bas local` (`gateway`, `section`, `dns-server`), `ipv6 prefix X local|delegation` (`prefix X/L` no `local`, um /64 por usuário; `prefix X/L delegating-prefix-length N` no `delegation`), `ipv6 pool X bas local|delegation` (`prefix`, `dns-server`), `qos-profile X` (`car cir N [pir M] inbound|outbound`), `radius-server group` (`radius-server authentication|accounting IP PORTA [weight N]`, `shared-key-cipher`, `radius-server algorithm master-backup|loading-share`, `radius-server timeout N`, `radius-server retransmit N`, `radius-server source interface X` ou `source ip-address X`), `radius-server authorization IP [destination-port P] shared-key-cipher X [server-group G]` (secret do CoA/DM por cliente), `acl [number] N` (`rule [ID] permit|deny ...`, `undo rule ID`, `description`, `step`), `interface ...` (`ip address IP MÁSCARA [sub]`, `shutdown`, `description`, `bas` e os `undo`; outras linhas são guardadas como texto), e os `undo` correspondentes.
- **Interfaces:** `interface <tipo><número>` com os tipos do VRP no `?` (`GigabitEthernet`, `Eth-Trunk`, `LoopBack`, `NULL`, `Virtual-Template`), número colado ou separado e abreviações (`int g0/0/2`, `interface GE0/0/2.100`, `interface lo0`); `undo interface` para subinterface, LoopBack, VT e Eth-Trunk. Cada tipo aceita só os comandos que o equipamento aceita: `user-vlan` só em subinterface (entra na view `...-vlan-INI-FIM`); `bas` e `pppoe-server bind` só em interface de acesso (não na GE0/0/0 de gerência); `ppp authentication-mode` só na Virtual-Template; `shutdown` não existe na LoopBack. Comando desconhecido dá `Unrecognized command` e não vai para a configuração; repetir um comando não duplica a linha; o `display` segue a ordem fixa do VRP, não a ordem de digitação. Entrar numa view que já existe não deixa nada pendente (o prompt continua `[~...]`).
- **Operação:** `cut access-user username|user-id|domain|ip-address|mac-address|interface X | all` (no `aaa`), `commit`, `return`, `quit`, `save`, `screen-length N temporary`, `ping [-a origem] [-c N] [-s tamanho] [-t timeout-ms] [-m intervalo-ms] [-i interface] destino`, `ping ipv6 ...`, `tracert [-a origem] [-f ttl] [-m ttl-máx] [-w timeout-ms] destino`, `display arp [all|dynamic|static|interface X]`.

## Instalação no Windows 11

1. Instale o Python 3.11 ou superior pelo python.org, marcando **Add python.exe to PATH**.
2. Descompacte o `huawei-sim.zip` em uma pasta, por exemplo `C:\lab\huawei-sim`.
3. No PowerShell, dentro da pasta, instale a dependência do SSH (o resto usa só a biblioteca padrão):
   ```powershell
   pip install -r requirements.txt
   ```
4. Inicie o simulador:
   ```powershell
   python -m huawei_sim --config config.json
   ```
   Ou dê dois cliques em `iniciar.bat`.
5. Libere as portas no Firewall do Windows, se o ERP ou outra máquina for acessar (PowerShell como administrador):
   ```powershell
   New-NetFirewallRule -DisplayName "huawei-sim" -Direction Inbound -Protocol TCP -LocalPort 2222,2323 -Action Allow
   New-NetFirewallRule -DisplayName "huawei-sim UDP" -Direction Inbound -Protocol UDP -LocalPort 3799,1161 -Action Allow
   ```

Teste o acesso:

```powershell
ssh admin@localhost -p 2222        # senha: Huawei@123
```

**Atualizando da versão 0.1:** o `sim_state.json` antigo continua valendo. As seções novas (QoS, IPv6) entram automaticamente a partir do `config.json`. Use `--reset` só se quiser descartar o que foi configurado pela CLI.

### Ubuntu 24.04 / Debian

O script `huawei-sim.sh` faz tudo. Extraia o zip (por exemplo em `~/lab`) e rode:

```bash
cd ~/lab/huawei-sim
chmod +x huawei-sim.sh          # só se o arquivo perdeu a permissão de execução
./huawei-sim.sh instalar        # uma vez: python3-venv + dependências (pede sudo se faltar algo)
./huawei-sim.sh iniciar         # sobe no terminal; Ctrl+C para parar
```

Outros comandos:

| Comando | O que faz |
|---|---|
| `./huawei-sim.sh servico` | instala como serviço do systemd (sobe sozinho no boot) e inicia |
| `./huawei-sim.sh parar` / `reiniciar` / `status` / `logs` | controla o serviço |
| `./huawei-sim.sh testar` | confere se SSH, Telnet e CoA estão escutando e mostra os IPs da máquina |
| `./huawei-sim.sh firewall` | libera as portas no `ufw` (se ativo) |
| `./huawei-sim.sh atualizar ~/Downloads/huawei-sim.zip` | atualiza o código mantendo `config.json`, `sim_state.json` (usuários e configuração feitos pela CLI), a chave SSH e o venv; o `config.json` novo fica em `config.json.novo` |
| `./huawei-sim.sh iniciar --reset` | sobe voltando ao `config.json` (apaga o que foi feito pela CLI) |
| `./huawei-sim.sh remover-servico` | tira do systemd |
| `./huawei-sim.sh testes` | roda os testes automáticos |

O IP que aparece na `GigabitEthernet0/0/0` do `display ip interface brief` é do Huawei **simulado**, não da máquina. Para conectar, use `127.0.0.1` (no próprio PC) ou o IP real do Ubuntu (`hostname -I`), porta 2222.

### Docker / PNETLab

```bash
docker build -t huawei-sim .
docker run -d --name bras01 -p 2222:2222 -p 2323:2323 -p 3799:3799/udp \
  -p 161:1161/udp -p 179:179 -v huawei-sim-data:/data huawei-sim
```

O estado, as sessões salvas e a chave SSH ficam no volume `/data`. Para usar outro `config.json`, monte-o em `/app/config.json`. Numa VM Ubuntu sem Docker basta `python3 -m huawei_sim`.

### EVE-NG / PNETLab (imagem QEMU)

O simulador vira um nó de roteador no lab: o console do nó abre direto na CLI do Huawei, e o que você configura nas interfaces (`ip address`, `ip address dhcp-alloc`, `shutdown`, `ip route-static`) vai para as placas de rede reais da VM. Cada `LoopBack` além do `LoopBack0` vira uma placa dummy no Linux, com o mesmo nome. Assim o nó pinga, fecha BGP, responde SNMP e exporta NetFlow pelo IP que você configurou, como um NE8000.

O `ping`, o `tracert` e o `display arp` são de verdade: usam o ping e o traceroute do Linux da VM e a tabela de vizinhos do kernel. Destino sem rota ou sem resposta dá `Request time out`, e o `display arp` mostra o MAC real de quem respondeu. Fora da VM (Docker, Windows, Ubuntu), eles usam a rede da própria máquina. Funciona no EVE-NG Community, no Pro e no PNETLab.

**Jeito mais rápido:** baixe a imagem pronta em [Releases](https://github.com/WillianHora/OpenNE8K/releases) e siga o [passo a passo de instalação](docs/INSTALAR-EVE-NG-PNETLAB.md).

**Gerar e instalar** (no servidor do EVE-NG/PNETLab, que já tem QEMU; precisa de internet para baixar o Debian 13 e os pacotes):

```bash
scp -r huawei-sim root@IP-DO-EVE:/root/
ssh root@IP-DO-EVE
cd /root/huawei-sim
./eve-ng/build-image.sh --install                    # template "Linux" (pasta linux-huawei-ne8000-sim)
./eve-ng/build-image.sh --install --template custom  # ou: template próprio "Huawei NE8000 (huawei-sim)"
```

O script também roda em qualquer Linux com `qemu-system-x86_64` (sem `--install`) e deixa a imagem em `build/virtioa.qcow2`; aí é só copiar para `/opt/unetlab/addons/qemu/linux-huawei-ne8000-sim/` no EVE e rodar `/opt/unetlab/wrappers/unl_wrapper -a fixpermissions`.

**No lab:**

| Item | Valor |
|---|---|
| Recursos | 1 vCPU, 1 GB de RAM, 4 placas (no template "Linux", ajuste para 4 placas e **Console: telnet**) |
| Placas | e0 = `GigabitEthernet0/0/0` (gerência), e1 = `GigabitEthernet0/0/1` (uplink), e2 = `GigabitEthernet0/0/2`, e3 = `GigabitEthernet0/0/3`. O equipamento tem GE0/0/1 a GE0/0/8: aumente as placas do nó (até 9) para usar GE0/0/4 em diante (e4..e8). Porta sem placa aparece `down`, como porta sem cabo |
| Console | abre na CLI: `admin` / `Huawei@123` (usuários do `config.json`) |
| Gerência | `GigabitEthernet0/0/0` vem com `ip address dhcp-alloc`: ligue o e0 na rede de gerência (Cloud/pnet) e veja o IP em `display ip interface brief`, ou configure um fixo |
| Serviços | SSH **22** e Telnet **23** (CLI), SNMP **161**, BGP **179**, CoA **3799** (as portas padrão do equipamento) |
| Linux da VM | SSH na porta **2200**, `root` / `huawei-sim` (manutenção; o simulador roda como serviço `huawei-sim`) |

Exemplo de configuração inicial pelo console:

```
system-view
interface GigabitEthernet0/0/0
 ip address 192.168.36.11 24
 quit
interface GigabitEthernet0/0/1
 ip address 172.16.0.2 30
 quit
ip route-static 0.0.0.0 0 172.16.0.1
bgp 65000
 peer 172.16.0.1 as-number 65001
 commit
```

**MAC das placas:** o EVE-NG Community dá a todo nó o MAC `50:00:00:<nó>:00:<placa>`, igual em todos os labs. Então dois "nó 1" de labs diferentes ligados na mesma rede física (pnet0/Cloud) brigam pelo mesmo MAC: o nó pega IP, responde um pouco e some. A imagem troca esse MAC na inicialização por um único e fixo da VM (`02:xx:xx:xx:<nó>:<placa>`, guardado em `/var/lib/huawei-sim/mac-seed`). MACs definidos por você no nó não são alterados. Para desligar: `"host_unique_mac": false`. A troca fica no log do serviço (`journalctl -u huawei-sim`, evento `hostnet-mac`).

O que é salvo com `commit` fica em `/var/lib/huawei-sim/sim_state.json` e sobrevive a reinícios do nó. O `config.json` da VM é o `config.json` do projeto com as mudanças de `eve-ng/vm-overrides.json` (portas padrão, `host_interfaces`, `nas_ip: auto`); para mudar o padrão de todos os nós, edite esses arquivos e gere a imagem de novo. Fora da VM (Windows, Docker, Ubuntu) o `host_interfaces` não existe e o simulador não mexe na rede da máquina.

## Configuração (`config.json`)

| Campo | O que é |
|---|---|
| `cli_users` | Usuários de SSH/Telnet fixos: `"senha"` (nível 3) ou `{"password", "level"}`. Os demais são `local-user` criados pela CLI. |
| `strict_login` | `true` exige `ssh user`, `stelnet/telnet server enable` e `protocol inbound` para o login de `local-user`, como no NE8000. |
| `screen_length` | Linhas por página antes do `---- More ----` (0 desliga). |
| `nas_ip` | IP que o simulador informa ao RADIUS (NAS-IP-Address). Use o IP do Windows na rede do ERP e, de preferência, o mesmo IP da `GigabitEthernet0/0/0` em `initial_config.interfaces`, para o `display ip interface brief` mostrar o endereço que o ERP conhece. |
| `radius_source_ip` | IP de origem dos pacotes RADIUS (`null` = automático). |
| `radius_timeout`, `radius_retries` | Espera e retransmissões por servidor. |
| `radius_dead_time` | Segundos que um servidor sem resposta fica `down` (vai para o fim da fila). |
| `acct_cache` | Fila de accounting: Start/Stop que não chegaram ao RADIUS são guardados (até `max`) e reenviados em ordem a cada `retry_s` segundos. |
| `restart_behavior` | `clean` (padrão): envia **Accounting-On** ao iniciar e **Accounting-Off** ao sair, como um BRAS que reinicia. `persist`: salva as sessões em `sim_state_sessions.json` e as restaura ao iniciar. |
| `coa.port` | Porta UDP base do CoA/DM (padrão 3799). Quem pode mandar CoA/DM e com qual secret vem só do `radius-server authorization` da configuração, como no NE8000. |
| `interim_interval` | Intervalo do Interim-Update (o `Acct-Interim-Interval` do RADIUS tem prioridade). |
| `traffic_profiles` | Só para sessões simuladas restauradas (`restart_behavior: persist`): perfis de tráfego (`light`, `heavy`, `idle`): peso e fração da banda usada. Assinantes `idle` caem por `Idle-Timeout`. |
| `churn` | Rotatividade automática: quedas por minuto, causas e atraso de reconexão. |
| `syslog` | Envio de eventos por syslog (desligado por padrão). |
| `pppoe` | Servidor PPPoE nas placas (só na VM): `enabled`, `mru`, `echo_interval_s`, `echo_timeout_s`. Veja "PPPoE". |
| `snmp` | Socket do agente SNMP (ligado, porta 1161) e OIDs extras. A configuração do agente (communities, versões, SNMPv3, traps) é `snmp-agent` na CLI / `initial_config.snmp`. Veja "SNMP". |
| `bgp` | Speaker BGP: `listen_port` (179), `connect_port` (179), `connect_retry_s`, `max_prefixes` por peer, `source_ip`. A configuração BGP em si (AS, peers, networks) fica em `initial_config.bgp` / CLI. Veja "BGP". |
| `netflow` | Gerador de fluxos: `flows_per_session`, `ipv6_share`, `destinations` (serviços da internet com AS), `bgp_destination_share`, `template_refresh_s`. Coletor, versão e timeouts ficam em `initial_config.netstream` / CLI. Veja "NetFlow". |
| `host_interfaces` | Só para VM (EVE-NG/PNETLab): liga cada interface simulada a uma placa Linux (`{"GigabitEthernet0/0/0": "eth0", "LoopBack0": "lo"}`) e aplica `ip address`, `dhcp-alloc`, `shutdown` e `ip route-static` nela a cada commit. Precisa de root. |
| `nas_ip` | Também aceita `"auto"`: usa o IP da `mgmt_interface` (fixo ou do DHCP). |
| `uplink_interface` | Interface por onde o tráfego dos assinantes sai para a internet (contadores SNMP e ifIndex do NetFlow). Padrão `GigabitEthernet0/0/1`. |
| `instances` | Lista de BRAS extras no mesmo processo. Veja "Vários BRAS". |
| `initial_config.radius_groups.erp` | **Coloque aqui o IP e o secret do RADIUS do seu ERP.** |
| `initial_config.domains` | `isp1` = autenticação local; `erp` = autenticação no RADIUS do ERP. Os dois recebem IPv6 (ND + PD). |
| `initial_config.qos_profiles` | Perfis de banda que o ERP pode mandar por `Huawei-Qos-Profile-Name`. |

O que for alterado pela CLI com `commit` fica salvo em `sim_state.json`. Para voltar ao `config.json`, inicie com `--reset`.

## Integração com o ERP

```
  ERP (cadastro, planos, bloqueio)              automação / NMS
     │  RADIUS 1812/1813  ▲  CoA/DM 3799                 │ SSH 2222 / SNMP
     ▼                    │                              ▼
  ┌──────────────────────────────────────────────────────────┐
  │                 huawei-sim  (finge ser o NE8000)         │
  └──────────────────────────────────────────────────────────┘
          ▲  PPPoE na interface de acesso
          │
     assinantes
```

1. **No ERP**, cadastre um novo concentrador/NAS com:
   - o IP do computador onde roda o simulador;
   - o mesmo secret do `radius_groups.erp.shared_key`;
   - o tipo **Huawei**, se o ERP pedir;
   - a porta de CoA/Disconnect **3799**, com o mesmo secret configurado no simulador em `radius-server authorization IP-DO-ERP shared-key-cipher SECRET` (sem essa linha o simulador ignora o CoA/Disconnect, como o NE8000).
2. **No `config.json`**, aponte `radius_groups.erp` para o IP do RADIUS do ERP.
3. **Cadastre no ERP um cliente de teste** com login PPPoE, por exemplo `cliente1@erp`. O domínio `@erp` faz o simulador consultar o RADIUS. Se o ERP usa logins sem domínio, mude `default_domain` para `erp`.
4. **Teste a autenticação sem criar sessão:** na CLI, `test-aaa cliente1@erp senha radius-template erp`. O comando mostra os atributos que o ERP devolveu.
5. **Conecte o cliente** por PPPoE na interface de acesso (veja "PPPoE") e confira com `display access-user username cliente1@erp verbose`.
6. **Teste as ações do ERP:** bloquear/derrubar (Disconnect-Request), trocar plano (CoA com taxa ou `Huawei-Qos-Profile-Name`), inadimplente (Access-Reject com `Reply-Message`: o registro aparece em `display aaa online-fail-record`).

### Atributos RADIUS aceitos

| Atributo | No Access-Accept | No CoA |
|---|---|---|
| `Framed-IP-Address` (8) | IP fixo (conflito → recusa) | — |
| `Framed-Pool` (88) | pool IPv4 a usar | — |
| `Framed-IPv6-Prefix` (97), `Delegated-IPv6-Prefix` (123) | prefixos IPv6 fixos | — |
| `Framed-IPv6-Pool` (100) | pool IPv6 a usar | — |
| `Huawei-Input/Output-Average-Rate` (2011/2, 2011/5) | banda (bps) | troca a banda |
| `Huawei-Input/Output-Peak-Rate` (2011/3, 2011/6) | pico (bps) | troca o pico |
| `Huawei-Qos-Profile-Name` (2011/31) | aplica o qos-profile | troca o qos-profile (NAK 407 se não existir) |
| `Huawei-Domain-Name` (2011/138) | move o usuário de domínio (ex.: bloqueio) | — |
| `Filter-Id` (11), `Session-Timeout` (27), `Idle-Timeout` (28), `Acct-Interim-Interval` (85) | aplicados | atualizados |

**CoA/DM, como no NE8000:**
- só é aceito do IP de origem configurado em `radius-server authorization IP [destination-port P] shared-key-cipher SECRET [server-group G]`. Outro IP, secret errado ou pacote que chegou em porta diferente do `destination-port` (padrão 3799) é **descartado sem resposta** (o ERP vê "No reply"). Os descartes aparecem em `display radius-server packet`;
- com `server-group G`, o CoA/DM só alcança usuários de domínio que usam o grupo `G`;
- a sessão é localizada por `User-Name`, `Acct-Session-Id`, `Framed-IP-Address` e `Calling-Station-Id` (MAC); todos os que vierem no pacote precisam bater. Sessão não encontrada → NAK com `Error-Cause` 503. O ERP manda `User-Name` + `Framed-IP-Address` + um atributo de taxa por CoA, e só `User-Name` no Disconnect;
- se o pacote trouxer `Message-Authenticator`, ele é validado.

**Banda:** taxa do RADIUS (`Huawei-Input/Output-Average-Rate`, com `Peak-Rate` o limite é o pico) tem prioridade sobre o `Huawei-Qos-Profile-Name`; sem nenhum dos dois o usuário fica sem limite (`-` no `display access-user ... verbose`). No cliente PPPoE real a banda é aplicada de verdade, como um CAR: o que passa da taxa é descartado, em cada sentido (Input = upload, Output = download). Um CoA com taxa ou qos-profile muda o limite na hora, sem derrubar a sessão. O balde (CBS) é de 200 ms na taxa (mínimo 16 KB), então um teste curto pode passar um pouco da taxa no começo.

**Accounting:**
- é enviado em segundo plano, então um RADIUS de accounting fora do ar não atrasa o login;
- leva `Event-Timestamp` e `Acct-Delay-Time`, e devolve o atributo `Class` recebido no Access-Accept;
- quando nenhum servidor responde, Start e Stop entram numa fila e são reenviados em ordem quando o RADIUS volta (o Interim não entra, porque o próximo o substitui). Isso permite testar a rotina de sessões órfãs do ERP.

**Ordem dos servidores:** em `master-backup`, vem primeiro o de maior `weight`; em `loading-share`, o simulador sorteia proporcionalmente ao peso. O `radius-server source interface` define o NAS-IP-Address. Se o IP da interface não existir no Windows, o pacote sai pelo IP normal da máquina.

**Domínio padrão:** login sem `@` usa o `default-domain authentication` da interface de acesso; só sem ele vale o `default_domain` do `config.json`.

Erros de integração aparecem claros em `display aaa online-fail-record` e no log de eventos: `radius-timeout` (IP/porta/firewall), `radius-bad-secret` (secret diferente), `auth-reject`, `no-ip` (pool cheio), `ip-conflict`.

## Automação da CLI (Netmiko)

Conecte no simulador como se fosse o NE8000:

```python
from netmiko import ConnectHandler
bras = ConnectHandler(device_type="huawei_vrpv8", host="127.0.0.1", port=2222,
                      username="admin", password="Huawei@123")
print(bras.send_command("display access-user"))
bras.send_config_set(["aaa", "cut access-user username cliente1@erp"], exit_config_mode=False)
bras.commit(); bras.exit_config_mode()
```

Para testar permissões, use o usuário `monitor` (nível 1, só `display`) ou crie um `local-user` na CLI com o nível que quiser. Depois, conecte com eles no IP da máquina do simulador, porta 2222. `display users` mostra a sessão aberta, e `free user-interface vty N` simula a queda.

## Rotatividade

Com `churn.enabled` no `config.json`, o BRAS derruba assinantes sozinho de tempos em tempos (`lost-carrier`, `user-request`, `port-error`), mandando Terminate-Request e PADT ao cliente, que redisca como na vida real. Serve para testar como o ERP e o monitoramento acompanham quedas.

## Subinterfaces dot1q e QinQ

As portas de serviço são GE0/0/1 a GE0/0/8 (GE0/0/0 é a gerência). Subinterface é criada com `interface GigabitEthernet0/0/3.500` e aceita um tipo de encapsulamento por vez:

```
interface GigabitEthernet0/0/3.500               (VLAN sub-interface: L3 simples)
 vlan-type dot1q 500
 description CLIENTE-X
 ip address 10.50.0.1 255.255.255.252
#
interface GigabitEthernet0/0/3.501               (terminação dot1q: uma ou mais VLANs/faixas)
 control-vid 501 dot1q-termination
 dot1q termination vid 501
 dot1q termination vid 600 to 610
 ip address 10.51.0.1 255.255.255.0
 arp broadcast enable
#
interface GigabitEthernet0/0/3.502               (terminação QinQ)
 control-vid 502 qinq-termination
 qinq termination pe-vid 100 ce-vid 200
 ip address 10.52.0.1 255.255.255.0
 arp broadcast enable
#
```

| Regra | Comportamento |
|---|---|
| Um encapsulamento por subinterface | `vlan-type dot1q`, `dot1q termination`, `qinq termination` e `user-vlan` (BRAS) não se misturam; trocar exige `undo` do anterior. `vlan-type dot1q` repetido troca a VLAN |
| VLAN única por porta | A mesma VLAN (ou par PE/CE no QinQ) não pode estar em duas subinterfaces da mesma porta; em portas diferentes pode. `control-vid` também é único por porta e precisa ser do mesmo tipo da terminação |
| `arp broadcast enable` | Subinterface de terminação (dot1q/QinQ) sem esse comando não faz ARP, como no equipamento: o IP fica configurado, mas não há tráfego. `display interface` avisa |
| Estado | Subinterface sem VLAN configurada fica com protocolo `down`; porta física `shutdown` derruba as subinterfaces |
| Comandos | `undo vlan-type dot1q`, `undo dot1q termination vid ...`, `undo qinq termination ...`, `undo control-vid`, `undo arp broadcast enable`, `undo interface GigabitEthernet0/0/3.500` |
| Displays | `display interface GigabitEthernet0/0/3.500` (estado, MTU, IP, MAC, encapsulamento, taxas e contadores), `display interface brief`, `display ip interface brief`; SNMP ifTable/ifXTable com ifType l2vlan (135) |

Na imagem EVE-NG/PNETLab a subinterface vira uma VLAN de verdade na placa: `GE0/0/3.500` com `vlan-type dot1q 500` cria `eth3.500` (QinQ: `eth3.100.200`), com o IP, o `shutdown` e as rotas estáticas aplicados nela. Dá para pingar, fechar BGP ou mandar NetFlow pela VLAN, e os contadores do `display interface` são os da placa. Faixas de VLAN (`dot1q termination vid 600 to 610`) ficam só na configuração: no Linux só a VLAN única ganha placa.

## PPPoE

Na imagem EVE-NG/PNETLab o simulador é um servidor PPPoE de verdade: um cliente PPPoE (MikroTik, roteador do assinante, Linux com `pppd`) ligado na interface de acesso disca, autentica e navega pelo BRAS. A autenticação, o IP, a banda, o accounting e o CoA/DM são os mesmos do AAA (local ou RADIUS do ERP).

A interface de acesso é configurada como no NE8000 (o `config.json` já vem assim):

```
interface Virtual-Template1
 ppp authentication-mode auto                 (auto = CHAP e aceita PAP; ou chap / pap)
interface GigabitEthernet0/0/2.100
 user-vlan 100                                (sem subinterface/user-vlan: quadros sem tag na interface)
 quit
 pppoe-server bind virtual-template 1         (a Virtual-Template precisa existir antes)
 bas
  access-type layer2-subscriber default-domain authentication isp1
  authentication-method ppp
```

Placas da VM no EVE-NG: e0 = GE0/0/0 (gerência, não aceita BAS/PPPoE), e1 = GE0/0/1, e2 = GE0/0/2, e3 = GE0/0/3 (e4..e8 = GE0/0/4..GE0/0/8). Ligue o cliente PPPoE em e1, e2 ou e3, na interface onde está o `pppoe-server bind`.

| Etapa | Como funciona |
|---|---|
| Descoberta | PADI → PADO (AC-Name = sysname) → PADR → PADS; PADT nos dois sentidos |
| LCP | MRU 1492, magic number, echo a cada 20 s; sem resposta por 60 s a sessão cai com `lost-carrier` |
| Autenticação | CHAP-MD5 ou PAP. No RADIUS, CHAP vai como `CHAP-Password` + `CHAP-Challenge` |
| IPCP | IP do pool (ou `Framed-IP-Address`), gateway do pool como IP do BRAS, DNS do pool |
| Dados | IPv4 do assinante sai roteado pela VM (interface `pppoe0`); a volta chega pela rota /32 de cada assinante. Para o tráfego voltar, a outra ponta precisa de rota para o pool: o BGP anuncia os pools (`import-route unr`) |
| Contadores | bytes e pacotes reais em `display access-user ... verbose`, no Interim/Stop do accounting e nos contadores SNMP |
| Derrubar | `cut access-user`, Disconnect-Request do ERP, `Session-Timeout`/`Idle-Timeout`: o BRAS manda Terminate-Request e PADT |

Exemplo de assinante MikroTik (RouterOS 7) ligado na GE0/0/2:

```
/interface vlan add name=vlan100 vlan-id=100 interface=ether1
/interface pppoe-client add name=pppoe-out1 interface=vlan100 user=teste@isp1 password=Huawei@123 \
    add-default-route=yes use-peer-dns=yes disabled=no
```

Limitações: só IPv4 por enquanto (o IPv6CP é recusado e o cliente segue em IPv4); o NetFlow usa os bytes reais da sessão, mas os destinos dos fluxos continuam simulados. Fora da VM (Windows, Docker, Ubuntu sem `host_interfaces`) o servidor PPPoE não sobe. Ajustes em `pppoe` no `config.json`: `enabled`, `mru`, `echo_interval_s`, `echo_timeout_s`.

## SNMP

O socket fica na porta **UDP 1161** (na imagem EVE-NG, 161; para a 161 no Docker: `-p 161:1161/udp`). Quem decide se o agente responde, para quem e com quais versões é a configuração `snmp-agent`, feita pela CLI como no NE8000 e salva no `commit`:

```
snmp-agent                                                      (liga; 'undo snmp-agent' desliga)
snmp-agent local-engineid 800007DB0300E0FC123456                (padrão: gerado do MAC)
snmp-agent community complexity-check disable                   (permite community fraca como 'public')
snmp-agent community read cipher <community> [mib-view <view>] [acl <2000-2999>]
snmp-agent community write cipher <community>
snmp-agent sys-info contact NOC ISP 24h
snmp-agent sys-info location POP-Centro
snmp-agent sys-info version v2c v3                              (v1/v2c pedem confirmação [Y/N]; padrão do VRP8: só v3)
snmp-agent target-host trap address udp-domain 10.0.0.5 [udp-port 162] params securityname cipher <community> v2c
snmp-agent target-host trap address udp-domain 10.0.0.6 params securityname nms v3 privacy
snmp-agent mib-view included iso-view iso                       (ou excluded; OID numérico ou nome: iso, mib-2, system, interfaces, ifMIB, bgp, huawei...)
snmp-agent group v3 nms privacy read-view iso-view write-view iso-view notify-view iso-view [acl 2000]
snmp-agent usm-user v3 nms
snmp-agent usm-user v3 nms group nms
snmp-agent usm-user v3 nms authentication-mode sha              (pede a senha: Enter/Confirm Password, sem eco)
snmp-agent usm-user v3 nms privacy-mode aes128                  (idem; ou '... cipher <senha>' na mesma linha)
snmp-agent trap source LoopBack0
snmp-agent trap enable
```

| Item | Comportamento |
|---|---|
| Versões | v1, v2c e v3. Pedido de versão não habilitada em `sys-info version` é ignorado |
| Community | `read` lê, `write` lê e faz SET. Community desconhecida ou origem fora da ACL básica: sem resposta (conta em `display snmp-agent statistics`). Sem `mib-view`, usa a `ViewDefault` (tudo menos as tabelas USM/VACM). Com `complexity-check` ligado, exige 8+ caracteres e dois tipos (maiúscula, minúscula, número, especial) |
| SNMPv3 | USM com autenticação **MD5, SHA, SHA2-224/256/384/512** e privacidade **DES56, 3DES168, AES128/192/256**. Descoberta de engine, Reports (unknownEngineID, unknownUserName, wrongDigest, notInTimeWindow, decryptionError, unsupportedSecLevel). VACM: o nível do pedido precisa ser pelo menos o do grupo (senão `authorizationError`), e leitura/escrita ficam presas às `read-view`/`write-view` |
| SET | Só `sysContact`, `sysName` e `sysLocation`, e vira configuração (commit), como no equipamento. Outros OIDs: `notWritable`; sem permissão: `noAccess` |
| Traps | Saem para cada `target-host` na versão dele (v1, v2c ou v3 noauthentication/authentication/privacy com o `usm-user` do `securityname`), só com `snmp-agent trap enable`. Com `trap source`, usam o IP da interface (no v1 também no agent-addr) |
| Displays | `display snmp-agent community`, `sys-info [contact\|location\|version]`, `local-engineid`, `target-host`, `usm-user [username X]`, `group`, `mib-view [viewname X]`, `statistics` |

A configuração padrão (`config.json`) já liga o agente com a community `public` (read), v1/v2c/v3 e traps habilitadas, para o laboratório funcionar de cara. Para seguir o padrão de fábrica do VRP8, troque por `undo snmp-agent sys-info version` (só v3) e configure um `usm-user`.

| MIB | OIDs | De onde vem o valor |
|---|---|---|
| SNMPv2-MIB `system` | `1.3.6.1.2.1.1` | sysDescr com modelo/versão, sysName = `sysname`, sysUpTime real |
| IF-MIB `ifTable` | `1.3.6.1.2.1.2.2.1` | ifDescr, ifType, ifMtu, ifSpeed, ifPhysAddress, ifAdminStatus/ifOperStatus (seguem `shutdown`), ifIn/OutOctets, ifIn/OutUcastPkts |
| IF-MIB `ifXTable` | `1.3.6.1.2.1.31.1.1.1` | ifName, **ifHCInOctets/ifHCOutOctets** (64 bits), ifHCIn/OutUcastPkts, ifHighSpeed, ifAlias = `description` |
| IP-MIB `ipAddrTable` | `1.3.6.1.2.1.4.20.1` | IPs das interfaces e o ifIndex de cada um |
| BGP4-MIB | `1.3.6.1.2.1.15` | bgpLocalAs, bgpIdentifier e `bgpPeerTable` (estado 1..6, AS remoto, updates/mensagens, tempo estabelecido...). Só peers IPv4, como na MIB |
| HUAWEI-ENTITY-EXTENT-MIB | `1.3.6.1.4.1.2011.5.25.31.1.1.1.1.{5,7,11}.<entity_index>` | CPU, memória e temperatura (mesma carga do `display cpu-usage`) |
| Laboratório | `snmp.custom_oids` | assinantes online, online por domínio e uso dos pools. **Troque pelos OIDs Huawei que o seu monitoramento consulta.** |

**Contadores de interface:** o tráfego simulado de cada assinante soma na interface de acesso (e na física dela) como entrada = upload / saída = download, e no `uplink_interface` ao contrário. Com assinantes conectados, um gráfico de link (Cacti, Zabbix, LibreNMS, IXC) feito sobre `ifHCInOctets`/`ifHCOutOctets` do uplink mostra o consumo total do BRAS.

```bash
snmpbulkwalk -v2c -c public -On 127.0.0.1:1161 1.3.6.1.2.1.31.1.1.1      # ifXTable
snmpwalk -v2c -c public 127.0.0.1:1161 1.3.6.1.2.1.15                     # BGP4-MIB
```

**Traps** (`snmp-agent target-host` + `snmp-agent trap enable`): coldStart ao iniciar, **linkDown/linkUp** quando uma interface entra/sai de `shutdown` no commit, **bgpEstablishedNotification/bgpBackwardTransNotification** (RFC 4273) quando uma sessão BGP sobe ou cai, e servidor RADIUS down/up. OIDs em `snmp.trap_oids` do `config.json`.

```bash
snmpget -v3 -l authPriv -u nms -a SHA -A <senha-auth> -x AES -X <senha-priv> 127.0.0.1:1161 1.3.6.1.2.1.1.5.0
```

O bloco `snmp` do `config.json` ficou só com o que não é configuração do equipamento (`enabled`/`port` do socket, `sys_object_id`, `entity_index`, `custom_oids`, `trap_oids`). Um `config.json` antigo com `community`, `contact`, `location` e `trap_targets` ali continua funcionando: esses valores viram a configuração `snmp-agent` inicial.

## BGP

O simulador fala BGP-4 de verdade (TCP 179): abre e aceita sessões com qualquer roteador (MikroTik, Juniper, FRR, BIRD, outro Huawei) ou route server, com capabilities multiprotocolo IPv4/IPv6, route refresh e AS de 4 bytes, e senha MD5 (`peer X password`, Linux).

- **Anuncia** as rotas locais: `network` e `import-route unr` (as redes dos `ip pool` e os prefixos IPv6 ND/PD do BRAS) ou `import-route direct` (redes das interfaces). eBGP com AS-path = AS local e next-hop = IP da sessão; iBGP com local-pref 100. Não repassa rotas aprendidas de um peer para outro.
- **Recebe** as rotas do peer (até `bgp.max_prefixes` por peer) e mostra no `display bgp routing-table`. Essa tabela também alimenta o AS de origem/destino do NetFlow.
- Commit ajusta tudo na hora: peer novo conecta, `undo peer`/`peer X ignore` derruba com NOTIFICATION Cease, `network`/`undo network` vira UPDATE/withdraw.

O `config.json` já vem com `bgp 65000`, `router-id 10.255.255.1` e `import-route unr` (IPv4 e IPv6), **sem peers**. Para fechar sessão com o seu roteador:

```
system-view
bgp 65000
 peer 192.168.36.254 as-number 65001
 peer 192.168.36.254 description UPSTREAM
 peer 192.168.36.254 password cipher Segredo@123      (opcional, TCP-MD5)
 ipv4-family unicast
  network 100.64.0.0 22
 quit
 ipv6-family unicast
  peer 2001:db8::254 enable                           (peer IPv6 criado antes com as-number)
 commit
```

No roteador do outro lado, o vizinho é o **IP real da máquina/container** onde o simulador roda (não o IP simulado das interfaces), com remote-as 65000. Se o roteador só aceita conexões e não inicia, tudo bem: o simulador também conecta ativamente (porta `bgp.connect_port`). `peer X listen-only` faz o contrário.

| Comando | Para quê |
|---|---|
| `display bgp peer` / `display bgp ipv6 peer` | resumo: AS, mensagens, Up/Down, estado, prefixos recebidos |
| `display bgp peer <ip> verbose` | timers negociados, capabilities, contadores por tipo de mensagem, último erro |
| `display bgp routing-table [peer <ip> received-routes\|advertised-routes]` | tabela IPv4 (`display bgp ipv6 routing-table` para IPv6) |
| `display bgp routing-table statistics` | totais |
| `reset bgp all` / `reset bgp <ip>` | derruba e reabre as sessões |

A porta 179 exige root (ou `sudo setcap cap_net_bind_service=+ep $(readlink -f $(which python3))`). Sem permissão, o simulador avisa na inicialização e segue só no modo ativo (conectando no peer), o que já basta na maioria dos casos. No Docker roda como root e não há esse problema.

## NetFlow (NetStream)

O tráfego simulado de cada assinante é dividido em "conversas" com serviços da internet (Google, Meta, Netflix, Cloudflare, Microsoft e DNS por padrão, com AS, prefixos IPv4/IPv6 e portas reais em `netflow.destinations`). Cada conversa gera dois fluxos unidirecionais (upload e download), exportados para o coletor em **NetFlow v5, v9 ou IPFIX**:

- campos: IPs, portas, protocolo, flags TCP, bytes/pacotes, início/fim, **ifIndex de entrada/saída (os mesmos do SNMP)**, AS de origem/destino, máscaras, next-hop e direção;
- a soma dos bytes dos fluxos de um assinante é igual ao que ele consumiu no accounting RADIUS;
- quando há peers BGP com rotas recebidas, parte dos destinos sai da tabela BGP e o AS vem do AS-path (`origin-as` ou `peer-as`);
- IPv6 para assinantes com prefixo IPv6 (v9/IPFIX; o v5 só tem IPv4);
- só exporta fluxos que passam por interface com `ip netstream inbound|outbound` (`ipv6 netstream ...` para IPv6), como no equipamento. O `config.json` já habilita no uplink `GigabitEthernet0/0/1`.

Basta apontar o coletor (pelo `config.json` em `initial_config.netstream.hosts` ou pela CLI):

```
system-view
ip netstream export version 9            (5 | 9 | ipfix, opcional: origin-as | peer-as)
ip netstream export host 192.168.36.10 2055
ip netstream timeout active 1            (minutos; padrão do VRP é 30)
ip netstream timeout inactive 15         (segundos)
ip netstream sampler fix-packets 1000 inbound    (opcional: amostragem 1:N)
interface GigabitEthernet0/0/1
 ip netstream inbound
 ip netstream outbound
commit
```

`display ip netstream statistics` mostra a configuração e os contadores de exportação; `display ip netstream cache` lista as conversas ativas. Os pacotes saem do IP da máquina/container (o coletor identifica o exportador por esse IP), da porta UDP efêmera. O primeiro fluxo de uma conversa longa sai após o active timeout; conversas curtas saem quando terminam ou ficam sem tráfego pelo inactive timeout.

## Syslog

- **Syslog** (`syslog.enabled`): login, logout, falha de login, servidor RADIUS down/up, commit e login na CLI, no formato `%%01AAA/6/USER_ONLINE(l):...`. Com `all_events: true`, todos os eventos são enviados (inclusive BGP e link up/down).

## Vários BRAS

Adicione `instances` ao `config.json`. Cada item sobrescreve o que mudar em relação ao arquivo base:

```json
"instances": [
  { "initial_config": { "sysname": "BRAS-01" } },
  { "initial_config": { "sysname": "BRAS-02" }, "nas_ip": "192.168.36.2",
    "ports": { "ssh": 3222, "telnet": 3323 }, "coa": { "port": 4799 } }
]
```

Cada BRAS tem estado próprio (`sim_state_BRAS-01.json` etc.).

## Ajustar ao seu NE8000

Se você usa um parser sobre a saída dos comandos, ela precisa ser igual à do seu equipamento **real**. O jeito mais seguro de garantir isso é usar os testes golden:

1. Rode o comando no NE8000 de produção, ou peça a alguém com acesso.
2. Troque os dados sensíveis pelos do cenário de teste (veja `scenario()` em `tests/test_golden.py`: `teste@isp1` com MAC `00e0-fc12-3456` e `cliente2@isp1`).
3. Cole a saída em `tests/golden/<comando>.txt`, mantendo a primeira linha `# comando`.
4. Rode `python -m unittest tests.test_golden` e ajuste a função do display até passar.

Os comandos ficam em `huawei_sim/cli/`, um arquivo por grupo: `cmd_basic.py` (sistema, commit, rollback, saúde), `cmd_aaa.py` (assinantes, domínios, registros AAA), `cmd_pool.py` (pools IPv4/IPv6), `cmd_radius.py`, `cmd_iface.py` (interfaces, qos-profile), `cmd_bgp.py`, `cmd_netstream.py` e `cmd_route.py` (rotas estáticas, `display ip routing-table`). Os protocolos ficam em `huawei_sim/bgp.py`, `netflow.py` e `snmp.py`. Para criar um comando novo, basta uma linha de registro, e o `?`, o Tab e a validação passam a funcionar sozinhos:

```python
r.cmd(ALL_VIEWS, "display access-user username {username:USER} [(verbose)=v]", d_access_user, level=1)
```

## Testes

```powershell
python -m unittest -v tests.test_e2e tests.test_features tests.test_golden tests.test_radius_acl tests.test_cli_users tests.test_bgp_netflow_snmp tests.test_hostnet tests.test_pppoe tests.test_cli_vrp tests.test_snmp_agent_cli
```

Os testes cobrem o servidor PPPoE (um cliente PPPoE de teste disca com CHAP e PAP, local e RADIUS, troca dados e é derrubado), CLI via Telnet (`?`, Tab, histórico, paginação, erros com `^`, commit, níveis, rollback), commit sem perder mudanças de outras sessões, RADIUS (atributos, IPv6, QoS, failover, Accounting-On/Off, accounting assíncrono), CoA/DM com Message-Authenticator, churn, cenários, idle-cut, persistência, SNMP (walk v1/v2c, GETBULK, contadores, BGP4-MIB, traps), BGP (dois simuladores fazendo peering: troca de rotas IPv4/IPv6, withdraw no commit, reset, AS errado, ignore), NetFlow (v5/v9/IPFIX decodificados, ifIndex, filtro por interface), syslog, várias instâncias e as saídas golden.

## Contribuir

Faça um fork, crie uma branch e abra um Pull Request. O passo a passo está no [CONTRIBUTING.md](CONTRIBUTING.md).

## Licença

Copyright 2026 Willian Santos Hora e colaboradores. Distribuído sob a [Apache License 2.0](LICENSE).

A imagem para EVE-NG/PNETLab inclui o Debian e outros pacotes, que seguem as próprias licenças. Huawei, VRP e NetEngine são marcas da Huawei, citadas só para identificar o equipamento simulado.
