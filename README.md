<p align="center">
  <img src="https://upload.wikimedia.org/wikipedia/commons/7/78/Sophos_logo.svg" alt="Sophos" width="320">
</p>

# sophosfw

Biblioteca Python + CLI para automatizar a **API XML do Sophos Firewall** (SFOS 21/22).

Crie objetos de rede, serviços e VPNs IPsec — em um firewall ou em dezenas de
uma vez (inventário com grupos hierárquicos) — direto do terminal ou como
biblioteca Python:

```bash
sophosfw iphost create --name Server1 --ip 10.0.0.5    # cria um IP Host
sophosfw get FirewallRule --key Name --criteria like --value LAN
sophosfw service create --name DNS -d TCP/53 -d UDP/53
sophosfw -t "Regiao Norte" iphost import hosts.csv     # em massa, no grupo todo
sophosfw --dry-run vpn connection create ...           # audita o XML sem enviar
```

**Recursos já implementados:** operações genéricas sobre qualquer entidade da
API (`get`/`set`/`remove`/`raw`); helpers para IP Hosts (IP único, rede, faixa
e lista), FQDN Hosts, MAC Hosts, serviços TCP/UDP e grupos de hosts/serviços;
VPN IPsec (perfis/políticas, conexões site-to-site com chave pré-compartilhada
e ações de túnel: activate/deactivate/connect/disconnect); rotas SD-WAN por gateway ou por perfil; inventário JSON de
múltiplos firewalls com grupos hierárquicos e herança de opções (`--target`);
importação em massa de IP Hosts via CSV/YAML; configuração por argumentos,
variáveis de ambiente ou YAML com perfis; `--dry-run` que mostra o XML e o
curl equivalente sem enviar nada; e uso como biblioteca Python com a mesma
resolução de configuração da CLI.

## Como funciona

Toda operação vira um envelope XML com o bloco de autenticação no início, enviado
por HTTPS ao `APIController` do firewall — o mesmo mecanismo do
[SDK oficial da Sophos](https://github.com/sophos/sophos-firewall-sdk):

```xml
<Request APIVersion="2200.1">
  <Login>
    <Username>apiadmin</Username>
    <Password>senha</Password>
  </Login>
  <Set operation="add">
    <IPHost>
      <Name>Server1</Name>
      <IPFamily>IPv4</IPFamily>
      <HostType>IP</HostType>
      <IPAddress>10.0.0.5</IPAddress>
    </IPHost>
  </Set>
</Request>
```

## Pré-requisitos no firewall

1. Habilite a API em **Backup & firmware > API**.
2. Adicione o IP da máquina que vai chamar a API à lista de **Allowed IP address**.
3. O usuário/senha usados no `<Login>` são de um administrador (ideal: um perfil
   dedicado à API).

## Instalação

```bash
cd Sophos_CLI
python -m venv .venv && source .venv/bin/activate
pip install -e .          # instala a biblioteca e o comando `sophosfw`
pip install -e ".[dev]"   # inclui pytest, para rodar os testes
```

## Configuração

Precedência: **argumentos da CLI > variáveis de ambiente > arquivo YAML > padrões**.
Se a senha não for encontrada em lugar nenhum, a CLI pergunta na hora (sem eco).

- Arquivo YAML: `./sophosfw.yaml` ou `~/.config/sophosfw/config.yaml`
  (veja `config.example.yaml`; suporta vários firewalls como perfis, selecionados
  com `--profile NOME`). No YAML, `password: env:MINHA_VAR` lê a senha de uma
  variável de ambiente.
- Variáveis de ambiente: `SOPHOSFW_HOST`, `SOPHOSFW_PORT`, `SOPHOSFW_USERNAME`,
  `SOPHOSFW_PASSWORD`, `SOPHOSFW_VERIFY_SSL`, `SOPHOSFW_CA_CERT`,
  `SOPHOSFW_API_VERSION`, `SOPHOSFW_TIMEOUT`, `SOPHOSFW_CONFIG` (caminho do YAML)
  e `SOPHOSFW_PROFILE`.
- TLS: por padrão o certificado **não** é verificado (firewalls costumam usar
  certificado autoassinado na porta 4444). Use `--verify-ssl` e `--ca-cert` se
  tiver certificado válido.

## Uso da CLI

A saída é sempre o **XML cru** retornado pelo firewall (indentado). O código de
saída é `0` em sucesso, `1` para erro da API, `2` autenticação, `3` conexão,
`4` configuração.

### Operações genéricas (qualquer entidade da API)

```bash
sophosfw get IPHost                          # lista tudo
sophosfw get IPHost --name Server1           # filtro por Name (=)
sophosfw get FirewallRule --key Name --criteria like --value LAN
sophosfw set IPHost -f Name=Server1 -f IPFamily=IPv4 -f HostType=IP -f IPAddress=10.0.0.5
sophosfw set IPHost -f Name=Server1 -f IPAddress=10.0.0.9 ... --operation update
sophosfw set --xml minha-entidade.xml        # XML da entidade vindo de arquivo
sophosfw remove IPHost Server1
sophosfw raw pedido.xml                      # envia um <Get>/<Set>/<Remove> seu
cat pedido.xml | sophosfw raw -              # (o <Login> é adicionado automaticamente)
```

### Helpers de objetos de rede e serviços

```bash
# IP Host: IP único, rede, faixa ou lista
sophosfw iphost create --name Server1 --ip 10.0.0.5
sophosfw iphost create --name LAN --network 192.168.1.0 --mask 255.255.255.0
sophosfw iphost create --name Faixa --start-ip 10.0.0.10 --end-ip 10.0.0.20
sophosfw iphost create --name Lista --ip-list 10.0.0.1 --ip-list 10.0.0.2
sophosfw iphost list --name Server
sophosfw iphost delete Server1

# FQDN e MAC
sophosfw fqdn create --name Sophos --fqdn "*.sophos.com"
sophosfw machost create --name PC1 --mac 00:16:76:49:33:CE
sophosfw machost create --name PCs --mac 00:16:76:49:33:CE --mac 00:16:76:49:33:CF

# Serviços: PROTOCOLO/PORTA_DESTINO[/PORTA_ORIGEM]
sophosfw service create --name WebHTTPS -d TCP/443
sophosfw service create --name DNS -d TCP/53 -d UDP/53
sophosfw service create --name Faixa -d TCP/8080:8090

# Grupos (no update, a lista enviada SUBSTITUI os membros atuais)
sophosfw hostgroup create --name Servidores --host Server1 --host Server2
sophosfw servicegroup create --name Web --service WebHTTPS --service DNS
```

### Múltiplos firewalls (inventário)

O catálogo de firewalls é um JSON com grupos hierárquicos — veja
`inventory.example.json`. Ele é procurado em `./inventory.json` ou
`~/.config/sophosfw/inventory.json` (ou `--inventory ARQUIVO` /
`SOPHOSFW_INVENTORY`):

```json
{
  "defaults": { "port": 4444, "username": "apiadmin", "password": "env:SOPHOS_PASSWORD" },
  "groups": {
    "Regiao Norte": {
      "firewalls": [ { "name": "FW-Manaus", "host": "10.1.0.1" } ],
      "groups": { "Amazonas-Interior": { "firewalls": [ ... ] } }
    }
  }
}
```

As opções de conexão (`username`, `password`, `port`, `verify_ssl`...) podem
estar no `defaults`, no grupo (valem para os subgrupos) ou no firewall — o
nível mais específico vence. Senha ausente é pedida **uma vez** e reutilizada.

Qualquer comando aceita `--target/-t` (repetível): grupo (inclui subgrupos),
nome do firewall, host/IP ou `all`. Falha em um alvo **não interrompe** os
demais; ao final é impressa uma tabela-resumo e o código de saída é 1 se algo
falhou.

```bash
sophosfw targets                                   # lista o inventário
sophosfw targets "Regiao Norte"                    # o que o seletor alcança
sophosfw -t "Regiao Norte" iphost create --name S1 --ip 10.0.0.5
sophosfw -t FW-Manaus -t FW-POA get IPHost
sophosfw -t all remove IPHost Obsoleto
```

### Criação de IPs em massa (CSV/YAML)

```bash
sophosfw iphost import hosts.csv                   # firewall único
sophosfw -t "Regiao Norte" iphost import hosts.csv # em todos do grupo
sophosfw -t all --dry-run iphost import hosts.yaml # só mostra os XMLs
```

Formatos em `examples/hosts.example.csv` e `examples/hosts.example.yaml`:
colunas `name` + uma forma (`ip` | `network`+`mask` | `start_ip`+`end_ip` |
`ip_list`), opcionais `ip_family` e `groups`. No CSV, listas usam `;`.

### Rotas SD-WAN

```bash
# Por gateway (LinkSelection SelectGateways); "WANLinkLoadBalance" balanceia
# entre os gateways ativos. Redes/serviços são NOMES de objetos existentes.
sophosfw sdwan route create --name Filial-Internet \
  --gateway GW-Fibra --backup-gateway GW-4G \
  --source-network LAN_Filial --destination-network Any_IPv4 --service HTTPS

# Por perfil SD-WAN já existente (LinkSelection SelectSDWANProfile)
sophosfw sdwan route create --name VoIP --profile Perfil-VoIP --healthcheck

sophosfw sdwan route list
sophosfw sdwan route delete Filial-Internet
```

### VPN IPsec

```bash
# Perfil/política IPsec (fases 1 e 2) — entidade VPNProfile
sophosfw vpn policy create --name Filial-Policy \
  --p1-encryption AES256 --p1-auth SHA2_256 --dh-group '14(DH2048)' \
  --p2-encryption AES256 --p2-auth SHA2_256
sophosfw vpn policy list
sophosfw vpn policy delete Filial-Policy

# Conexão site-to-site com chave pré-compartilhada — entidade VPNIPSecConnection
# (--local-subnet/--remote-network recebem NOMES de objetos IPHost tipo Network)
sophosfw vpn connection create --name Matriz-Filial01 \
  --policy Filial-Policy --remote-host 200.1.2.3 --local-wan-port PortB \
  --local-subnet LAN_Matriz --remote-network Rede_Filial01
# (a chave é pedida sem eco se --preshared-key for omitido)

# Operação do túnel
sophosfw vpn connection activate   Matriz-Filial01
sophosfw vpn connection connect    Matriz-Filial01
sophosfw vpn connection disconnect Matriz-Filial01
sophosfw vpn list
```

> Nota: há relatos na comunidade Sophos de validações estritas em campos como
> `LocalSubnet`/`Policy` conforme a versão do SFOS. Use `--dry-run` para
> auditar o XML antes de aplicar em produção.

### Conexão e simulação

```bash
sophosfw --host 172.16.0.1 -u apiadmin get IPHost      # senha via prompt
sophosfw --profile matriz iphost list                  # outro firewall do YAML
sophosfw --dry-run iphost create --name S1 --ip 1.2.3.4
```

`--dry-run` não envia nada: imprime o XML completo do request (com o bloco
`<Login>`) e o **comando curl equivalente**, pronto para copiar:

```bash
curl -k -X POST https://192.168.1.1:4444/webconsole/APIController \
  --data-urlencode 'reqxml=<Request APIVersion="2200.1">...</Request>'
```

## Uso como biblioteca

```python
from sophosfw import SophosFirewallClient
from sophosfw.entities import network, services

client = SophosFirewallClient(
    host="192.168.1.1",
    username="apiadmin",
    password="senha",
    # port=4444, verify_ssl=False, api_version="2200.1"
)

# Genérico
resp = client.get_tag("IPHost")
resp = client.get_tag_with_filter("IPHost", key="Name", value="web", criteria="like")
resp = client.set_tag("IPHost", {"Name": "S1", "IPFamily": "IPv4",
                                 "HostType": "IP", "IPAddress": "10.0.0.5"})
resp = client.remove_tag("IPHost", "S1")

# Com helpers de payload
fields = network.iphost("Server1", ip="10.0.0.5")
resp = client.set_tag(network.IPHOST_ENTITY, fields)
resp.raise_for_status()      # levanta APIError se algum <Status> for >= 400

print(resp.text)             # XML cru
print(resp.pretty())         # XML indentado
print(resp.statuses)         # [EntityStatus(entity='IPHost', code=200, ...)]
```

Também dá para carregar a configuração da mesma forma que a CLI:

```python
from sophosfw import SophosFirewallClient, load_settings

settings = load_settings(profile="matriz")     # YAML + env vars
client = SophosFirewallClient.from_settings(settings)
```

## Testes

```bash
pytest
```

Os testes não tocam a rede: as respostas do firewall são simuladas.

## Referências

- [Documentação oficial da API (SFOS 22.0)](https://docs.sophos.com/nsg/sophos-firewall/22.0/API/index.html)
- [SDK oficial em Python](https://github.com/sophos/sophos-firewall-sdk)
