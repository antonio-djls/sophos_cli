# Exemplos rápidos — sophosfw

Um exemplo mínimo por recurso. Adicione `--host <IP> -u <usuario>` (ou use config/inventário) e `--dry-run` para simular sem enviar.

## IP Host (`IPHost`)
Cria um objeto de IP único.
```bash
sophosfw iphost create --name Server1 --ip 10.0.0.5
```

## IP Host de rede (`IPHost`)
Cria um objeto de rede.
```bash
sophosfw iphost create --name LAN --network 192.168.1.0 --mask 255.255.255.0
```

## FQDN Host (`FQDNHost`)
Cria um objeto de domínio.
```bash
sophosfw fqdn create --name Sophos --fqdn "*.sophos.com"
```

## MAC Host (`MACHost`)
Cria um objeto de endereço MAC.
```bash
sophosfw machost create --name PC1 --mac 00:16:76:49:33:CE
```

## Serviço (`Services`)
Cria um serviço TCP/UDP (`-d PROTOCOLO/PORTA`).
```bash
sophosfw service create --name HTTPS -d TCP/443
```

## Grupo de hosts (`IPHostGroup`)
Agrupa IP Hosts existentes.
```bash
sophosfw hostgroup create --name Servidores --host Server1 --host Server2
```

## Grupo de serviços (`ServiceGroup`)
Agrupa serviços existentes.
```bash
sophosfw servicegroup create --name Web --service HTTPS --service DNS
```

## Importação em massa (`IPHost` via CSV/YAML)
Cria vários IP Hosts de um arquivo.
```bash
sophosfw iphost import examples/hosts.example.csv
```

## Rota SD-WAN (`SDWANPolicyRoute`)
Roteia tráfego por gateway (redes/serviços são nomes de objetos existentes).
```bash
sophosfw sdwan route create --name Filial-Internet --gateway GW-Fibra \
  --source-network LAN --destination-network Any_IPv4 --service HTTPS
```

## Política VPN (`VPNProfile`)
Cria um perfil IPsec (fases 1 e 2).
```bash
sophosfw vpn policy create --name Filial-Policy
```

## Conexão VPN (`VPNIPSecConnection`)
Cria um túnel site-to-site com chave pré-compartilhada (pedida sem eco).
```bash
sophosfw vpn connection create --name Matriz-Filial --policy Filial-Policy \
  --remote-host 200.1.2.3 --local-wan-port PortB \
  --local-subnet LAN_Matriz --remote-network Rede_Filial
```

## Operação do túnel (`VPNIPSecConnection`)
Ativa e estabelece a conexão.
```bash
sophosfw vpn connection activate Matriz-Filial
sophosfw vpn connection connect Matriz-Filial
```

## Consulta genérica (qualquer entidade)
Lista registros de qualquer entidade da API, com filtro opcional.
```bash
sophosfw get FirewallRule --key Name --criteria like --value LAN
```

## Escrita genérica (qualquer entidade)
Cria/atualiza qualquer entidade campo a campo.
```bash
sophosfw set IPHost -f Name=S1 -f IPFamily=IPv4 -f HostType=IP -f IPAddress=10.0.0.5
```

## Remoção genérica (qualquer entidade)
Remove pelo Name.
```bash
sophosfw remove IPHost S1
```

## XML cru (`raw`)
Envia um `<Get>/<Set>/<Remove>` seu (o `<Login>` é adicionado).
```bash
sophosfw raw pedido.xml
```

## Múltiplos firewalls (inventário)
Executa qualquer comando em um grupo do `inventory.json`.
```bash
sophosfw -t "Regiao Norte" iphost create --name S1 --ip 10.0.0.5
```

## Listar alvos do inventário
Mostra quais firewalls um seletor alcança, sem conectar.
```bash
sophosfw targets "Regiao Norte"
```

## Simulação (`--dry-run`)
Mostra o XML e o curl equivalente, sem enviar nada.
```bash
sophosfw --dry-run iphost create --name S1 --ip 10.0.0.5
```
