"""CLI sophosfw — automação da API XML do Sophos Firewall.

Exemplos:
    sophosfw get IPHost
    sophosfw get IPHost --name Server1
    sophosfw iphost create --name Server1 --ip 10.0.0.5
    sophosfw remove IPHost Server1
    sophosfw --dry-run iphost create --name S1 --ip 10.0.0.5   # só mostra o XML/curl
"""

from __future__ import annotations

import getpass
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from xml.etree import ElementTree as ET

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from typer.core import TyperOption

from . import __version__, bulk
from . import xml_builder as xb
from .client import APIResponse, SophosFirewallClient
from .config import Settings, load_settings
from .entities import network, routing, services, vpn
from .inventory import FirewallEntry, Inventory
from .exceptions import (
    APIError,
    AuthenticationError,
    ConfigurationError,
    ConnectionFailure,
    SophosFirewallError,
)

EXIT_API_ERROR = 1
EXIT_AUTH = 2
EXIT_CONNECTION = 3
EXIT_CONFIG = 4

console = Console()
err_console = Console(stderr=True)

app = typer.Typer(
    no_args_is_help=True,
    help="Automação da API XML do Sophos Firewall (SFOS 21/22).",
    context_settings={"help_option_names": ["-h", "--help"]},
)

vpn_app = typer.Typer(no_args_is_help=True, help="VPN IPsec: perfis, conexões e operação de túneis.")
vpn_policy_app = typer.Typer(no_args_is_help=True, help="Perfis/políticas IPsec (VPNProfile).")
vpn_connection_app = typer.Typer(no_args_is_help=True, help="Conexões IPsec (VPNIPSecConnection).")
vpn_app.add_typer(vpn_policy_app, name="policy")
vpn_app.add_typer(vpn_connection_app, name="connection")

sdwan_app = typer.Typer(no_args_is_help=True, help="SD-WAN: rotas por política (SDWANPolicyRoute).")
sdwan_route_app = typer.Typer(no_args_is_help=True, help="Rotas SD-WAN.")
sdwan_app.add_typer(sdwan_route_app, name="route")

iphost_app = typer.Typer(no_args_is_help=True, help="Objetos IP Host (IP, rede, faixa, lista).")
fqdn_app = typer.Typer(no_args_is_help=True, help="Objetos FQDN Host.")
machost_app = typer.Typer(no_args_is_help=True, help="Objetos MAC Host.")
service_app = typer.Typer(no_args_is_help=True, help="Serviços TCP/UDP.")
hostgroup_app = typer.Typer(no_args_is_help=True, help="Grupos de IP Hosts.")
servicegroup_app = typer.Typer(no_args_is_help=True, help="Grupos de serviços.")

app.add_typer(vpn_app, name="vpn")
app.add_typer(sdwan_app, name="sdwan")
app.add_typer(iphost_app, name="iphost")
app.add_typer(fqdn_app, name="fqdn")
app.add_typer(machost_app, name="machost")
app.add_typer(service_app, name="service")
app.add_typer(hostgroup_app, name="hostgroup")
app.add_typer(servicegroup_app, name="servicegroup")


@dataclass
class State:
    """Opções globais coletadas no callback e usadas pelos comandos."""

    config: Optional[str] = None
    profile: Optional[str] = None
    inventory: Optional[str] = None
    targets: List[str] = field(default_factory=list)
    dry_run: bool = False
    overrides: Dict[str, Any] = field(default_factory=dict)


def _version_callback(value: bool):
    if value:
        console.print(f"sophosfw {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    config: Optional[str] = typer.Option(
        None, "--config", "-c", help="Arquivo YAML de configuração (padrão: ./sophosfw.yaml ou ~/.config/sophosfw/config.yaml)."
    ),
    profile: Optional[str] = typer.Option(
        None, "--profile", "-p", help="Perfil (chave de topo) do arquivo de configuração."
    ),
    inventory: Optional[str] = typer.Option(
        None,
        "--inventory",
        "-i",
        help="Inventário JSON de firewalls (padrão: ./inventory.json ou ~/.config/sophosfw/inventory.json).",
    ),
    target: List[str] = typer.Option(
        [],
        "--target",
        "-t",
        help="Alvo(s) no inventário: grupo, nome do firewall, host/IP ou 'all' (repita para vários).",
    ),
    host: Optional[str] = typer.Option(None, "--host", "-H", help="IP/hostname do firewall."),
    port: Optional[int] = typer.Option(None, "--port", help="Porta HTTPS do admin (padrão 4444)."),
    username: Optional[str] = typer.Option(None, "--username", "-u", help="Usuário da API."),
    password: Optional[str] = typer.Option(
        None, "--password", help="Senha (evite; prefira variável de ambiente ou prompt)."
    ),
    verify_ssl: Optional[bool] = typer.Option(
        None, "--verify-ssl/--no-verify-ssl", help="Verificar o certificado TLS (padrão: não)."
    ),
    ca_cert: Optional[str] = typer.Option(None, "--ca-cert", help="Certificado CA para validação TLS."),
    api_version: Optional[str] = typer.Option(None, "--api-version", help="APIVersion do envelope (padrão 2200.1)."),
    timeout: Optional[int] = typer.Option(None, "--timeout", help="Timeout em segundos (padrão 30)."),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Não envia nada: mostra o XML do request e o curl equivalente."
    ),
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True, help="Mostra a versão e sai."
    ),
):
    ctx.obj = State(
        config=config,
        profile=profile,
        inventory=inventory,
        targets=list(target),
        dry_run=dry_run,
        overrides={
            "host": host,
            "port": port,
            "username": username,
            "password": password,
            "verify_ssl": verify_ssl,
            "ca_cert": ca_cert,
            "api_version": api_version,
            "timeout": timeout,
        },
    )


# ----------------------------------------------------------------------
# Infraestrutura comum
# ----------------------------------------------------------------------


def _fail(message: str, code: int) -> "typer.Exit":
    # escape(): a mensagem pode conter colchetes (ex.: '[/PORTA_ORIGEM]'),
    # que o Rich interpretaria como tags de markup.
    err_console.print(f"[bold red]erro:[/bold red] {escape(message)}")
    return typer.Exit(code)


def _settings(state: State) -> Settings:
    settings = load_settings(
        config_path=state.config, profile=state.profile, **state.overrides
    )
    settings.require_connection()
    if not settings.password:
        if state.dry_run:
            settings.password = "SENHA_AQUI"
        elif sys.stdin.isatty():
            settings.password = getpass.getpass(
                f"Senha de {settings.username or '?'}@{settings.host or '?'}: "
            )
        else:
            raise ConfigurationError(
                "Senha não definida (use SOPHOSFW_PASSWORD, arquivo de config ou --password)."
            )
    return settings


def _client(state: State) -> SophosFirewallClient:
    return SophosFirewallClient.from_settings(_settings(state))


def _print_xml(xml_text: str) -> None:
    text = xb.pretty(xml_text)
    if console.is_terminal:
        from rich.syntax import Syntax

        console.print(Syntax(text, "xml", background_color="default"))
    else:
        print(text)


def _inventory_clients(state: State) -> List[tuple]:
    """Resolve --target no inventário e cria um cliente por firewall.

    A senha é pedida uma única vez e reutilizada nos alvos que não têm
    senha própria definida no inventário.
    """
    entries = Inventory.load(state.inventory).resolve(state.targets)
    shared_password: Optional[str] = None
    clients = []
    for entry in entries:
        settings = entry.to_settings(state.overrides)
        if not settings.password:
            if state.dry_run:
                settings.password = "SENHA_AQUI"
            else:
                if shared_password is None:
                    if not sys.stdin.isatty():
                        raise ConfigurationError(
                            f"Senha não definida para {entry.name} (defina no "
                            "inventário, via SOPHOSFW_PASSWORD ou --password)."
                        )
                    shared_password = getpass.getpass(
                        "Senha (reutilizada nos alvos sem senha própria): "
                    )
                settings.password = shared_password
        clients.append((entry, SophosFirewallClient.from_settings(settings)))
    return clients


def _execute(ctx: typer.Context, block: ET.Element) -> None:
    """Executa (ou simula, com --dry-run) um bloco Get/Set/Remove."""
    _execute_batch(ctx, [("", block)])


def _execute_batch(ctx: typer.Context, items: List[tuple]) -> None:
    """Executa itens ``(rótulo, bloco)`` em um ou vários firewalls.

    Com --target, roda em cada alvo do inventário; falhas não interrompem
    os demais alvos/itens e um resumo é mostrado no final.
    """
    state: State = ctx.obj
    try:
        if state.targets:
            clients = _inventory_clients(state)
        else:
            clients = [(None, _client(state))]
    except ConfigurationError as exc:
        raise _fail(str(exc), EXIT_CONFIG)

    multi = state.targets or len(items) > 1

    if state.dry_run:
        for entry, client in clients:
            if multi:
                console.rule(escape(_fw_label(entry, client)))
            for label, block in items:
                if label:
                    console.print(f"[bold]{escape(label)}[/bold]")
                _print_xml(client.build_request_xml(block))
                console.print("\n[bold]curl equivalente:[/bold]")
                console.print(client.curl_command(block), soft_wrap=True)
        return

    rows: List[tuple] = []  # (firewall, host, item, resultado, ok)
    for entry, client in clients:
        fw_name = entry.name if entry else (client.host or "-")
        aborted = False
        for label, block in items:
            if aborted:
                rows.append((fw_name, client.host, label, "pulado (alvo inacessível)", False))
                continue
            if multi:
                console.rule(escape(f"{_fw_label(entry, client)}{' — ' + label if label else ''}"))
            try:
                response = client.send(block)
            except AuthenticationError as exc:
                if not multi:
                    raise _fail(str(exc), EXIT_AUTH)
                err_console.print(f"[bold red]{escape(fw_name)}[/bold red]: {escape(str(exc))}")
                rows.append((fw_name, client.host, label, "falha de autenticação", False))
                aborted = True
                continue
            except ConnectionFailure as exc:
                if not multi:
                    raise _fail(str(exc), EXIT_CONNECTION)
                err_console.print(f"[bold red]{escape(fw_name)}[/bold red]: {escape(str(exc))}")
                rows.append((fw_name, client.host, label, "falha de conexão", False))
                aborted = True
                continue

            _print_xml(response.text)
            errors = [s for s in response.statuses if s.is_error]
            if errors:
                for status in errors:
                    err_console.print(
                        f"[bold red]{escape(status.entity)}[/bold red]: "
                        f"{escape(f'[{status.code}] {status.message}')}"
                    )
                rows.append(
                    (fw_name, client.host, label,
                     "; ".join(f"[{s.code}] {s.message}" for s in errors), False)
                )
            else:
                rows.append((fw_name, client.host, label, "OK", True))

    if multi:
        _print_summary(rows)
    if any(not ok for *_, ok in rows):
        raise typer.Exit(EXIT_API_ERROR)


def _fw_label(entry: Optional[FirewallEntry], client: SophosFirewallClient) -> str:
    if entry is None:
        return client.host
    return f"{entry.name} ({entry.host})"


def _print_summary(rows: List[tuple]) -> None:
    table = Table(title="Resumo", show_lines=False)
    table.add_column("Firewall")
    table.add_column("Host")
    table.add_column("Objeto")
    table.add_column("Resultado")
    for fw_name, host, label, result, ok in rows:
        style = "green" if ok else "red"
        table.add_row(fw_name, host, label or "-", f"[{style}]{escape(result)}[/{style}]")
    console.print(table)


def _exit_by_status(response: APIResponse) -> None:
    errors = [s for s in response.statuses if s.is_error]
    if errors:
        for status in errors:
            err_console.print(
                f"[bold red]{escape(status.entity)}[/bold red]: "
                f"{escape(f'[{status.code}] {status.message}')}"
            )
        raise typer.Exit(EXIT_API_ERROR)


def _parse_fields(pairs: List[str]) -> Dict[str, Any]:
    fields: Dict[str, Any] = {}
    for pair in pairs:
        if "=" not in pair:
            raise _fail(f"--field espera CHAVE=VALOR, recebi {pair!r}", EXIT_CONFIG)
        key, _, value = pair.partition("=")
        key = key.strip()
        # chave repetida vira lista (elementos XML repetidos)
        if key in fields:
            existing = fields[key]
            fields[key] = existing + [value] if isinstance(existing, list) else [existing, value]
        else:
            fields[key] = value
    return fields


# ----------------------------------------------------------------------
# Comandos genéricos
# ----------------------------------------------------------------------


@app.command()
def get(
    ctx: typer.Context,
    entity: str = typer.Argument(..., help='Tag da entidade, ex.: "IPHost", "FirewallRule".'),
    name: Optional[str] = typer.Option(None, "--name", help="Atalho para filtrar por Name (criteria =)."),
    key: Optional[str] = typer.Option(None, "--key", help="Campo do filtro personalizado."),
    value: Optional[str] = typer.Option(None, "--value", help="Valor do filtro personalizado."),
    criteria: str = typer.Option("=", "--criteria", help="Critério do filtro: =, != ou like."),
):
    """Lista registros de qualquer entidade da API, com filtro opcional."""
    if name is not None:
        block = xb.build_get(entity, "Name", name, "=")
    elif key is not None and value is not None:
        block = xb.build_get(entity, key, value, criteria)
    else:
        block = xb.build_get(entity)
    _execute(ctx, block)


@app.command("set")
def set_cmd(
    ctx: typer.Context,
    entity: Optional[str] = typer.Argument(None, help="Tag da entidade (obrigatória com --field)."),
    fields: List[str] = typer.Option(
        [], "--field", "-f", help="Campo CHAVE=VALOR (repita para vários; chave repetida vira lista)."
    ),
    xml_file: Optional[Path] = typer.Option(
        None, "--xml", help="Arquivo com o XML da entidade (alternativa aos --field)."
    ),
    operation: str = typer.Option("add", "--operation", "-o", help="add (criar) ou update (atualizar)."),
):
    """Cria ou atualiza qualquer entidade da API (Set operation=add|update)."""
    if operation not in ("add", "update"):
        raise _fail("--operation deve ser 'add' ou 'update'", EXIT_CONFIG)
    if xml_file is not None:
        try:
            entity_el = ET.fromstring(xml_file.read_text(encoding="utf-8"))
        except (OSError, ET.ParseError) as exc:
            raise _fail(f"não consegui ler o XML de {xml_file}: {exc}", EXIT_CONFIG)
        block = ET.Element("Set", {"operation": operation})
        block.append(entity_el)
    elif entity and fields:
        block = xb.build_set(entity, _parse_fields(fields), operation)
    else:
        raise _fail("use ENTITY com --field, ou --xml ARQUIVO", EXIT_CONFIG)
    _execute(ctx, block)


@app.command()
def remove(
    ctx: typer.Context,
    entity: str = typer.Argument(..., help='Tag da entidade, ex.: "IPHost".'),
    name: str = typer.Argument(..., help="Name do objeto a remover."),
):
    """Remove qualquer entidade da API pelo Name."""
    _execute(ctx, xb.build_remove(entity, name))


@app.command()
def raw(
    ctx: typer.Context,
    file: str = typer.Argument(..., help="Arquivo XML ('-' lê da entrada padrão)."),
):
    """Envia um XML seu: um bloco <Get>/<Set>/<Remove> (o login é adicionado)
    ou um <Request> completo (enviado como está)."""
    text = sys.stdin.read() if file == "-" else Path(file).read_text(encoding="utf-8")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise _fail(f"XML inválido: {exc}", EXIT_CONFIG)

    state: State = ctx.obj
    if root.tag == "Request":
        try:
            client = _client(state)
            if state.dry_run:
                _print_xml(text)
                console.print("\n[bold]curl equivalente:[/bold]")
                console.print(client.curl_command_xml(text), soft_wrap=True)
                return
            response = client.submit_xml(text)
        except ConfigurationError as exc:
            raise _fail(str(exc), EXIT_CONFIG)
        except AuthenticationError as exc:
            raise _fail(str(exc), EXIT_AUTH)
        except ConnectionFailure as exc:
            raise _fail(str(exc), EXIT_CONNECTION)
        _print_xml(response.text)
        _exit_by_status(response)
    elif root.tag in ("Get", "Set", "Remove"):
        _execute(ctx, root)
    else:
        raise _fail(
            f"raiz <{root.tag}> não reconhecida: use <Get>, <Set>, <Remove> ou <Request>",
            EXIT_CONFIG,
        )


@app.command()
def targets(
    ctx: typer.Context,
    target: Optional[List[str]] = typer.Argument(None, help="Seletores a resolver (padrão: all)."),
):
    """Mostra os firewalls do inventário que os seletores alcançam (sem conectar)."""
    state: State = ctx.obj
    try:
        entries = Inventory.load(state.inventory).resolve(list(target or []) or ["all"])
    except ConfigurationError as exc:
        raise _fail(str(exc), EXIT_CONFIG)
    table = Table(title=f"{len(entries)} firewall(s)")
    table.add_column("Firewall")
    table.add_column("Host")
    table.add_column("Grupo")
    table.add_column("Usuário")
    table.add_column("Porta")
    for entry in entries:
        table.add_row(
            entry.name,
            entry.host,
            entry.group_label,
            str(entry.options.get("username", "-")),
            str(entry.options.get("port", 4444)),
        )
    console.print(table)


# ----------------------------------------------------------------------
# IP Host
# ----------------------------------------------------------------------


@iphost_app.command("create")
def iphost_create(
    ctx: typer.Context,
    name: str = typer.Option(..., "--name", help="Nome do objeto."),
    ip: Optional[str] = typer.Option(None, "--ip", help="IP único (HostType IP)."),
    network_addr: Optional[str] = typer.Option(None, "--network", help="Endereço da rede (com --mask)."),
    mask: Optional[str] = typer.Option(None, "--mask", help="Máscara da rede, ex.: 255.255.255.0."),
    start_ip: Optional[str] = typer.Option(None, "--start-ip", help="Início da faixa (com --end-ip)."),
    end_ip: Optional[str] = typer.Option(None, "--end-ip", help="Fim da faixa."),
    ip_list: List[str] = typer.Option([], "--ip-list", help="IP da lista (repita para vários)."),
    ip_family: str = typer.Option("IPv4", "--ip-family", help="IPv4 ou IPv6."),
    group: List[str] = typer.Option([], "--group", help="Grupo de hosts a associar (repita para vários)."),
    update: bool = typer.Option(False, "--update", help="Usa operation=update em vez de add."),
):
    """Cria (ou atualiza, com --update) um IP Host: IP único, rede, faixa ou lista."""
    try:
        fields = network.iphost(
            name=name,
            ip=ip,
            network=network_addr,
            mask=mask,
            start_ip=start_ip,
            end_ip=end_ip,
            ip_list=ip_list or None,
            ip_family=ip_family,
            host_groups=group or None,
        )
    except ValueError as exc:
        raise _fail(str(exc), EXIT_CONFIG)
    _execute(ctx, xb.build_set(network.IPHOST_ENTITY, fields, "update" if update else "add"))


@iphost_app.command("list")
def iphost_list(
    ctx: typer.Context,
    name: Optional[str] = typer.Option(None, "--name", help="Filtra por Name (criteria like)."),
):
    """Lista os IP Hosts."""
    block = (
        xb.build_get(network.IPHOST_ENTITY, "Name", name, "like")
        if name
        else xb.build_get(network.IPHOST_ENTITY)
    )
    _execute(ctx, block)


@iphost_app.command("delete")
def iphost_delete(ctx: typer.Context, name: str = typer.Argument(..., help="Name do objeto.")):
    """Remove um IP Host pelo Name."""
    _execute(ctx, xb.build_remove(network.IPHOST_ENTITY, name))


@iphost_app.command("import")
def iphost_import(
    ctx: typer.Context,
    file: Path = typer.Argument(..., help="Arquivo .csv, .yaml ou .yml com os hosts."),
    update: bool = typer.Option(False, "--update", help="Usa operation=update em vez de add."),
):
    """Cria IP Hosts em massa a partir de CSV/YAML (combine com --target para vários firewalls)."""
    try:
        hosts = bulk.load_iphosts(file)
    except ConfigurationError as exc:
        raise _fail(str(exc), EXIT_CONFIG)
    operation = "update" if update else "add"
    items = [
        (name, xb.build_set(network.IPHOST_ENTITY, fields, operation))
        for name, fields in hosts
    ]
    console.print(f"{len(items)} host(s) carregados de {file}")
    _execute_batch(ctx, items)


# ----------------------------------------------------------------------
# FQDN Host
# ----------------------------------------------------------------------


@fqdn_app.command("create")
def fqdn_create(
    ctx: typer.Context,
    name: str = typer.Option(..., "--name", help="Nome do objeto."),
    fqdn: str = typer.Option(..., "--fqdn", help="FQDN, ex.: www.example.com ou *.example.com."),
    update: bool = typer.Option(False, "--update", help="Usa operation=update em vez de add."),
):
    """Cria (ou atualiza) um FQDN Host."""
    fields = network.fqdn_host(name=name, fqdn=fqdn)
    _execute(ctx, xb.build_set(network.FQDNHOST_ENTITY, fields, "update" if update else "add"))


@fqdn_app.command("list")
def fqdn_list(
    ctx: typer.Context,
    name: Optional[str] = typer.Option(None, "--name", help="Filtra por Name (criteria like)."),
):
    """Lista os FQDN Hosts."""
    block = (
        xb.build_get(network.FQDNHOST_ENTITY, "Name", name, "like")
        if name
        else xb.build_get(network.FQDNHOST_ENTITY)
    )
    _execute(ctx, block)


@fqdn_app.command("delete")
def fqdn_delete(ctx: typer.Context, name: str = typer.Argument(..., help="Name do objeto.")):
    """Remove um FQDN Host pelo Name."""
    _execute(ctx, xb.build_remove(network.FQDNHOST_ENTITY, name))


# ----------------------------------------------------------------------
# MAC Host
# ----------------------------------------------------------------------


@machost_app.command("create")
def machost_create(
    ctx: typer.Context,
    name: str = typer.Option(..., "--name", help="Nome do objeto."),
    mac: List[str] = typer.Option(
        [], "--mac", help="Endereço MAC (repita para criar uma lista de MACs)."
    ),
    update: bool = typer.Option(False, "--update", help="Usa operation=update em vez de add."),
):
    """Cria (ou atualiza) um MAC Host com um MAC único ou lista de MACs."""
    try:
        if len(mac) == 1:
            fields = network.mac_host(name=name, mac=mac[0])
        else:
            fields = network.mac_host(name=name, mac_list=mac or None)
    except ValueError as exc:
        raise _fail(str(exc), EXIT_CONFIG)
    _execute(ctx, xb.build_set(network.MACHOST_ENTITY, fields, "update" if update else "add"))


@machost_app.command("list")
def machost_list(
    ctx: typer.Context,
    name: Optional[str] = typer.Option(None, "--name", help="Filtra por Name (criteria like)."),
):
    """Lista os MAC Hosts."""
    block = (
        xb.build_get(network.MACHOST_ENTITY, "Name", name, "like")
        if name
        else xb.build_get(network.MACHOST_ENTITY)
    )
    _execute(ctx, block)


@machost_app.command("delete")
def machost_delete(ctx: typer.Context, name: str = typer.Argument(..., help="Name do objeto.")):
    """Remove um MAC Host pelo Name."""
    _execute(ctx, xb.build_remove(network.MACHOST_ENTITY, name))


# ----------------------------------------------------------------------
# Serviços
# ----------------------------------------------------------------------


def _parse_service_details(details: List[str]) -> List[services.PortDetail]:
    parsed: List[services.PortDetail] = []
    for detail in details:
        parts = detail.split("/")
        if len(parts) == 2:
            protocol, dst = parts
            src = None
        elif len(parts) == 3:
            protocol, dst, src = parts
        else:
            raise ValueError(
                f"--detail espera PROTOCOLO/PORTA_DESTINO[/PORTA_ORIGEM], recebi {detail!r}"
            )
        parsed.append((protocol, dst, src))
    return parsed


@service_app.command("create")
def service_create(
    ctx: typer.Context,
    name: str = typer.Option(..., "--name", help="Nome do serviço."),
    detail: List[str] = typer.Option(
        ...,
        "--detail",
        "-d",
        help='PROTOCOLO/PORTA_DESTINO\\[/PORTA_ORIGEM], ex.: TCP/443 ou UDP/53 ou TCP/8080:8090 (repita para vários).',
    ),
    update: bool = typer.Option(False, "--update", help="Usa operation=update em vez de add."),
):
    """Cria (ou atualiza) um serviço TCP/UDP."""
    try:
        fields = services.service(name=name, details=_parse_service_details(detail))
    except ValueError as exc:
        raise _fail(str(exc), EXIT_CONFIG)
    _execute(ctx, xb.build_set(services.SERVICE_ENTITY, fields, "update" if update else "add"))


@service_app.command("list")
def service_list(
    ctx: typer.Context,
    name: Optional[str] = typer.Option(None, "--name", help="Filtra por Name (criteria like)."),
):
    """Lista os serviços."""
    block = (
        xb.build_get(services.SERVICE_ENTITY, "Name", name, "like")
        if name
        else xb.build_get(services.SERVICE_ENTITY)
    )
    _execute(ctx, block)


@service_app.command("delete")
def service_delete(ctx: typer.Context, name: str = typer.Argument(..., help="Name do serviço.")):
    """Remove um serviço pelo Name."""
    _execute(ctx, xb.build_remove(services.SERVICE_ENTITY, name))


# ----------------------------------------------------------------------
# Grupos
# ----------------------------------------------------------------------


@hostgroup_app.command("create")
def hostgroup_create(
    ctx: typer.Context,
    name: str = typer.Option(..., "--name", help="Nome do grupo."),
    host: List[str] = typer.Option(..., "--host", help="IP Host membro (repita para vários)."),
    description: Optional[str] = typer.Option(None, "--description", help="Descrição do grupo."),
    update: bool = typer.Option(
        False, "--update", help="operation=update — a lista enviada substitui os membros atuais."
    ),
):
    """Cria (ou atualiza) um grupo de IP Hosts."""
    fields = network.iphost_group(name=name, hosts=host, description=description)
    _execute(ctx, xb.build_set(network.IPHOSTGROUP_ENTITY, fields, "update" if update else "add"))


@hostgroup_app.command("list")
def hostgroup_list(
    ctx: typer.Context,
    name: Optional[str] = typer.Option(None, "--name", help="Filtra por Name (criteria like)."),
):
    """Lista os grupos de IP Hosts."""
    block = (
        xb.build_get(network.IPHOSTGROUP_ENTITY, "Name", name, "like")
        if name
        else xb.build_get(network.IPHOSTGROUP_ENTITY)
    )
    _execute(ctx, block)


@hostgroup_app.command("delete")
def hostgroup_delete(ctx: typer.Context, name: str = typer.Argument(..., help="Name do grupo.")):
    """Remove um grupo de IP Hosts pelo Name."""
    _execute(ctx, xb.build_remove(network.IPHOSTGROUP_ENTITY, name))


@servicegroup_app.command("create")
def servicegroup_create(
    ctx: typer.Context,
    name: str = typer.Option(..., "--name", help="Nome do grupo."),
    service: List[str] = typer.Option(..., "--service", help="Serviço membro (repita para vários)."),
    description: Optional[str] = typer.Option(None, "--description", help="Descrição do grupo."),
    update: bool = typer.Option(
        False, "--update", help="operation=update — a lista enviada substitui os membros atuais."
    ),
):
    """Cria (ou atualiza) um grupo de serviços."""
    fields = services.service_group(name=name, services=service, description=description)
    _execute(ctx, xb.build_set(services.SERVICEGROUP_ENTITY, fields, "update" if update else "add"))


@servicegroup_app.command("list")
def servicegroup_list(
    ctx: typer.Context,
    name: Optional[str] = typer.Option(None, "--name", help="Filtra por Name (criteria like)."),
):
    """Lista os grupos de serviços."""
    block = (
        xb.build_get(services.SERVICEGROUP_ENTITY, "Name", name, "like")
        if name
        else xb.build_get(services.SERVICEGROUP_ENTITY)
    )
    _execute(ctx, block)


@servicegroup_app.command("delete")
def servicegroup_delete(ctx: typer.Context, name: str = typer.Argument(..., help="Name do grupo.")):
    """Remove um grupo de serviços pelo Name."""
    _execute(ctx, xb.build_remove(services.SERVICEGROUP_ENTITY, name))


# ----------------------------------------------------------------------
# SD-WAN
# ----------------------------------------------------------------------


@sdwan_route_app.command("create")
def sdwan_route_create(
    ctx: typer.Context,
    name: str = typer.Option(..., "--name", help="Nome da rota SD-WAN."),
    gateway: Optional[str] = typer.Option(
        None, "--gateway", help='Gateway primário, ou "WANLinkLoadBalance" para balancear.'
    ),
    backup_gateway: Optional[str] = typer.Option(
        None, "--backup-gateway", help="Gateway de contingência (só com --gateway)."
    ),
    profile: Optional[str] = typer.Option(
        None, "--profile", help="Perfil SD-WAN a usar (alternativa a --gateway)."
    ),
    source_network: List[str] = typer.Option(
        [], "--source-network", help="Objeto de rede de origem (repita para vários)."
    ),
    destination_network: List[str] = typer.Option(
        [], "--destination-network", help="Objeto de rede de destino (repita para vários)."
    ),
    service: List[str] = typer.Option(
        [], "--service", help="Serviço cujo tráfego será roteado (repita para vários)."
    ),
    user: List[str] = typer.Option(
        [], "--user", help="Usuário/grupo cujo tráfego será roteado (repita para vários)."
    ),
    application: List[str] = typer.Option(
        [], "--application", help="Objeto de aplicação (repita para vários)."
    ),
    description: Optional[str] = typer.Option(None, "--description", help="Descrição."),
    ip_family: str = typer.Option("IPv4", "--ip-family", help="IPv4 ou IPv6."),
    interface: Optional[str] = typer.Option(
        None, "--interface", help="Interface de entrada dos pacotes."
    ),
    dscp: Optional[str] = typer.Option(None, "--dscp", help="Valor DSCP a casar com a rota."),
    healthcheck: Optional[bool] = typer.Option(
        None, "--healthcheck/--no-healthcheck", help="Liga/desliga a rota quando todos os gateways caem."
    ),
    update: bool = typer.Option(False, "--update", help="Usa operation=update em vez de add."),
):
    """Cria (ou atualiza) uma rota SD-WAN por gateway ou por perfil SD-WAN."""
    try:
        fields = routing.sdwan_route(
            name=name,
            gateway=gateway,
            backup_gateway=backup_gateway,
            profile=profile,
            source_networks=source_network or None,
            destination_networks=destination_network or None,
            services=service or None,
            users=user or None,
            application_objects=application or None,
            description=description,
            ip_family=ip_family,
            interface=interface,
            dscp_marking=dscp,
            healthcheck=healthcheck,
        )
    except ValueError as exc:
        raise _fail(str(exc), EXIT_CONFIG)
    _execute(ctx, xb.build_set(routing.SDWAN_ROUTE_ENTITY, fields, "update" if update else "add"))


@sdwan_route_app.command("list")
def sdwan_route_list(
    ctx: typer.Context,
    name: Optional[str] = typer.Option(None, "--name", help="Filtra por Name (criteria like)."),
):
    """Lista as rotas SD-WAN."""
    block = (
        xb.build_get(routing.SDWAN_ROUTE_ENTITY, "Name", name, "like")
        if name
        else xb.build_get(routing.SDWAN_ROUTE_ENTITY)
    )
    _execute(ctx, block)


@sdwan_route_app.command("delete")
def sdwan_route_delete(ctx: typer.Context, name: str = typer.Argument(..., help="Name da rota.")):
    """Remove uma rota SD-WAN pelo Name."""
    _execute(ctx, xb.build_remove(routing.SDWAN_ROUTE_ENTITY, name))


# ----------------------------------------------------------------------
# VPN IPsec
# ----------------------------------------------------------------------


@vpn_app.command("list")
def vpn_list(
    ctx: typer.Context,
    name: Optional[str] = typer.Option(None, "--name", help="Filtra por Name (criteria like)."),
):
    """Lista as conexões IPsec."""
    block = (
        xb.build_get(vpn.IPSEC_CONNECTION_ENTITY, "Name", name, "like")
        if name
        else xb.build_get(vpn.IPSEC_CONNECTION_ENTITY)
    )
    _execute(ctx, block)


@vpn_policy_app.command("create")
def vpn_policy_create(
    ctx: typer.Context,
    name: str = typer.Option(..., "--name", help="Nome do perfil IPsec."),
    description: Optional[str] = typer.Option(None, "--description", help="Descrição."),
    auth_mode: str = typer.Option("MainMode", "--auth-mode", help="MainMode ou AggressiveMode."),
    p1_encryption: List[str] = typer.Option(
        ["AES256"], "--p1-encryption", help="Criptografia da fase 1 (até 3; pareia com --p1-auth)."
    ),
    p1_auth: List[str] = typer.Option(
        ["SHA2_256"], "--p1-auth", help="Autenticação da fase 1 (até 3)."
    ),
    dh_group: List[str] = typer.Option(
        ["14(DH2048)"], "--dh-group", help='Grupo DH, ex.: "14(DH2048)" (repita para vários).'
    ),
    p1_keylife: int = typer.Option(3600, "--p1-keylife", help="Key life da fase 1 (segundos)."),
    p2_encryption: List[str] = typer.Option(
        ["AES256"], "--p2-encryption", help="Criptografia da fase 2 (até 3)."
    ),
    p2_auth: List[str] = typer.Option(
        ["SHA2_256"], "--p2-auth", help="Autenticação da fase 2 (até 3)."
    ),
    pfs_group: str = typer.Option(
        "SameAsPhase1", "--pfs-group", help='PFS: SameAsPhase1, None ou grupo DH.'
    ),
    p2_keylife: int = typer.Option(3600, "--p2-keylife", help="Key life da fase 2 (segundos)."),
    no_dpd: bool = typer.Option(False, "--no-dpd", help="Desliga Dead Peer Detection."),
    dpd_action: str = typer.Option(
        "ReInitiate", "--dpd-action", help="Ação com peer inacessível: Disconnect, Hold ou ReInitiate."
    ),
    update: bool = typer.Option(False, "--update", help="Usa operation=update em vez de add."),
):
    """Cria (ou atualiza) um perfil/política IPsec (fases 1 e 2)."""
    try:
        fields = vpn.vpn_profile(
            name=name,
            description=description,
            auth_mode=auth_mode,
            p1_encryption=p1_encryption,
            p1_auth=p1_auth,
            dh_groups=dh_group,
            p1_keylife=p1_keylife,
            p2_encryption=p2_encryption,
            p2_auth=p2_auth,
            pfs_group=pfs_group,
            p2_keylife=p2_keylife,
            dpd=not no_dpd,
            dpd_action=dpd_action,
        )
    except ValueError as exc:
        raise _fail(str(exc), EXIT_CONFIG)
    _execute(ctx, xb.build_set(vpn.VPNPROFILE_ENTITY, fields, "update" if update else "add"))


@vpn_policy_app.command("list")
def vpn_policy_list(
    ctx: typer.Context,
    name: Optional[str] = typer.Option(None, "--name", help="Filtra por Name (criteria like)."),
):
    """Lista os perfis IPsec."""
    block = (
        xb.build_get(vpn.VPNPROFILE_ENTITY, "Name", name, "like")
        if name
        else xb.build_get(vpn.VPNPROFILE_ENTITY)
    )
    _execute(ctx, block)


@vpn_policy_app.command("delete")
def vpn_policy_delete(ctx: typer.Context, name: str = typer.Argument(..., help="Name do perfil.")):
    """Remove um perfil IPsec pelo Name."""
    _execute(ctx, xb.build_remove(vpn.VPNPROFILE_ENTITY, name))


@vpn_connection_app.command("create")
def vpn_connection_create(
    ctx: typer.Context,
    name: str = typer.Option(..., "--name", help="Nome da conexão."),
    remote_host: str = typer.Option(..., "--remote-host", help="IP/FQDN do peer remoto."),
    local_wan_port: str = typer.Option(..., "--local-wan-port", help='Porta WAN local, ex.: "PortB".'),
    preshared_key: Optional[str] = typer.Option(
        None, "--preshared-key", help="Chave pré-compartilhada (omitida: pergunta sem eco)."
    ),
    policy: str = typer.Option(
        "DefaultBranchOffice", "--policy", help="Perfil IPsec a usar (padrão do firewall ou criado via vpn policy)."
    ),
    connection_type: str = typer.Option(
        "SiteToSite", "--connection-type", help="SiteToSite, HostToHost, RemoteAccess ou TunnelInterface."
    ),
    local_subnet: List[str] = typer.Option(
        [], "--local-subnet", help="Objeto de rede local (nome de IPHost tipo Network; repita para vários)."
    ),
    remote_network: List[str] = typer.Option(
        [], "--remote-network", help="Objeto de rede remota (nome de IPHost tipo Network; repita para vários)."
    ),
    description: Optional[str] = typer.Option(None, "--description", help="Descrição."),
    local_id_type: Optional[str] = typer.Option(
        None, "--local-id-type", help='Tipo do ID local: DNS, "IP Address", Email ou "DER ASN1 DN (X.509)".'
    ),
    local_id: Optional[str] = typer.Option(None, "--local-id", help="Valor do ID local."),
    remote_id_type: Optional[str] = typer.Option(None, "--remote-id-type", help="Tipo do ID remoto."),
    remote_id: Optional[str] = typer.Option(None, "--remote-id", help="Valor do ID remoto."),
    nat_traversal: bool = typer.Option(False, "--nat-traversal", help="Habilita NAT Traversal."),
    action_on_restart: str = typer.Option(
        "RespondOnly", "--action-on-restart", help="Disable, RespondOnly ou Initiate."
    ),
    deactivated: bool = typer.Option(False, "--deactivated", help="Cria com Status Deactive."),
    update: bool = typer.Option(False, "--update", help="Usa operation=update em vez de add."),
):
    """Cria (ou atualiza) uma conexão IPsec com chave pré-compartilhada."""
    state: State = ctx.obj
    if preshared_key is None:
        if state.dry_run:
            preshared_key = "CHAVE_AQUI"
        elif sys.stdin.isatty():
            preshared_key = getpass.getpass("Chave pré-compartilhada: ")
        else:
            raise _fail("informe --preshared-key (sem terminal para perguntar)", EXIT_CONFIG)
    try:
        fields = vpn.ipsec_connection(
            name=name,
            remote_host=remote_host,
            preshared_key=preshared_key,
            local_wan_port=local_wan_port,
            policy=policy,
            connection_type=connection_type,
            local_subnets=local_subnet or None,
            remote_networks=remote_network or None,
            description=description,
            local_id_type=local_id_type,
            local_id=local_id,
            remote_id_type=remote_id_type,
            remote_id=remote_id,
            nat_traversal=nat_traversal,
            action_on_restart=action_on_restart,
            activate_on_save=not deactivated,
        )
    except ValueError as exc:
        raise _fail(str(exc), EXIT_CONFIG)
    _execute(
        ctx, xb.build_set(vpn.IPSEC_CONNECTION_ENTITY, fields, "update" if update else "add")
    )


@vpn_connection_app.command("list")
def vpn_connection_list(
    ctx: typer.Context,
    name: Optional[str] = typer.Option(None, "--name", help="Filtra por Name (criteria like)."),
):
    """Lista as conexões IPsec."""
    vpn_list(ctx, name)


@vpn_connection_app.command("delete")
def vpn_connection_delete(ctx: typer.Context, name: str = typer.Argument(..., help="Name da conexão.")):
    """Remove uma conexão IPsec pelo Name."""
    _execute(ctx, xb.build_remove(vpn.IPSEC_CONNECTION_ENTITY, name))


def _vpn_action(ctx: typer.Context, action: str, name: str) -> None:
    fields = vpn.ipsec_action(action, name)
    _execute(ctx, xb.build_set(vpn.IPSEC_CONNECTION_ENTITY, fields, "update"))


@vpn_connection_app.command("activate")
def vpn_connection_activate(ctx: typer.Context, name: str = typer.Argument(..., help="Name da conexão.")):
    """Ativa uma conexão IPsec (<Active>)."""
    _vpn_action(ctx, "activate", name)


@vpn_connection_app.command("deactivate")
def vpn_connection_deactivate(ctx: typer.Context, name: str = typer.Argument(..., help="Name da conexão.")):
    """Desativa uma conexão IPsec (<DeActive>)."""
    _vpn_action(ctx, "deactivate", name)


@vpn_connection_app.command("connect")
def vpn_connection_connect(ctx: typer.Context, name: str = typer.Argument(..., help="Name da conexão.")):
    """Estabelece o túnel de uma conexão IPsec (<Connection>)."""
    _vpn_action(ctx, "connect", name)


@vpn_connection_app.command("disconnect")
def vpn_connection_disconnect(ctx: typer.Context, name: str = typer.Argument(..., help="Name da conexão.")):
    """Derruba o túnel de uma conexão IPsec (<DisConnection>)."""
    _vpn_action(ctx, "disconnect", name)


# ----------------------------------------------------------------------
# Entrada da CLI
# ----------------------------------------------------------------------

# Uma opção que espera valor consome o token seguinte mesmo que ele seja
# outra opção (ex.: `--host --help` usa "--help" como hostname). Nenhum
# valor legítimo aqui (host, nome de objeto, serviço...) tem cara de flag,
# então rejeitamos com uma mensagem melhor que um erro da API.
_FLAG_LIKE = re.compile(r"^-{1,2}[A-Za-z]")


def _guard_flag_like(original_callback):
    def callback(ctx, param, value):
        def check(v):
            if isinstance(v, str) and _FLAG_LIKE.match(v):
                raise typer.BadParameter(
                    f"{v!r} parece uma opção, não um valor. Se queria ajuda, "
                    "use --help sozinho ou após um comando, ex.: "
                    f"'{ctx.command_path} --help'."
                )
            return v

        if isinstance(value, (list, tuple)):
            value = type(value)(check(v) for v in value)
        else:
            value = check(value)
        if original_callback is not None:
            return original_callback(ctx, param, value)
        return value

    return callback


def _harden(command) -> None:
    for param in command.params:
        if (
            isinstance(param, TyperOption)
            and not param.is_flag
            and param.type.name in ("text", "path")
        ):
            param.callback = _guard_flag_like(param.callback)
    for sub in getattr(command, "commands", {}).values():
        _harden(sub)


def build_cli():
    """Comando (Click) da aplicação, com a proteção contra valores tipo-flag."""
    command = typer.main.get_command(app)
    _harden(command)
    return command


def run() -> None:
    build_cli()(prog_name="sophosfw")


if __name__ == "__main__":
    run()
