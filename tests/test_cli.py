"""Testes da CLI: proteção contra valores tipo-flag (ex.: --host --help)."""

from sophosfw.cli import build_cli


def run_cli(args):
    """Roda a CLI e devolve o código de saída (0 quando não há SystemExit)."""
    try:
        build_cli().main(args, prog_name="sophosfw")
    except SystemExit as exc:
        return exc.code or 0
    return 0


def test_help_global(capsys):
    assert run_cli(["--help"]) == 0
    assert "--host" in capsys.readouterr().out


def test_help_em_subcomando(capsys):
    assert run_cli(["iphost", "create", "--help"]) == 0
    assert "--ip" in capsys.readouterr().out


def test_opcao_engolindo_help_e_rejeitada(capsys):
    assert run_cli(["--host", "--help"]) != 0
    err = capsys.readouterr().err
    assert "parece uma opção" in err
    assert "--help" in err


def test_opcao_engolindo_flag_curta_e_rejeitada(capsys):
    assert run_cli(["--dry-run", "-t", "-H", "iphost", "list"]) != 0
    assert "parece uma opção" in capsys.readouterr().err


def test_flag_like_em_subcomando_e_rejeitada(capsys):
    args = ["--dry-run", "--host", "1.2.3.4", "-u", "x",
            "iphost", "create", "--name", "--help"]
    assert run_cli(args) != 0
    assert "parece uma opção" in capsys.readouterr().err


def test_help_com_colchetes_nao_quebra_markup(capsys):
    # o help de --detail contém '[/PORTA_ORIGEM]', que o Rich interpretaria
    # como tag de fechamento (MarkupError)
    assert run_cli(["service", "create", "--help"]) == 0
    assert "PORTA_ORIGEM" in capsys.readouterr().out


def test_erro_com_colchetes_nao_quebra_markup(capsys):
    args = ["--dry-run", "--host", "1.2.3.4", "-u", "x",
            "service", "create", "--name", "X", "-d", "formatoruim"]
    assert run_cli(args) != 0
    assert "PORTA_ORIGEM" in capsys.readouterr().err


def test_valor_normal_continua_aceito(capsys):
    args = ["--dry-run", "--host", "1.2.3.4", "-u", "x",
            "iphost", "create", "--name", "S1", "--ip", "10.0.0.5"]
    assert run_cli(args) == 0
    assert "10.0.0.5" in capsys.readouterr().out
