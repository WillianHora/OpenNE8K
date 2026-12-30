"""CLI estilo Huawei VRP8. Cada conexão SSH/Telnet cria um CliSession.

O transporte chama:
    banner()                 -> texto inicial
    prompt()                 -> prompt atual
    await handle(line)       -> (saída, fechar_conexão)
    help(linha)              -> saída do '?'
    completions(linha)       -> (prefixo, palavras) para o Tab
"""
from .engine import ERR_INCOMPLETE, ERR_UNRECOGNIZED, ERR_WRONG_PARAM, CliError, CliSession, load_commands

load_commands()

__all__ = ["CliSession", "CliError", "ERR_INCOMPLETE", "ERR_UNRECOGNIZED", "ERR_WRONG_PARAM"]
