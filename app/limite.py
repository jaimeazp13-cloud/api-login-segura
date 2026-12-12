"""
limite.py
---------
Limite de tentativas de login, contra ataques de força bruta.

O que é força bruta?
É quando alguém tenta adivinhar a senha testando várias, uma atrás da
outra (123456, senha123, maria2024...), muitas vezes com um programa que
faz milhares de tentativas.

Como nos defendemos:
- Contamos os logins que deram ERRADO para cada e-mail.
- Se um e-mail errar MAX_TENTATIVAS vezes dentro de JANELA_SEGUNDOS, ele
  fica bloqueado por BLOQUEIO_SEGUNDOS. Durante o bloqueio, a API nem
  confere a senha: responde 429 (Too Many Requests).
- Quando o login dá certo, o contador daquele e-mail é zerado.

Com 5 tentativas a cada 15 minutos, adivinhar uma senha razoável levaria
anos, em vez de minutos.

Limitações (que um sistema de verdade trataria):
- Os dados ficam na memória: se a API reiniciar, os contadores zeram, e
  com vários servidores cada um teria o seu contador. Em produção se usa
  algo compartilhado, como o Redis.
- Um atacante pode errar a senha de propósito só para bloquear a conta
  de outra pessoa. Por isso o bloqueio é temporário, e não permanente.
"""

import math
import time
from threading import Lock

MAX_TENTATIVAS = 5
JANELA_SEGUNDOS = 15 * 60  # as falhas contam por 15 minutos
BLOQUEIO_SEGUNDOS = 15 * 60  # depois de bloqueado, espera 15 minutos

# email -> lista com o horário de cada falha recente
_falhas: dict[str, list[float]] = {}
# email -> horário em que o bloqueio termina
_bloqueados_ate: dict[str, float] = {}

# O FastAPI pode atender vários pedidos ao mesmo tempo (em threads).
# O Lock garante que só um pedido mexe nos dicionários de cada vez.
_trava = Lock()


def segundos_de_bloqueio(email: str) -> int:
    """Diz quantos segundos faltam para o e-mail ser liberado (0 = liberado)."""
    with _trava:
        fim = _bloqueados_ate.get(email, 0)
        restante = fim - time.monotonic()
        if restante <= 0:
            _bloqueados_ate.pop(email, None)
            return 0
        # Arredonda para cima, para nunca dizer "0 segundos" estando bloqueado
        return math.ceil(restante)


def registrar_falha(email: str) -> None:
    """Anota um login errado e bloqueia o e-mail se passou do limite."""
    # time.monotonic() é um relógio que só anda para frente: não é afetado
    # se alguém mudar a hora do computador.
    agora = time.monotonic()
    with _trava:
        # Faxina: sem isso, alguém poderia testar milhões de e-mails
        # diferentes só para encher a memória da API. De vez em quando
        # apagamos os registros que já venceram.
        if len(_falhas) > 10_000:
            for chave in list(_falhas):
                if agora - _falhas[chave][-1] >= JANELA_SEGUNDOS:
                    del _falhas[chave]

        # Guarda só as falhas que ainda estão dentro da janela
        recentes = [t for t in _falhas.get(email, []) if agora - t < JANELA_SEGUNDOS]
        recentes.append(agora)
        if len(recentes) >= MAX_TENTATIVAS:
            _bloqueados_ate[email] = agora + BLOQUEIO_SEGUNDOS
            _falhas.pop(email, None)
        else:
            _falhas[email] = recentes


def limpar_falhas(email: str) -> None:
    """Login deu certo: zera o contador daquele e-mail."""
    with _trava:
        _falhas.pop(email, None)
