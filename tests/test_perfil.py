"""Testes da rota protegida /perfil (Etapa 4)."""

from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app.config import CHAVE_SECRETA


def cabecalho(token):
    return {"Authorization": f"Bearer {token}"}


def criar_token_de_teste(chave=CHAVE_SECRETA, algoritmo="HS256", **mudancas):
    """Cria tokens "estragados" de propósito, para ver se a API recusa."""
    agora = datetime.now(timezone.utc)
    dados = {"sub": "1", "iat": agora, "exp": agora + timedelta(minutes=30)}
    dados.update(mudancas)
    return jwt.encode(dados, chave, algorithm=algoritmo)


def test_perfil_com_token_valido(cliente, usuario, token):
    resposta = cliente.get("/perfil", headers=cabecalho(token))
    assert resposta.status_code == 200
    corpo = resposta.json()
    assert corpo["email"] == usuario["email"]
    assert "criado_em" in corpo
    assert "senha_hash" not in corpo


def test_perfil_sem_token_da_401(cliente):
    assert cliente.get("/perfil").status_code == 401


@pytest.mark.parametrize(
    "token_ruim",
    [
        "isso-nem-e-um-token",
        criar_token_de_teste(chave="chave-de-outra-pessoa-" + "y" * 32),
        criar_token_de_teste(exp=datetime.now(timezone.utc) - timedelta(minutes=1)),
        criar_token_de_teste(chave=None, algoritmo="none"),  # truque do "alg: none"
        jwt.encode({"sub": "1"}, CHAVE_SECRETA, algorithm="HS256"),  # sem validade
        criar_token_de_teste(sub="abc"),
    ],
    ids=["lixo", "outra-chave", "vencido", "alg-none", "sem-exp", "sub-invalido"],
)
def test_tokens_invalidos_sao_recusados(cliente, usuario, token_ruim):
    assert cliente.get("/perfil", headers=cabecalho(token_ruim)).status_code == 401


def test_token_adulterado_e_recusado(cliente, usuario, token):
    # Troca o final da assinatura: a API precisa perceber
    adulterado = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    assert cliente.get("/perfil", headers=cabecalho(adulterado)).status_code == 401


def test_token_de_usuario_que_nao_existe(cliente):
    token = criar_token_de_teste(sub="999")
    assert cliente.get("/perfil", headers=cabecalho(token)).status_code == 401
