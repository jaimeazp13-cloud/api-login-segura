"""
conftest.py
-----------
Preparação que o pytest roda antes dos testes.

Cada teste recebe um banco de dados NOVO e vazio, em uma pasta temporária.
Assim os testes não mexem no banco de verdade (usuarios.db) e um teste não
atrapalha o outro.
"""

import os

# A chave precisa existir ANTES de importar a API (o config.py confere na
# hora que é importado). Esta é uma chave só para testes, não é segredo.
os.environ.setdefault("CHAVE_SECRETA", "chave-somente-para-testes-" + "x" * 32)

import pytest
from fastapi.testclient import TestClient

from app import database, limite
from app.main import app


@pytest.fixture
def cliente(tmp_path, monkeypatch):
    """Um "navegador de mentira" que faz pedidos para a API."""
    # Aponta o banco para um arquivo dentro da pasta temporária do teste
    monkeypatch.setattr(database, "CAMINHO_BANCO", str(tmp_path / "teste.db"))
    # Zera o limite de tentativas, que fica guardado na memória
    limite._falhas.clear()
    limite._bloqueados_ate.clear()
    # O "with" liga a API (e cria a tabela) e desliga no final
    with TestClient(app) as c:
        yield c


@pytest.fixture
def usuario(cliente):
    """Cadastra um usuário de exemplo e devolve os dados dele."""
    dados = {"nome": "Maria Silva", "email": "maria@exemplo.com", "senha": "minhaSenha123"}
    cliente.post("/cadastro", json=dados)
    return dados


@pytest.fixture
def token(cliente, usuario):
    """Faz o login do usuário de exemplo e devolve o token JWT."""
    resposta = cliente.post(
        "/login", json={"email": usuario["email"], "senha": usuario["senha"]}
    )
    return resposta.json()["access_token"]
