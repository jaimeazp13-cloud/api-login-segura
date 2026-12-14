"""Testes do login com JWT (Etapa 3) e do limite de tentativas (Etapa 4)."""

import jwt

from app.config import CHAVE_SECRETA


def test_login_com_sucesso_devolve_token(cliente, usuario):
    resposta = cliente.post(
        "/login", json={"email": usuario["email"], "senha": usuario["senha"]}
    )
    assert resposta.status_code == 200
    corpo = resposta.json()
    assert corpo["token_type"] == "bearer"
    dados = jwt.decode(corpo["access_token"], CHAVE_SECRETA, algorithms=["HS256"])
    assert dados["sub"] == "1"


def test_senha_errada_e_email_inexistente_tem_a_mesma_resposta(cliente, usuario):
    senha_errada = cliente.post(
        "/login", json={"email": usuario["email"], "senha": "senhaErrada1"}
    )
    email_inexistente = cliente.post(
        "/login", json={"email": "ninguem@exemplo.com", "senha": "senhaErrada1"}
    )
    assert senha_errada.status_code == email_inexistente.status_code == 401
    # Mesma mensagem: não dá para descobrir quem tem conta
    assert senha_errada.json() == email_inexistente.json()


def test_bloqueia_depois_de_5_erros(cliente, usuario):
    for _ in range(5):
        cliente.post("/login", json={"email": usuario["email"], "senha": "errada123"})

    # Mesmo com a senha CERTA, durante o bloqueio a resposta é 429
    resposta = cliente.post(
        "/login", json={"email": usuario["email"], "senha": usuario["senha"]}
    )
    assert resposta.status_code == 429
    assert int(resposta.headers["Retry-After"]) > 0


def test_bloqueio_vale_so_para_aquele_email(cliente, usuario):
    for _ in range(5):
        cliente.post("/login", json={"email": usuario["email"], "senha": "errada123"})
    cliente.post(
        "/cadastro", json={"nome": "João", "email": "joao@exemplo.com", "senha": "outraSenha1"}
    )
    resposta = cliente.post(
        "/login", json={"email": "joao@exemplo.com", "senha": "outraSenha1"}
    )
    assert resposta.status_code == 200


def test_login_certo_zera_o_contador(cliente, usuario):
    for _ in range(4):
        cliente.post("/login", json={"email": usuario["email"], "senha": "errada123"})
    cliente.post("/login", json={"email": usuario["email"], "senha": usuario["senha"]})
    # Depois do acerto, mais 4 erros ainda não bloqueiam
    for _ in range(4):
        resposta = cliente.post(
            "/login", json={"email": usuario["email"], "senha": "errada123"}
        )
        assert resposta.status_code == 401
