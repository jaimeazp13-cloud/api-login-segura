"""Testes da rota de status (Etapa 1) e do cadastro (Etapa 2)."""

import sqlite3

from app import database


def test_status_da_api(cliente):
    resposta = cliente.get("/")
    assert resposta.status_code == 200
    assert resposta.json()["status"] == "online"


def test_cadastro_com_sucesso(cliente):
    resposta = cliente.post(
        "/cadastro",
        json={"nome": "  Maria  ", "email": "Maria@Exemplo.com", "senha": "minhaSenha123"},
    )
    assert resposta.status_code == 201
    corpo = resposta.json()
    assert corpo["nome"] == "Maria"  # espaços sobrando foram tirados
    assert corpo["email"] == "maria@exemplo.com"  # e-mail em minúsculas
    # A resposta NUNCA pode ter a senha nem o hash
    assert "senha" not in corpo
    assert "senha_hash" not in corpo


def test_senha_salva_so_como_hash_bcrypt(cliente, usuario):
    with sqlite3.connect(database.CAMINHO_BANCO) as conexao:
        (senha_hash,) = conexao.execute("SELECT senha_hash FROM usuarios").fetchone()
    assert senha_hash != usuario["senha"]
    assert senha_hash.startswith("$2b$")  # formato do bcrypt


def test_email_repetido_da_409(cliente, usuario):
    resposta = cliente.post("/cadastro", json={**usuario, "email": "MARIA@exemplo.com"})
    assert resposta.status_code == 409


def test_senha_fraca_da_422_sem_devolver_a_senha(cliente):
    resposta = cliente.post(
        "/cadastro",
        json={"nome": "Maria", "email": "maria@exemplo.com", "senha": "soletras"},
    )
    assert resposta.status_code == 422
    # A senha digitada não pode aparecer na mensagem de erro
    assert "soletras" not in resposta.text


def test_email_invalido_da_422(cliente):
    resposta = cliente.post(
        "/cadastro", json={"nome": "Maria", "email": "nao-e-email", "senha": "minhaSenha123"}
    )
    assert resposta.status_code == 422


def test_tentativa_de_sql_injection_nao_funciona(cliente, usuario):
    # Se o SQL fosse montado juntando texto, isso poderia apagar a tabela.
    # Com parâmetros (?), é tratado só como um e-mail estranho.
    resposta = cliente.post(
        "/login", json={"email": "x@x.com'; DROP TABLE usuarios;--", "senha": "a1"}
    )
    assert resposta.status_code in (401, 422)
    # A tabela continua lá e o usuário também
    assert cliente.post(
        "/login", json={"email": usuario["email"], "senha": usuario["senha"]}
    ).status_code == 200
