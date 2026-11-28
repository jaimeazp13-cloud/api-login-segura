"""
database.py
-----------
Tudo que conversa com o banco de dados fica aqui.

Usamos o SQLite: um banco de dados que é só um arquivo no computador
(usuarios.db). Ele já vem com o Python (módulo sqlite3), então não precisa
instalar nenhum servidor de banco.

Escrevemos o SQL "na mão" (sem ORM) de propósito, para ficar claro o que
acontece no banco.
"""

import os
import sqlite3
from contextlib import contextmanager

# Caminho do arquivo do banco. Dá para trocar pela variável de ambiente
# DB_PATH (útil nos testes, para não mexer no banco de verdade).
CAMINHO_BANCO = os.getenv("DB_PATH", "usuarios.db")


@contextmanager
def conectar():
    """
    Abre uma conexão com o banco e garante que ela será fechada.

    Uso:
        with conectar() as conexao:
            conexao.execute(...)

    Se tudo der certo, as alterações são salvas (commit).
    Se der erro no meio, nada é salvo (rollback), e o banco não fica
    com dados pela metade.
    """
    conexao = sqlite3.connect(CAMINHO_BANCO)
    # Permite acessar as colunas pelo nome: linha["email"] em vez de linha[2]
    conexao.row_factory = sqlite3.Row
    try:
        yield conexao
        conexao.commit()
    except Exception:
        conexao.rollback()
        raise
    finally:
        conexao.close()


def criar_tabelas():
    """
    Cria a tabela de usuários, se ela ainda não existir.

    Colunas:
    - id: número único de cada usuário, gerado pelo banco
    - nome: nome da pessoa
    - email: UNIQUE impede dois cadastros com o mesmo e-mail
    - senha_hash: NUNCA guardamos a senha em si, só o hash dela (ver seguranca.py)
    - criado_em: data e hora do cadastro, preenchida pelo próprio banco
    """
    with conectar() as conexao:
        conexao.execute(
            """
            CREATE TABLE IF NOT EXISTS usuarios (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                nome        TEXT    NOT NULL,
                email       TEXT    NOT NULL UNIQUE,
                senha_hash  TEXT    NOT NULL,
                criado_em   TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
