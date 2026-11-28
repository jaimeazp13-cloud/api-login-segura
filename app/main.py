"""
main.py
-------
Ponto de entrada da API.

O que é uma API? É um programa que fica "escutando" pedidos pela rede
(requisições HTTP) e devolve respostas, normalmente em JSON. Quem faz os
pedidos pode ser um site, um app de celular ou outro sistema.

Rotas até agora:
    GET  /          -> diz se a API está no ar (Etapa 1)
    POST /cadastro  -> cadastra um usuário novo (Etapa 2)

Para rodar (na pasta do projeto, com o ambiente virtual ativado):
    uvicorn app.main:app --reload
Depois abra no navegador:
    http://127.0.0.1:8000        -> resposta da rota "/"
    http://127.0.0.1:8000/docs   -> documentação automática (Swagger),
                                    onde dá para testar o cadastro
"""

import sqlite3
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.database import conectar, criar_tabelas
from app.schemas import UsuarioCadastro, UsuarioResposta
from app.seguranca import gerar_hash_senha


@asynccontextmanager
async def ciclo_de_vida(app: FastAPI):
    """Roda uma vez quando a API liga: garante que a tabela existe."""
    criar_tabelas()
    yield


# Cria a aplicação. O título e a descrição aparecem na página /docs.
app = FastAPI(
    title="API de Login Segura",
    description="API de cadastro e login com boas práticas de segurança.",
    version="0.2.0",
    lifespan=ciclo_de_vida,
)


@app.exception_handler(RequestValidationError)
async def erro_de_validacao(request: Request, erro: RequestValidationError):
    """
    Personaliza a resposta quando os dados enviados são inválidos (422).

    Por padrão, o FastAPI devolve junto o valor que foi enviado (campo
    "input"). Isso faria a API devolver a SENHA digitada na mensagem de
    erro, e ela poderia acabar em logs ou na tela de alguém.
    Aqui devolvemos só o nome do campo e o motivo do erro.
    """
    erros = [
        {
            # loc vem como ("body", "senha"): pegamos só o nome do campo
            "campo": ".".join(str(parte) for parte in e["loc"][1:]),
            "mensagem": e["msg"].removeprefix("Value error, "),
        }
        for e in erro.errors()
    ]
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={"detail": erros},
    )


# @app.get("/") diz ao FastAPI: quando chegar uma requisição GET no
# caminho "/", execute esta função e devolva o que ela retornar.
# O dicionário Python é convertido automaticamente para JSON.
@app.get("/")
def status_api():
    """Verifica se a API está funcionando."""
    return {"status": "online", "versao": app.version}


@app.post(
    "/cadastro",
    response_model=UsuarioResposta,
    status_code=status.HTTP_201_CREATED,
)
def cadastrar(dados: UsuarioCadastro):
    """
    Cadastra um usuário novo.

    1. O FastAPI já validou os dados com o UsuarioCadastro (schemas.py).
       Se algo estiver errado, ele responde 422 antes de chegar aqui.
    2. Geramos o hash da senha. A senha em si nunca vai para o banco.
    3. Salvamos no banco. Se o e-mail já existir, respondemos 409.
    4. Devolvemos os dados do usuário, sem a senha (201 = criado).
    """
    senha_hash = gerar_hash_senha(dados.senha)

    try:
        with conectar() as conexao:
            # Os "?" são parâmetros: o sqlite3 coloca os valores de forma
            # segura. NUNCA monte SQL juntando texto do usuário (f-string),
            # isso abre brecha para SQL Injection.
            cursor = conexao.execute(
                "INSERT INTO usuarios (nome, email, senha_hash) VALUES (?, ?, ?)",
                (dados.nome, dados.email, senha_hash),
            )
            novo_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        # A coluna email é UNIQUE, então o banco recusa e-mail repetido.
        # Observação de segurança: avisar que o e-mail já existe permite
        # descobrir quem tem conta (enumeração de usuários). Aqui aceitamos
        # isso para deixar a API simples de usar; sistemas mais sensíveis
        # costumam responder sempre a mesma mensagem.
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Este e-mail já está cadastrado.",
        )

    return UsuarioResposta(id=novo_id, nome=dados.nome, email=dados.email)
