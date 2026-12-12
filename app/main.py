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
    POST /login     -> confere e-mail e senha e devolve um token JWT (Etapa 3)
    GET  /perfil    -> rota protegida: só funciona com um token válido (Etapa 4)

Antes de rodar, crie o arquivo .env (copie o .env.example) com a sua
CHAVE_SECRETA. Sem ela a API não liga (ver config.py).

Para rodar (na pasta do projeto, com o ambiente virtual ativado):
    uvicorn app.main:app --reload
Depois abra no navegador:
    http://127.0.0.1:8000        -> resposta da rota "/"
    http://127.0.0.1:8000/docs   -> documentação automática (Swagger),
                                    onde dá para testar o cadastro
"""

import sqlite3
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.config import MINUTOS_EXPIRACAO_TOKEN
from app.database import conectar, criar_tabelas
from app.limite import limpar_falhas, registrar_falha, segundos_de_bloqueio
from app.schemas import (
    LoginDados,
    PerfilResposta,
    TokenResposta,
    UsuarioCadastro,
    UsuarioResposta,
)
from app.seguranca import (
    HASH_FALSO,
    criar_token,
    gerar_hash_senha,
    ler_token,
    verificar_senha,
)


@asynccontextmanager
async def ciclo_de_vida(app: FastAPI):
    """Roda uma vez quando a API liga: garante que a tabela existe."""
    criar_tabelas()
    yield


# Cria a aplicação. O título e a descrição aparecem na página /docs.
app = FastAPI(
    title="API de Login Segura",
    description="API de cadastro e login com boas práticas de segurança.",
    version="0.4.0",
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


@app.post("/login", response_model=TokenResposta)
def login(dados: LoginDados):
    """
    Faz o login: confere e-mail e senha e devolve um token JWT.

    Depois do login, o cliente guarda o token e manda ele nos próximos
    pedidos (no cabeçalho Authorization: Bearer <token>), em vez de mandar
    a senha toda vez (ver a rota /perfil).

    Proteção contra força bruta (Etapa 4): depois de 5 erros seguidos no
    mesmo e-mail, ele fica bloqueado por 15 minutos (ver limite.py).
    """
    espera = segundos_de_bloqueio(dados.email)
    if espera > 0:
        # 429 = Too Many Requests. O cabeçalho Retry-After diz em quantos
        # segundos o cliente pode tentar de novo.
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Muitas tentativas de login. Tente de novo mais tarde.",
            headers={"Retry-After": str(espera)},
        )

    with conectar() as conexao:
        usuario = conexao.execute(
            "SELECT id, senha_hash FROM usuarios WHERE email = ?",
            (dados.email,),
        ).fetchone()

    # Se o e-mail não existe, conferimos a senha contra um hash falso mesmo
    # assim. Motivo: o bcrypt é lento. Se a API respondesse na hora quando o
    # e-mail não existe e demorasse quando existe, um atacante descobriria
    # quais e-mails têm conta só medindo o tempo de resposta.
    senha_hash = usuario["senha_hash"] if usuario else HASH_FALSO
    senha_correta = verificar_senha(dados.senha, senha_hash)

    if usuario is None or not senha_correta:
        # Conta a falha mesmo quando o e-mail não existe. Se não contasse,
        # o bloqueio só aconteceria em e-mails cadastrados, e isso revelaria
        # quem tem conta.
        registrar_falha(dados.email)
        # A mesma mensagem para "e-mail não existe" e "senha errada":
        # assim a resposta não revela qual dos dois estava errado.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="E-mail ou senha incorretos.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    limpar_falhas(dados.email)
    return TokenResposta(
        access_token=criar_token(usuario["id"]),
        expira_em_minutos=MINUTOS_EXPIRACAO_TOKEN,
    )


# HTTPBearer lê o cabeçalho "Authorization: Bearer <token>" do pedido.
# auto_error=False: se o cabeçalho faltar, nós mesmos respondemos o 401,
# com a mesma mensagem de um token inválido.
esquema_bearer = HTTPBearer(auto_error=False)


def usuario_logado(
    credenciais: HTTPAuthorizationCredentials | None = Depends(esquema_bearer),
) -> int:
    """
    "Porteiro" das rotas protegidas: devolve o id do usuário dono do token.

    É usado com Depends(): o FastAPI roda esta função ANTES da rota. Se o
    token faltar, for inválido ou estiver vencido, o pedido para aqui com
    401 e a rota nem é executada.
    """
    id_usuario = ler_token(credenciais.credentials) if credenciais else None
    if id_usuario is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token ausente, inválido ou vencido.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return id_usuario


@app.get("/perfil", response_model=PerfilResposta)
def perfil(id_usuario: int = Depends(usuario_logado)):
    """
    Rota protegida: devolve os dados de quem está logado.

    Repare que o id vem do TOKEN, e não de algo que o cliente escolhe
    (como /perfil/5). Assim ninguém consegue ver o perfil de outra pessoa
    só trocando o número na URL (falha conhecida como IDOR).
    """
    with conectar() as conexao:
        usuario = conexao.execute(
            "SELECT id, nome, email, criado_em FROM usuarios WHERE id = ?",
            (id_usuario,),
        ).fetchone()

    if usuario is None:
        # O token é válido, mas a conta não existe mais (foi apagada).
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token ausente, inválido ou vencido.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return PerfilResposta(**dict(usuario))
