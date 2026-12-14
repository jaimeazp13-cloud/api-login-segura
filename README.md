# 🔑 API de Login Segura

[![Testes](https://github.com/jaimeazp13-cloud/api-login-segura/actions/workflows/testes.yml/badge.svg)](https://github.com/jaimeazp13-cloud/api-login-segura/actions/workflows/testes.yml)

API em Python (FastAPI) de cadastro e login de usuários, construída aos poucos aplicando boas práticas de **segurança da informação**.

> ✅ Projeto concluído, construído em 5 etapas (cada uma é um commit).

## Etapas

- [x] **1. Estrutura inicial** e rota de status (`GET /`)
- [x] **2. Cadastro** de usuários com senha protegida por hash (bcrypt) e banco SQLite
- [x] **3. Login** com token JWT (chave secreta no `.env`)
- [x] **4. Rotas protegidas** e limite de tentativas de login (contra força bruta)
- [x] **5. Testes automatizados** (pytest + GitHub Actions) e documentação final

## Como rodar

Precisa do [Python 3.12+](https://www.python.org/downloads/).

```bash
git clone https://github.com/jaimeazp13-cloud/api-login-segura.git
cd api-login-segura
python -m venv .venv
.venv\Scripts\activate        # Windows (no Linux/Mac: source .venv/bin/activate)
pip install -r requirements.txt
copy .env.example .env        # Windows (no Linux/Mac: cp .env.example .env)
uvicorn app.main:app --reload
```

Antes de rodar, troque o valor de `CHAVE_SECRETA` no `.env` por uma chave gerada com:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Depois abra:
- http://127.0.0.1:8000 — status da API
- http://127.0.0.1:8000/docs — documentação interativa gerada automaticamente

## Testes

São 22 testes automatizados com **pytest**, cobrindo cadastro, login, bloqueio por força bruta e a rota protegida, incluindo ataques como token adulterado, token vencido, truque do `"alg": "none"` e tentativa de SQL Injection.

```bash
pip install -r requirements-dev.txt
pytest -v
```

Cada teste usa um banco de dados novo e temporário, então não mexe no seu `usuarios.db`. Os testes também rodam sozinhos no GitHub (**GitHub Actions**) a cada envio de código.

## Estrutura

```
app/
├── main.py        # rotas da API
├── config.py      # lê a chave secreta do .env
├── database.py    # conexão com o SQLite e criação da tabela
├── schemas.py     # formatos e validação dos dados (Pydantic)
├── seguranca.py   # hash bcrypt e token JWT
└── limite.py      # limite de tentativas de login
tests/             # testes automatizados (pytest)
```

## Rotas

| Método | Rota | O que faz |
|---|---|---|
| `GET` | `/` | Mostra se a API está no ar |
| `POST` | `/cadastro` | Cadastra um usuário (`nome`, `email`, `senha`) |
| `POST` | `/login` | Confere `email` e `senha` e devolve um token JWT |
| `GET` | `/perfil` | 🔒 Rota protegida: devolve os dados de quem está logado |

Exemplo de cadastro:

```bash
curl -X POST http://127.0.0.1:8000/cadastro \
  -H "Content-Type: application/json" \
  -d '{"nome": "Maria Silva", "email": "maria@exemplo.com", "senha": "minhaSenha123"}'
```

Respostas: `201` cadastrado · `409` e-mail já cadastrado · `422` dados inválidos.

Exemplo de login:

```bash
curl -X POST http://127.0.0.1:8000/login   -H "Content-Type: application/json"   -d '{"email": "maria@exemplo.com", "senha": "minhaSenha123"}'
```

Resposta (`200`):

```json
{"access_token": "eyJhbGciOi...", "token_type": "bearer", "expira_em_minutos": 30}
```

Se o e-mail ou a senha estiverem errados: `401` com a mensagem `E-mail ou senha incorretos.`
Depois de 5 erros no mesmo e-mail: `429` por 15 minutos.

Exemplo de rota protegida (mande o token do login no cabeçalho `Authorization`):

```bash
curl http://127.0.0.1:8000/perfil   -H "Authorization: Bearer eyJhbGciOi..."
```

Respostas: `200` com `id`, `nome`, `email` e `criado_em` · `401` token ausente, inválido ou vencido.

> Na página `/docs` dá para testar: faça o login, copie o `access_token`, clique em **Authorize** e cole o token.

## Segurança aplicada

- **Senha nunca é salva em texto puro**: o banco guarda só o hash **bcrypt**, que usa *salt* aleatório e é lento de propósito contra força bruta.
- **Validação de entrada**: e-mail válido, nome sem espaços sobrando, senha com no mínimo 8 caracteres, letra e número (e até 72 bytes, o limite do bcrypt).
- **Proteção contra SQL Injection**: todas as consultas usam parâmetros (`?`), nunca texto do usuário colado no SQL.
- **A API não devolve a senha**: nem na resposta do cadastro, nem nas mensagens de erro.
- **E-mail único**: garantido pelo próprio banco (`UNIQUE`).
- **Token JWT com validade curta** (30 min por padrão), assinado com HS256.
- **Chave secreta fora do código**: fica no `.env`, que não vai para o GitHub. A API se recusa a ligar sem uma chave de pelo menos 32 caracteres.
- **Rota protegida por token**: `/perfil` só responde com um token válido. O token é conferido com o algoritmo fixo (HS256), o que bloqueia o truque do `"alg": "none"`, e precisa ter `exp`, `iat` e `sub`.
- **Sem IDOR**: o usuário vem do token, não da URL. Não dá para ver o perfil de outra pessoa trocando um número.
- **Limite de tentativas de login (contra força bruta)**: 5 erros em 15 minutos bloqueiam aquele e-mail por 15 minutos (`429` com `Retry-After`). Conta também os e-mails que não existem, para não revelar quem tem conta.
- **Login sem dar pistas**: a mesma mensagem para e-mail inexistente e senha errada, e o tempo de resposta é parecido nos dois casos (a senha é conferida contra um hash falso quando o e-mail não existe). Assim não dá para descobrir quem tem conta.

## Tecnologias

Python · FastAPI · Uvicorn · SQLite · bcrypt · Pydantic · JWT (PyJWT) · pytest · GitHub Actions

## Autor

Feito por **Jaime Augusto Perez**, estudante de Sistemas de Informação.
[LinkedIn](https://www.linkedin.com/in/jaime-augusto-perez)
