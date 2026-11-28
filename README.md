# 🔑 API de Login Segura

API em Python (FastAPI) de cadastro e login de usuários, construída aos poucos aplicando boas práticas de **segurança da informação**.

> 🚧 Projeto em desenvolvimento — construído em etapas.

## Etapas

- [x] **1. Estrutura inicial** e rota de status (`GET /`)
- [x] **2. Cadastro** de usuários com senha protegida por hash (bcrypt) e banco SQLite
- [ ] **3. Login** com token JWT
- [ ] **4. Rotas protegidas** e limite de tentativas de login (contra força bruta)
- [ ] **5. Testes automatizados** e documentação final

## Como rodar

Precisa do [Python 3.12+](https://www.python.org/downloads/).

```bash
git clone https://github.com/jaimeazp13-cloud/api-login-segura.git
cd api-login-segura
python -m venv .venv
.venv\Scripts\activate        # Windows (no Linux/Mac: source .venv/bin/activate)
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Depois abra:
- http://127.0.0.1:8000 — status da API
- http://127.0.0.1:8000/docs — documentação interativa gerada automaticamente

## Rotas

| Método | Rota | O que faz |
|---|---|---|
| `GET` | `/` | Mostra se a API está no ar |
| `POST` | `/cadastro` | Cadastra um usuário (`nome`, `email`, `senha`) |

Exemplo de cadastro:

```bash
curl -X POST http://127.0.0.1:8000/cadastro \
  -H "Content-Type: application/json" \
  -d '{"nome": "Maria Silva", "email": "maria@exemplo.com", "senha": "minhaSenha123"}'
```

Respostas: `201` cadastrado · `409` e-mail já cadastrado · `422` dados inválidos.

## Segurança aplicada

- **Senha nunca é salva em texto puro**: o banco guarda só o hash **bcrypt**, que usa *salt* aleatório e é lento de propósito contra força bruta.
- **Validação de entrada**: e-mail válido, nome sem espaços sobrando, senha com no mínimo 8 caracteres, letra e número (e até 72 bytes, o limite do bcrypt).
- **Proteção contra SQL Injection**: todas as consultas usam parâmetros (`?`), nunca texto do usuário colado no SQL.
- **A API não devolve a senha**: nem na resposta do cadastro, nem nas mensagens de erro.
- **E-mail único**: garantido pelo próprio banco (`UNIQUE`).

## Tecnologias

Python · FastAPI · Uvicorn · SQLite · bcrypt · Pydantic

## Autor

Feito por **Jaime Augusto Perez**, estudante de Sistemas de Informação.
[LinkedIn](https://www.linkedin.com/in/jaime-augusto-perez)
