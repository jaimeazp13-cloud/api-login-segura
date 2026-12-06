"""
config.py
---------
Configurações da API, lidas de variáveis de ambiente.

Por que não escrever a chave secreta direto no código?
Porque o código vai para o GitHub, e qualquer pessoa poderia ver a chave.
Com ela, alguém conseguiria criar tokens falsos e entrar na conta de
qualquer usuário.

Por isso a chave fica no arquivo .env, que está no .gitignore e NUNCA vai
para o GitHub. No repositório só vai o .env.example, um modelo sem o valor
de verdade.
"""

import os

from dotenv import load_dotenv

# Lê o arquivo .env (se existir) e coloca os valores nas variáveis de ambiente.
load_dotenv()

# Chave usada para assinar os tokens JWT. Precisa ser longa e aleatória.
CHAVE_SECRETA = os.getenv("CHAVE_SECRETA", "")

# Algoritmo de assinatura do token. HS256 = HMAC com SHA-256.
ALGORITMO_JWT = "HS256"

# Quanto tempo o token vale. Token curto = menos tempo de uso se ele vazar.
MINUTOS_EXPIRACAO_TOKEN = int(os.getenv("MINUTOS_EXPIRACAO_TOKEN", "30"))

# Se a chave estiver faltando ou for curta demais, a API nem liga.
# É melhor falhar logo do que rodar com uma chave fraca.
if len(CHAVE_SECRETA) < 32:
    raise RuntimeError(
        "CHAVE_SECRETA ausente ou curta demais (mínimo 32 caracteres). "
        "Copie o .env.example para .env e gere uma chave com:\n"
        '    python -c "import secrets; print(secrets.token_hex(32))"'
    )
