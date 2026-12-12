"""
seguranca.py
------------
Funções de segurança: hash de senha (Etapa 2), criação de token JWT
(Etapa 3) e conferência do token (Etapa 4).

Por que não guardar a senha direto no banco?
Se alguém roubar o banco (vazamento de dados), teria a senha de todo mundo,
e muita gente usa a mesma senha em vários sites.

Por isso guardamos só o HASH da senha:
- Hash é uma "impressão digital" da senha, de mão única: a partir da senha
  dá para gerar o hash, mas a partir do hash não dá para voltar à senha.
- Usamos o bcrypt, que foi feito para senhas:
  1. É lento de propósito, o que atrapalha ataques de força bruta
     (testar milhões de senhas por segundo).
  2. Usa um "salt": um valor aleatório misturado à senha. Assim, duas
     pessoas com a mesma senha ficam com hashes diferentes, e tabelas
     prontas de hashes (rainbow tables) não funcionam.

Exemplo de hash bcrypt (o salt já fica guardado dentro dele):
    $2b$12$Wq3n...  ->  "2b" = versão, "12" = custo (quanto mais, mais lento)
"""

from datetime import datetime, timedelta, timezone

import bcrypt
import jwt

from app.config import ALGORITMO_JWT, CHAVE_SECRETA, MINUTOS_EXPIRACAO_TOKEN


def gerar_hash_senha(senha: str) -> str:
    """Recebe a senha digitada e devolve o hash para guardar no banco."""
    # O bcrypt trabalha com bytes, por isso o encode/decode.
    # gensalt() cria um salt aleatório novo a cada chamada.
    senha_bytes = senha.encode("utf-8")
    hash_bytes = bcrypt.hashpw(senha_bytes, bcrypt.gensalt())
    return hash_bytes.decode("utf-8")


def verificar_senha(senha: str, senha_hash: str) -> bool:
    """
    Confere se a senha digitada no login bate com o hash salvo no banco.

    Não dá para "desfazer" o hash. O que o bcrypt faz é pegar o salt que
    está guardado dentro do hash, gerar o hash da senha digitada com esse
    mesmo salt e comparar os dois. A comparação é feita em tempo constante,
    para não dar pistas pelo tempo de resposta.
    """
    return bcrypt.checkpw(senha.encode("utf-8"), senha_hash.encode("utf-8"))


# Hash de uma senha qualquer, usado quando o e-mail do login não existe
# (ver o comentário na rota /login, em main.py).
HASH_FALSO = gerar_hash_senha("senha-que-ninguem-usa-123")


def criar_token(id_usuario: int) -> str:
    """
    Cria um token JWT para o usuário que acabou de fazer login.

    O que é um JWT (JSON Web Token)?
    É um texto em 3 partes separadas por ponto: cabeçalho.dados.assinatura
    - Os dados (o "payload") NÃO são criptografados, só codificados em
      base64. Qualquer um consegue ler, então nunca coloque senha ali.
    - A assinatura é feita com a CHAVE_SECRETA. Se alguém mudar um único
      caractere dos dados, a assinatura deixa de bater e o token é recusado.

    Campos que colocamos no token:
    - sub (subject): de quem é o token (o id do usuário)
    - iat (issued at): quando foi criado
    - exp (expiration): até quando vale
    """
    agora = datetime.now(timezone.utc)
    dados = {
        "sub": str(id_usuario),  # o padrão JWT pede que o "sub" seja texto
        "iat": agora,
        "exp": agora + timedelta(minutes=MINUTOS_EXPIRACAO_TOKEN),
    }
    return jwt.encode(dados, CHAVE_SECRETA, algorithm=ALGORITMO_JWT)


def ler_token(token: str) -> int | None:
    """
    Confere um token JWT e devolve o id do usuário dono dele.

    Devolve None se o token for inválido por QUALQUER motivo:
    - assinatura não bate (alguém mexeu no token ou usou outra chave)
    - token vencido (passou do "exp")
    - texto que nem é um JWT
    - faltando os campos obrigatórios

    Detalhe importante: passamos algorithms=[ALGORITMO_JWT]. Sem isso,
    um atacante poderia mandar um token com "alg": "none" (sem assinatura)
    e algumas bibliotecas aceitariam. Aqui só aceitamos o algoritmo que
    nós mesmos usamos.
    """
    try:
        dados = jwt.decode(
            token,
            CHAVE_SECRETA,
            algorithms=[ALGORITMO_JWT],
            options={"require": ["exp", "iat", "sub"]},
        )
        return int(dados["sub"])
    except (jwt.InvalidTokenError, ValueError):
        # InvalidTokenError cobre assinatura errada, token vencido etc.
        # ValueError cobre um "sub" que não é número.
        return None
