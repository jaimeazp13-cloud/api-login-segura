"""
seguranca.py
------------
Funções de segurança para senhas.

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

import bcrypt


def gerar_hash_senha(senha: str) -> str:
    """Recebe a senha digitada e devolve o hash para guardar no banco."""
    # O bcrypt trabalha com bytes, por isso o encode/decode.
    # gensalt() cria um salt aleatório novo a cada chamada.
    senha_bytes = senha.encode("utf-8")
    hash_bytes = bcrypt.hashpw(senha_bytes, bcrypt.gensalt())
    return hash_bytes.decode("utf-8")
