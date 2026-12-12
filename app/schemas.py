"""
schemas.py
----------
Os "formatos" dos dados que entram e saem da API.

Usamos o Pydantic (já vem com o FastAPI). Ele confere os dados
automaticamente: se o JSON enviado não seguir as regras abaixo, a API
recusa o pedido com o erro 422 e explica o que está errado.
Validar tudo o que chega do usuário é uma regra básica de segurança.
"""

from pydantic import BaseModel, EmailStr, Field, field_validator


class UsuarioCadastro(BaseModel):
    """Dados que o cliente manda para se cadastrar."""

    nome: str = Field(min_length=2, max_length=100, examples=["Maria Silva"])
    email: EmailStr = Field(examples=["maria@exemplo.com"])
    senha: str = Field(min_length=8, max_length=72, examples=["minhaSenha123"])

    @field_validator("nome")
    @classmethod
    def limpar_nome(cls, nome: str) -> str:
        """Tira espaços sobrando no começo e no fim do nome."""
        nome = nome.strip()
        if len(nome) < 2:
            raise ValueError("O nome precisa ter pelo menos 2 letras.")
        return nome

    @field_validator("email")
    @classmethod
    def email_minusculo(cls, email: str) -> str:
        """Guarda o e-mail em minúsculas: Maria@X.com e maria@x.com são o mesmo."""
        return email.lower()

    @field_validator("senha")
    @classmethod
    def validar_senha(cls, senha: str) -> str:
        """
        Regras mínimas de senha:
        - pelo menos 8 caracteres (conferido pelo min_length acima)
        - pelo menos uma letra e um número
        - no máximo 72 bytes, que é o limite do bcrypt
          (acentos e emojis ocupam mais de 1 byte cada)
        """
        if not any(c.isalpha() for c in senha) or not any(c.isdigit() for c in senha):
            raise ValueError("A senha precisa ter pelo menos uma letra e um número.")
        if len(senha.encode("utf-8")) > 72:
            raise ValueError("A senha é longa demais (máximo de 72 bytes).")
        return senha


class UsuarioResposta(BaseModel):
    """
    O que a API devolve sobre um usuário.

    Repare que NÃO tem senha nem hash aqui: a API nunca devolve
    a senha, nem mesmo o hash dela.
    """

    id: int
    nome: str
    email: EmailStr


class PerfilResposta(UsuarioResposta):
    """O que a rota protegida /perfil devolve: os dados do usuário + data do cadastro."""

    criado_em: str


class LoginDados(BaseModel):
    """
    Dados que o cliente manda para fazer login.

    Aqui não repetimos as regras de senha do cadastro (letra, número...).
    No login só importa se a senha bate com a salva. Os limites de tamanho
    servem para ninguém mandar um texto gigante só para travar a API.
    """

    email: EmailStr = Field(examples=["maria@exemplo.com"])
    senha: str = Field(min_length=1, max_length=72, examples=["minhaSenha123"])

    @field_validator("email")
    @classmethod
    def email_minusculo(cls, email: str) -> str:
        """Mesmo tratamento do cadastro, para achar o usuário no banco."""
        return email.lower()


class TokenResposta(BaseModel):
    """O que a API devolve quando o login dá certo."""

    access_token: str
    token_type: str = "bearer"
    expira_em_minutos: int
