from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field


class ModelReply(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(repr=False)
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)


class Model(Protocol):
    @property
    def identity(self) -> str: ...

    def complete(self, prompt: str) -> ModelReply: ...


class ModelError(RuntimeError):
    """Errors intentionally exclude provider response bodies and credentials."""
