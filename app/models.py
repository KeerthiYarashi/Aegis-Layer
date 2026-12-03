from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    org_id: str = Field(min_length=1, max_length=64)
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class AskRequest(BaseModel):
    question: str = Field(min_length=1, max_length=4000)


class AgentRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    conversation_id: str = Field(default="default", min_length=1, max_length=128)


class DocumentIn(BaseModel):
    title: str = Field(min_length=1, max_length=256)
    topic: str = Field(min_length=1, max_length=128)
    body: str = Field(min_length=1, max_length=20000)


class AskResponse(BaseModel):
    answer: str
    sources: list[dict[str, Any]]
    cached: bool
    request_id: str


class AgentResponse(BaseModel):
    answer: str
    conversation_id: str
    request_id: str
