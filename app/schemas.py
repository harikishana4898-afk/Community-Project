"""Pydantic schemas with strict validation & numeric bounds (Security Guardrail #5)."""

from __future__ import annotations

import re
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.database import CIVIC_CATEGORIES, VALID_STATUSES


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    full_name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., min_length=5, max_length=180)
    password: str = Field(..., min_length=8, max_length=128)
    phone: Optional[str] = Field(default=None, max_length=15)
    ward_number: Optional[str] = Field(default=None, max_length=40)
    pin_code: Optional[str] = Field(default=None, pattern=r"^[1-9][0-9]{5}$")

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        email = value.strip().lower()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            raise ValueError("Please enter a valid email address.")
        return email


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=180)
    password: str = Field(..., min_length=1, max_length=128)


class GrievanceCreateRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    title: str = Field(..., min_length=5, max_length=160)
    description: str = Field(..., min_length=10, max_length=2500)
    category: str = Field(..., min_length=2, max_length=60)
    ward: str = Field(..., min_length=2, max_length=80)
    pin_code: str = Field(..., pattern=r"^[1-9][0-9]{5}$")
    landmark: Optional[str] = Field(default=None, max_length=180)
    priority: int = Field(default=3, ge=1, le=5)
    is_public: bool = True

    @field_validator("category")
    @classmethod
    def validate_category(cls, value: str) -> str:
        if value not in CIVIC_CATEGORIES:
            raise ValueError(f"Category must be one of: {', '.join(CIVIC_CATEGORIES)}")
        return value


class OfficerUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    status: str
    priority: Optional[int] = Field(default=None, ge=1, le=5)
    officer_remarks: Optional[str] = Field(default=None, max_length=1500)

    @field_validator("status")
    @classmethod
    def validate_status(cls, value: str) -> str:
        if value not in VALID_STATUSES:
            raise ValueError(f"Status must be one of: {', '.join(VALID_STATUSES)}")
        return value


class CommentCreateRequest(BaseModel):
    body: str = Field(..., min_length=2, max_length=1000)


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=2, max_length=500)


class ChatbotStructuredResponse(BaseModel):
    is_on_topic: bool
    reply: str = Field(..., min_length=1, max_length=1200)
    suggested_category: Optional[
        Literal[
            "Roads & Potholes",
            "Garbage & Sanitation",
            "Water Supply",
            "Streetlights",
            "Drainage & Sewerage",
            "Electricity",
            "Public Safety & Parks",
            "Other",
        ]
    ] = None
    suggested_action: Literal[
        "file_grievance",
        "track_ticket",
        "view_ward_issues",
        "officer_help",
        "none",
    ] = "none"


class AITriageResponse(BaseModel):
    suggested_category: Literal[
        "Roads & Potholes",
        "Garbage & Sanitation",
        "Water Supply",
        "Streetlights",
        "Drainage & Sewerage",
        "Electricity",
        "Public Safety & Parks",
        "Other",
    ]
    suggested_priority: int = Field(..., ge=1, le=5)
    short_summary: str = Field(..., min_length=5, max_length=240)
