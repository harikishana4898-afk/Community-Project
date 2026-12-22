"""Database models for NagarMitra Public Grievance Portal."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from app.database import Base

CIVIC_CATEGORIES = [
    "Roads & Potholes",
    "Garbage & Sanitation",
    "Water Supply",
    "Streetlights",
    "Drainage & Sewerage",
    "Electricity",
    "Public Safety & Parks",
    "Other",
]

CATEGORY_TO_DEPARTMENT = {
    "Roads & Potholes": "Public Works Department (PWD)",
    "Garbage & Sanitation": "Solid Waste & Sanitation Dept",
    "Water Supply": "Municipal Water Board",
    "Streetlights": "Municipal Electrical Wing",
    "Drainage & Sewerage": "Stormwater & Sewerage Dept",
    "Electricity": "State Electricity Distribution (DISCOM)",
    "Public Safety & Parks": "Civic Amenities & Parks Dept",
    "Other": "General Municipal Cell",
}

CATEGORY_SLA_DAYS = {
    "Water Supply": 2,
    "Electricity": 2,
    "Drainage & Sewerage": 3,
    "Garbage & Sanitation": 3,
    "Streetlights": 4,
    "Roads & Potholes": 7,
    "Public Safety & Parks": 5,
    "Other": 7,
}

VALID_STATUSES = [
    "submitted",
    "assigned",
    "in_progress",
    "resolved",
    "closed",
    "reopened",
    "rejected",
]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(180), unique=True, index=True, nullable=False)
    phone = Column(String(20), nullable=True)
    ward_number = Column(String(40), nullable=True)
    pin_code = Column(String(6), nullable=True)
    password_hash = Column(String(255), nullable=False)
    # Role is strictly server-controlled: "citizen", "officer", or "admin"
    role = Column(String(20), nullable=False, default="citizen", index=True)
    department = Column(String(120), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    grievances = relationship("Grievance", back_populates="citizen", foreign_keys="Grievance.citizen_id")
    comments = relationship("GrievanceComment", back_populates="author")


class Grievance(Base):
    __tablename__ = "grievances"

    id = Column(Integer, primary_key=True, index=True)
    ticket_code = Column(String(32), unique=True, index=True, nullable=False)
    citizen_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    assigned_officer_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)

    title = Column(String(160), nullable=False)
    description = Column(Text, nullable=False)
    category = Column(String(60), nullable=False, index=True)
    department = Column(String(120), nullable=False, index=True)
    ward = Column(String(80), nullable=False, index=True)
    pin_code = Column(String(6), nullable=False, index=True)
    landmark = Column(String(180), nullable=True)

    status = Column(String(24), nullable=False, default="submitted", index=True)
    priority = Column(Integer, nullable=False, default=3)  # 1 (Low) to 5 (Critical)
    is_public = Column(Boolean, nullable=False, default=True)
    upvote_count = Column(Integer, nullable=False, default=0)

    before_image_path = Column(String(255), nullable=True)
    after_image_path = Column(String(255), nullable=True)
    officer_remarks = Column(Text, nullable=True)
    ai_summary = Column(Text, nullable=True)

    sla_due_at = Column(DateTime(timezone=True), nullable=False)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    citizen = relationship("User", back_populates="grievances", foreign_keys=[citizen_id])
    assigned_officer = relationship("User", foreign_keys=[assigned_officer_id])
    comments = relationship("GrievanceComment", back_populates="grievance", cascade="all, delete-orphan")
    upvotes = relationship("GrievanceUpvote", back_populates="grievance", cascade="all, delete-orphan")

    @property
    def is_overdue(self) -> bool:
        if self.status in {"resolved", "closed", "rejected"}:
            return False
        due = self.sla_due_at
        if due.tzinfo is None:
            due = due.replace(tzinfo=timezone.utc)
        return utcnow() > due

    @staticmethod
    def compute_sla_due(category: str) -> datetime:
        days = CATEGORY_SLA_DAYS.get(category, 7)
        return utcnow() + timedelta(days=days)


class GrievanceComment(Base):
    __tablename__ = "grievance_comments"

    id = Column(Integer, primary_key=True, index=True)
    grievance_id = Column(Integer, ForeignKey("grievances.id"), nullable=False, index=True)
    author_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    body = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    grievance = relationship("Grievance", back_populates="comments")
    author = relationship("User", back_populates="comments")


class GrievanceUpvote(Base):
    """Security Guardrail #7: Atomic single-use upvote per (user, grievance)."""

    __tablename__ = "grievance_upvotes"
    __table_args__ = (UniqueConstraint("user_id", "grievance_id", name="uq_user_grievance_upvote"),)

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    grievance_id = Column(Integer, ForeignKey("grievances.id"), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    grievance = relationship("Grievance", back_populates="upvotes")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    actor_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    action = Column(String(80), nullable=False)
    target_type = Column(String(40), nullable=False)
    target_id = Column(String(64), nullable=False)
    details = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
