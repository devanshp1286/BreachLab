"""ORM model registry for Alembic and SQLAlchemy."""

from app.models.audit import AuditChainHead, AuditCheckpoint, AuditEvent
from app.models.authorizations import Authorization, AuthorizationEvidence
from app.models.governance import BudgetConfig, KillSwitchState
from app.models.keys import EncryptionKey
from app.models.projects import Project, ProjectMember
from app.models.proxy import (
    InterceptItem,
    InterceptSettings,
    MatchReplaceRule,
    ProjectCA,
    ProjectStorageUsage,
    ProxyHistory,
    ProxyWsMessage,
)
from app.models.scope import LabTarget, PassthroughRule, ScopeRule
from app.models.users import (
    MFAResetRequest,
    ProxyCredential,
    RecoveryCode,
    SessionRecord,
    User,
    UserMFA,
)

__all__ = [
    "AuditChainHead",
    "AuditCheckpoint",
    "AuditEvent",
    "Authorization",
    "AuthorizationEvidence",
    "BudgetConfig",
    "EncryptionKey",
    "InterceptItem",
    "InterceptSettings",
    "KillSwitchState",
    "LabTarget",
    "MFAResetRequest",
    "MatchReplaceRule",
    "PassthroughRule",
    "Project",
    "ProjectCA",
    "ProjectMember",
    "ProjectStorageUsage",
    "ProxyCredential",
    "ProxyHistory",
    "ProxyWsMessage",
    "RecoveryCode",
    "ScopeRule",
    "SessionRecord",
    "User",
    "UserMFA",
]
