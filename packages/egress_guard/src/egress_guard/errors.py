"""Fail-closed exception types for egress_guard (safe messages; zero internal leaks)."""

from __future__ import annotations


class EgressGuardError(Exception):
    """Base error for every egress_guard denial or fail-closed failure."""

    def __init__(
        self,
        error_code: str,
        message: str,
        *,
        http_status: int = 403,
        retryable: bool = False,
        retry_after_seconds: int | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.http_status = http_status
        self.retryable = retryable
        self.retry_after_seconds = retry_after_seconds


class InvalidUrlError(EgressGuardError):
    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(error_code, message, http_status=403, retryable=False)


class HeaderIntegrityError(EgressGuardError):
    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(error_code, message, http_status=403, retryable=False)


class BlockedAddressError(EgressGuardError):
    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(error_code, message, http_status=403, retryable=False)


class DnsResolutionError(EgressGuardError):
    def __init__(
        self,
        error_code: str,
        message: str,
        *,
        http_status: int = 503,
        retryable: bool = False,
    ) -> None:
        super().__init__(error_code, message, http_status=http_status, retryable=retryable)


class ScopeViolationError(EgressGuardError):
    def __init__(self, message: str = "Target is outside the authorized project scope.") -> None:
        super().__init__("SCOPE_VIOLATION", message, http_status=403, retryable=False)


class AuthorizationError(EgressGuardError):
    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(error_code, message, http_status=403, retryable=False)


class KillSwitchActiveError(EgressGuardError):
    def __init__(self, message: str = "Outbound egress is halted by Stop-All.") -> None:
        super().__init__("KILL_SWITCH_ACTIVE", message, http_status=503, retryable=False)


class BudgetExceededError(EgressGuardError):
    def __init__(
        self,
        message: str = "Request budget or concurrency limit exceeded.",
        *,
        retry_after_seconds: int = 1,
    ) -> None:
        super().__init__(
            "BUDGET_EXCEEDED",
            message,
            http_status=429,
            retryable=True,
            retry_after_seconds=retry_after_seconds,
        )


class StateUnavailableError(EgressGuardError):
    def __init__(self, message: str = "Required policy state is unavailable; request blocked fail-closed.") -> None:
        super().__init__("STATE_UNAVAILABLE", message, http_status=503, retryable=True)
