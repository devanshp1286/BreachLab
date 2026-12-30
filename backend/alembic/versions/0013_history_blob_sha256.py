"""0013: Add nullable SHA-256 columns for encrypted history and WS blob AAD verification."""

from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE public.proxy_history
            ADD COLUMN request_sha256 CHAR(64) NULL,
            ADD COLUMN response_sha256 CHAR(64) NULL,
            ADD CONSTRAINT ck_proxy_history_req_sha256
                CHECK (request_sha256 IS NULL OR request_sha256 ~ '^[0-9a-f]{64}$'),
            ADD CONSTRAINT ck_proxy_history_resp_sha256
                CHECK (response_sha256 IS NULL OR response_sha256 ~ '^[0-9a-f]{64}$');

        ALTER TABLE public.proxy_ws_messages
            ADD COLUMN payload_sha256 CHAR(64) NULL,
            ADD CONSTRAINT ck_proxy_ws_payload_sha256
                CHECK (payload_sha256 IS NULL OR payload_sha256 ~ '^[0-9a-f]{64}$');
        """
    )


def downgrade() -> None:
    op.execute(
        """
        ALTER TABLE public.proxy_ws_messages
            DROP CONSTRAINT IF EXISTS ck_proxy_ws_payload_sha256,
            DROP COLUMN IF EXISTS payload_sha256;

        ALTER TABLE public.proxy_history
            DROP CONSTRAINT IF EXISTS ck_proxy_history_resp_sha256,
            DROP CONSTRAINT IF EXISTS ck_proxy_history_req_sha256,
            DROP COLUMN IF EXISTS response_sha256,
            DROP COLUMN IF EXISTS request_sha256;
        """
    )
