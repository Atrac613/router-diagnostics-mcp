from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from .config import AppConfig
from .storage import SQLiteRepository


logger = logging.getLogger(__name__)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    config = AppConfig.from_env()
    if config.syslog_retention_days == 0:
        logger.info("syslog retention is disabled")
        return

    config.db_path.parent.mkdir(parents=True, exist_ok=True)
    cutoff = datetime.now(timezone.utc) - timedelta(days=config.syslog_retention_days)
    repository = SQLiteRepository(config.db_path)
    try:
        repository.initialize()
        deleted_raw, deleted_events = repository.purge_before(cutoff)
        logger.info(
            "syslog retention completed: deleted_raw=%d deleted_events=%d cutoff=%s",
            deleted_raw,
            deleted_events,
            cutoff.isoformat(),
        )
    finally:
        repository.close()


if __name__ == "__main__":
    main()
