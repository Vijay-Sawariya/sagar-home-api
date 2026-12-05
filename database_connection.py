"""Retry connection establishment only; never replay application queries or writes."""
import logging
from time import sleep
import pymysql
from fastapi import HTTPException

# Connection limits, network interruption and server restart errors.
RETRYABLE_CONNECTION_ERRORS = {1040, 1203, 2002, 2003, 2006, 2013}


def open_connection(config):
    for attempt in range(3):
        try:
            return pymysql.connect(**{**config, 'connect_timeout': 5})
        except pymysql.err.OperationalError as error:
            code = error.args[0] if error.args else None
            if code in RETRYABLE_CONNECTION_ERRORS and attempt < 2:
                sleep(attempt + 1)
                continue
            # Keep database hostnames/credentials out of API responses.
            logging.getLogger(__name__).exception('Database connection failed (code %s)', code)
            raise HTTPException(503, 'Service temporarily unavailable. Please try again.') from error


# A small pool per worker avoids a new remote TCP handshake for every dependency
# and push poll. SQLAlchemy rolls back on return and replaces dead connections.
from threading import Lock
from sqlalchemy.pool import QueuePool
from sqlalchemy.dialects.mysql.pymysql import MySQLDialect_pymysql
from sqlalchemy.exc import TimeoutError as PoolTimeout

_pool_lock = Lock()
_pool = None
_pool_config = None


def checkout_connection(config):
    global _pool, _pool_config
    with _pool_lock:
        if _pool is None or _pool_config != config:
            if _pool is not None:
                _pool.dispose()
            settings = dict(config)
            _pool = QueuePool(
                lambda: open_connection(settings), pool_size=5, max_overflow=0,
                timeout=5, recycle=120, pre_ping=True, use_lifo=True,
                reset_on_return='rollback',
                dialect=MySQLDialect_pymysql(dbapi=pymysql),
            )
            _pool_config = settings
        pool = _pool
    try:
        return pool.connect()
    except (PoolTimeout, pymysql.err.Error) as error:
        logging.getLogger(__name__).exception('Database connection checkout failed')
        raise HTTPException(503, 'Service temporarily unavailable. Please try again.') from error
