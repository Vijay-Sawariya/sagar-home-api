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
