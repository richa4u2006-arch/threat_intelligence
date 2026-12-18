"""Pure-Python pg8000 compatibility shim when psycopg/libpq is unavailable."""
from contextlib import contextmanager, nullcontext
import io
import queue
import re
import ssl
import threading
from urllib.parse import parse_qs, unquote, urlparse

import pg8000.dbapi

Error = pg8000.dbapi.Error
PoolTimeout = queue.Empty
dict_row = object()

_NAMED_PARAM = re.compile(r"%\(([a-zA-Z_][a-zA-Z0-9_]*)\)s")


def _prepare_query(sql: str, params):
    if params is None:
        return sql, ()
    if isinstance(params, dict):
        ordered = []

        def replace(match):
            ordered.append(params[match.group(1)])
            return "%s"

        return _NAMED_PARAM.sub(replace, sql), tuple(ordered)
    return sql, tuple(params) if not isinstance(params, (list, tuple)) else params


def _escape_copy_field(value) -> str:
    if value is None:
        return r"\N"
    text = value.isoformat() if hasattr(value, "isoformat") else str(value)
    return (
        text.replace("\\", "\\\\")
        .replace("\t", "\\t")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


class _CopyWriter:
    """Buffers rows in PostgreSQL text COPY format and streams them on exit."""

    def __init__(self, raw_cursor, sql: str):
        self._raw = raw_cursor
        self._sql = sql
        self._buf = io.BytesIO()

    def __enter__(self):
        return self

    def write_row(self, row):
        line = "\t".join(_escape_copy_field(cell) for cell in row) + "\n"
        self._buf.write(line.encode("utf-8"))

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None and self._buf.tell() > 0:
            self._buf.seek(0)
            self._raw.execute(self._sql, stream=self._buf)
        return False


class CompatCursor:
    """Wraps a pg8000 DB-API cursor to match the psycopg subset used here."""

    def __init__(self, raw_cursor, row_factory=None):
        self._raw = raw_cursor
        self._row_factory = row_factory

    def _wrap(self, row):
        if row is None:
            return None
        if self._row_factory is dict_row:
            cols = [col[0] for col in (self._raw.description or ())]
            return dict(zip(cols, row))
        return tuple(row)

    def execute(self, sql: str, params=None):
        query, args = _prepare_query(sql, params)
        self._raw.execute(query, args)
        return self

    def fetchone(self):
        return self._wrap(self._raw.fetchone())

    def fetchall(self):
        return [self._wrap(row) for row in self._raw.fetchall()]

    def __iter__(self):
        for row in self._raw.fetchall():
            yield self._wrap(row)

    def copy(self, sql: str):
        return _CopyWriter(self._raw, sql)

    def close(self):
        self._raw.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


class CompatConnection:
    """Wraps a pg8000 connection with psycopg-compatible context helpers."""

    def __init__(self, raw_conn, *, close_on_exit: bool = True):
        self._raw = raw_conn
        self._close_on_exit = close_on_exit
        self._sp_counter = 0

    def cursor(self, row_factory=None):
        return CompatCursor(self._raw.cursor(), row_factory=row_factory)

    def execute(self, sql: str, params=None):
        cur = self.cursor()
        return cur.execute(sql, params)

    def commit(self):
        self._raw.commit()

    def rollback(self):
        self._raw.rollback()

    def close(self):
        self._raw.close()

    def pipeline(self):
        return nullcontext()

    @contextmanager
    def transaction(self):
        self._sp_counter += 1
        sp = f"pgcompat_sp_{self._sp_counter}"
        self.execute(f"savepoint {sp}")
        try:
            yield self
        except BaseException:
            self.execute(f"rollback to savepoint {sp}")
            raise
        else:
            self.execute(f"release savepoint {sp}")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if exc_type is None:
                self._raw.commit()
            else:
                try:
                    self._raw.rollback()
                except Exception:
                    pass
        finally:
            if self._close_on_exit:
                try:
                    self._raw.close()
                except Exception:
                    pass
        return False


def _ssl_context(dsn: str):
    parsed = urlparse(dsn)
    mode = (parse_qs(parsed.query).get("sslmode") or [""])[0].lower()
    if mode == "disable":
        return None
    if mode in ("verify-ca", "verify-full"):
        return ssl.create_default_context()
    # Match libpq sslmode=require (TLS encryption without CA verification).
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _open_raw(dsn: str, connect_timeout: float = 5):
    parsed = urlparse(dsn)
    return pg8000.dbapi.connect(
        user=unquote(parsed.username or "postgres"),
        password=unquote(parsed.password or ""),
        host=parsed.hostname or "localhost",
        port=parsed.port or 5432,
        database=parsed.path.lstrip("/") or "postgres",
        ssl_context=_ssl_context(dsn),
        timeout=connect_timeout,
    )


def connect(dsn: str, connect_timeout: float = 5, prepare_threshold=None):
    del prepare_threshold
    # pg8000 applies `timeout` to all socket reads; allow 60s for 45s COPY imports.
    return CompatConnection(
        _open_raw(dsn, connect_timeout=max(connect_timeout, 60)),
        close_on_exit=True,
    )


class ConnectionPool:
    """Thread-safe connection pool backed by pg8000 for Windows fallback."""

    def __init__(
        self,
        dsn: str,
        min_size: int = 1,
        max_size: int = 3,
        max_waiting: int = 8,
        timeout: float = 3,
        kwargs=None,
        open: bool = True,
    ):
        del max_waiting
        self._dsn = dsn
        self._max_size = max_size
        self._timeout = timeout
        self._connect_timeout = max((kwargs or {}).get("connect_timeout", 4), 15)
        self._pool: queue.LifoQueue[CompatConnection] = queue.LifoQueue(maxsize=max_size)
        self._lock = threading.Lock()
        self._count = 0
        self._closed = False
        if open:
            for _ in range(min_size):
                self._pool.put(self._new_conn())
                with self._lock:
                    self._count += 1

    def _new_conn(self) -> CompatConnection:
        return CompatConnection(
            _open_raw(self._dsn, connect_timeout=self._connect_timeout),
            close_on_exit=False,
        )

    @contextmanager
    def connection(self, timeout: float | None = None):
        if self._closed:
            raise Error("ConnectionPool is closed")
        wait = self._timeout if timeout is None else timeout
        conn = None
        try:
            conn = self._pool.get_nowait()
        except queue.Empty:
            can_create = False
            with self._lock:
                if self._count < self._max_size:
                    self._count += 1
                    can_create = True
            if can_create:
                try:
                    conn = self._new_conn()
                except BaseException:
                    with self._lock:
                        self._count -= 1
                    raise
            else:
                conn = self._pool.get(timeout=wait)
        broken = False
        try:
            yield conn
            conn.commit()
        except BaseException:
            broken = True
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        finally:
            if broken or self._closed:
                try:
                    conn.close()
                except Exception:
                    pass
                with self._lock:
                    self._count = max(0, self._count - 1)
            else:
                try:
                    self._pool.put_nowait(conn)
                except queue.Full:
                    conn.close()
                    with self._lock:
                        self._count = max(0, self._count - 1)

    def close(self):
        self._closed = True
        while True:
            try:
                conn = self._pool.get_nowait()
                conn.close()
            except queue.Empty:
                break
            except Exception:
                pass
