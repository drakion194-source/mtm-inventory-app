"""
SQL backend adapter for the inventory app.
Implements a subset of dv_* helpers over SQLAlchemy so the app can run without Dataverse.

Environment:
- BACKEND=sql to activate (set in main app)
- DATABASE_URL, e.g.:
  - Postgres: postgresql+psycopg2://user:pass@host:5432/dbname
  - MySQL: mysql+pymysql://user:pass@host:3306/dbname
  - SQLite (dev): sqlite:///inventory.db
- AUTO_MIGRATE=1 to auto-create tables with SQLAlchemy metadata
"""
from __future__ import annotations
import os, time, uuid, json
from datetime import datetime
from typing import Any, Dict, List, Tuple

from sqlalchemy import (
    create_engine, Column, String, Integer, DateTime, Text, Boolean, text, inspect,
)
from sqlalchemy.orm import declarative_base, sessionmaker, scoped_session
from sqlalchemy.pool import NullPool
from werkzeug.security import generate_password_hash, check_password_hash

Base = declarative_base()
_engine = None
_Session = None
_PREFIX = "inv_"
_SETS: Dict[str, str] = {}

# --- Models (minimal fields used by the app) ---
# Column names mirror app field names (prefixed) for easy dict conversions

def _uuid() -> str:
    return str(uuid.uuid4())

class Product(Base):
    __tablename__ = 'products'
    inv_productid = Column(String, primary_key=True, default=_uuid)
    inv_masanpham = Column(String, index=True, unique=True)
    inv_tensanpham = Column(String)
    inv_loai = Column(String)
    inv_thuonghieu = Column(String)
    inv_donvi = Column(String)
    createdon = Column(DateTime(timezone=True), default=lambda: datetime.now().astimezone())

class Warehouse(Base):
    __tablename__ = 'warehouses'
    inv_warehouseid = Column(String, primary_key=True, default=_uuid)
    inv_makho = Column(String, unique=True)
    inv_tenkho = Column(String)
    inv_khuvuc = Column(String)
    createdon = Column(DateTime(timezone=True), default=lambda: datetime.now().astimezone())

class Serial(Base):
    __tablename__ = 'serials'
    inv_serialid = Column(String, primary_key=True, default=_uuid)
    inv_masanpham = Column(String, index=True)
    inv_serial = Column(String, index=True)
    inv_warehouse = Column(String)  # display code fallback
    inv_warehouseid = Column(String)  # foreign key guid style
    inv_ngaynhap = Column(String)
    inv_ngayxuat = Column(String)
    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now().astimezone())
    createdon = Column(DateTime(timezone=True), default=lambda: datetime.now().astimezone())

class Customer(Base):
    __tablename__ = 'customers'
    inv_customerid = Column(String, primary_key=True, default=_uuid)
    inv_makhachhang = Column(String, unique=True)
    inv_tenkhachhang = Column(String)
    inv_diachi = Column(String)
    inv_diachigiaohang = Column(String)
    inv_nguoilienhe = Column(String)
    inv_sodienthoai = Column(String)
    createdon = Column(DateTime(timezone=True), default=lambda: datetime.now().astimezone())

class StockBalance(Base):
    __tablename__ = 'stockbalances'
    inv_stockbalancetid = Column(String, primary_key=True, default=_uuid)
    inv_masanpham = Column(String, index=True)
    inv_warehouse = Column(String)
    inv_warehouseid = Column(String)
    inv_soluongton = Column(Integer, default=0)
    createdon = Column(DateTime(timezone=True), default=lambda: datetime.now().astimezone())

class ExportLog(Base):
    __tablename__ = 'exportlogs'
    inv_exportlogid = Column(String, primary_key=True, default=_uuid)
    inv_exportlogname = Column(String)
    inv_timestamp = Column(String)
    inv_masanpham = Column(String)
    inv_serial = Column(String)
    inv_warehousefrom = Column(String)
    inv_note = Column(Text)
    inv_quantity = Column(Integer)
    createdon = Column(DateTime(timezone=True), default=lambda: datetime.now().astimezone())

class TransferLog(Base):
    __tablename__ = 'transferlogs'
    inv_transferlogid = Column(String, primary_key=True, default=_uuid)
    inv_timestamp = Column(String)
    inv_serial = Column(String)
    inv_masanpham = Column(String)
    inv_from = Column(String)
    inv_to = Column(String)
    inv_note = Column(Text)
    # Optional enriched fields for flows
    inv_customer = Column(String)
    inv_borrower = Column(String)
    inv_reason = Column(String)
    inv_giver = Column(String)  # Người cho DEMO
    # New flag to indicate demo-related transfers and a flow-type tag for easier querying
    inv_is_demo = Column(Boolean, default=False)
    inv_flow_type = Column(String)
    createdon = Column(DateTime(timezone=True), default=lambda: datetime.now().astimezone())

class BorrowLog(Base):
    __tablename__ = 'borrowlogs'
    inv_borrowlogid = Column(String, primary_key=True, default=_uuid)
    inv_timestamp = Column(String)
    inv_serial = Column(String)
    inv_masanpham = Column(String)
    inv_borrower = Column(String)
    inv_note = Column(Text)
    createdon = Column(DateTime(timezone=True), default=lambda: datetime.now().astimezone())

class WarrantyTicket(Base):
    __tablename__ = 'warrantytickets'
    inv_warrantyticketid = Column(String, primary_key=True, default=_uuid)
    inv_serial = Column(String)
    inv_masanpham = Column(String)
    inv_customer = Column(String)
    inv_accessories = Column(Text)
    inv_issue = Column(Text)
    inv_workdone = Column(Text)
    inv_status = Column(String)
    inv_note = Column(Text)
    inv_completedon = Column(DateTime(timezone=True))
    createdon = Column(DateTime(timezone=True), default=lambda: datetime.now().astimezone())

class User(Base):
    __tablename__ = 'users'
    id = Column(String, primary_key=True, default=_uuid)
    username = Column(String, unique=True, index=True)
    password_hash = Column(String)
    is_active = Column(Boolean, default=True)
    is_admin = Column(Boolean, default=False)
    permissions = Column(Text)
    createdon = Column(DateTime(timezone=True), default=lambda: datetime.now().astimezone())

# --- Engine setup ---

def init_engine_from_env(prefix: str, sets: Dict[str, str]):
    global _engine, _Session, _PREFIX, _SETS
    _PREFIX = prefix
    _SETS = sets
    url = os.getenv('DATABASE_URL', 'sqlite:///inventory.db')
    # Connection pool tuning + pre-ping to avoid stale connections
    pool_size = int(os.getenv('DB_POOL_SIZE', '10'))
    max_overflow = int(os.getenv('DB_MAX_OVERFLOW', '20'))
    pool_recycle = int(os.getenv('DB_POOL_RECYCLE', '1800'))  # seconds
    pool_timeout = int(os.getenv('DB_POOL_TIMEOUT', '30'))
    echo = os.getenv('SQL_ECHO', '0') in ('1','true','True','YES','yes')
    if url.startswith('sqlite'):
        # SQLite doesn't use real pooling; allow cross-thread in dev
        _engine = create_engine(
            url,
            future=True,
            echo=echo,
            pool_pre_ping=True,
            connect_args={"check_same_thread": False},
        )
    else:
        _engine = create_engine(
            url,
            future=True,
            echo=echo,
            pool_size=pool_size,
            max_overflow=max_overflow,
            pool_recycle=pool_recycle,
            pool_timeout=pool_timeout,
            pool_pre_ping=True,
        )
    # Use scoped_session for thread-local handling
    _Session = scoped_session(sessionmaker(bind=_engine, expire_on_commit=False))
    if os.getenv('AUTO_MIGRATE', '1') in ('1','true','True','YES','yes'):
        Base.metadata.create_all(_engine)
        _ensure_user_permission_columns()
        _ensure_default_admin()

# --- Helpers ---

_MODEL_BY_SET = {
    # map the entity set string to model class
    # values will be filled after init via _bind_sets()
}

def _bind_sets():
    # Normalize mapping once we know actual set names
    # We match on endswith to be robust to different prefixes
    def pick(name: str):
        for k,v in _SETS.items():
            if k == name:
                return v
        return None
    _MODEL_BY_SET.clear()
    _MODEL_BY_SET[pick('product') or 'inv_products'] = Product
    _MODEL_BY_SET[pick('warehouse') or 'inv_warehouses'] = Warehouse
    _MODEL_BY_SET[pick('serial') or 'inv_serials'] = Serial
    _MODEL_BY_SET[pick('customer') or 'inv_customers'] = Customer
    _MODEL_BY_SET[pick('stock') or 'inv_stockbalances'] = StockBalance
    _MODEL_BY_SET[pick('export') or 'inv_exportlogs'] = ExportLog
    _MODEL_BY_SET[pick('transfer') or 'inv_transferlogs'] = TransferLog
    _MODEL_BY_SET[pick('borrow') or 'inv_borrowlogs'] = BorrowLog
    _MODEL_BY_SET[pick('warranty') or 'inv_warrantytickets'] = WarrantyTicket
    # user model isn't part of dv_* mapping

# Simple filter parser: supports "a eq 'x' and b eq 'y'"

def _parse_filter(f: str) -> List[Tuple[str, str, str]]:
    """Parse very simple filter expressions like:
    - a eq 'x' and b ne 'y'
    Returns list of (key, op, value) where op in {'eq','ne'}
    """
    parts: List[Tuple[str,str,str]] = []
    if not f:
        return parts
    try:
        toks = [t.strip() for t in f.split('and')]
        for t in toks:
            op = None
            if ' eq ' in t:
                k, v = t.split(' eq ', 1); op = 'eq'
            elif ' ne ' in t:
                k, v = t.split(' ne ', 1); op = 'ne'
            elif ' ge ' in t:
                k, v = t.split(' ge ', 1); op = 'ge'
            elif ' le ' in t:
                k, v = t.split(' le ', 1); op = 'le'
            elif ' gt ' in t:
                k, v = t.split(' gt ', 1); op = 'gt'
            elif ' lt ' in t:
                k, v = t.split(' lt ', 1); op = 'lt'
            else:
                continue
            k = k.strip()
            v = v.strip()
            if v.startswith("'") and v.endswith("'"):
                v = v[1:-1]
            parts.append((k, op, v))
    except Exception:
        pass
    return parts

def _row_from_model(obj) -> Dict[str, Any]:
    d = {}
    for col in obj.__table__.columns:
        d[col.name] = getattr(obj, col.name)
    return d

def _model_for_set(entity_set: str):
    if not _MODEL_BY_SET:
        _bind_sets()
    return _MODEL_BY_SET.get(entity_set)

# --- dv_* compatible API ---

def dv_list(entity_set: str, top: int = 50, select: str | None = None, filter_q: str | None = None, orderby: str | None = None) -> List[Dict[str, Any]]:
    Model = _model_for_set(entity_set)
    if Model is None:
        return []
    s = _Session()
    try:
        q = s.query(Model)
        for k, op, v in _parse_filter(filter_q or ''):
            if hasattr(Model, k):
                col = getattr(Model, k)
                # Support simple comparison operators
                if op == 'eq':
                    q = q.filter(col == v)
                elif op == 'ne':
                    q = q.filter(col != v)
                elif op == 'gt':
                    try:
                        q = q.filter(col > v)
                    except Exception:
                        q = q.filter(col > v)
                elif op == 'lt':
                    try:
                        q = q.filter(col < v)
                    except Exception:
                        q = q.filter(col < v)
                elif op == 'ge':
                    try:
                        q = q.filter(col >= v)
                    except Exception:
                        q = q.filter(col >= v)
                elif op == 'le':
                    try:
                        q = q.filter(col <= v)
                    except Exception:
                        q = q.filter(col <= v)
        # naive orderby support: "col desc" or "col asc"
        if orderby:
            try:
                cols = [c.strip() for c in orderby.split(',')]
                for c in cols:
                    bits = c.split()
                    col = bits[0]
                    desc = (len(bits) > 1 and bits[1].lower().startswith('desc'))
                    if hasattr(Model, col):
                        q = q.order_by(getattr(Model, col).desc() if desc else getattr(Model, col).asc())
            except Exception:
                pass
        rows = q.limit(int(top)).all()
        return [_row_from_model(r) for r in rows]
    finally:
        s.close()


def dv_list_all(entity_set: str, select: str | None = None, filter_q: str | None = None, orderby: str | None = None, page_size: int = 1000):
    # For simplicity, just return dv_list with a large top
    return dv_list(entity_set, top=10_000_000, select=select, filter_q=filter_q, orderby=orderby)


def dv_iter_pages_safe(entity_set: str, select: str | None = None, filter_q: str | None = None, orderby: str | None = None, page_size: int = 1000, max_pages: int | None = None, cancel_event=None):
    Model = _model_for_set(entity_set)
    if Model is None:
        return
    s = _Session()
    try:
        q = s.query(Model)
        for k, op, v in _parse_filter(filter_q or ''):
            if hasattr(Model, k):
                col = getattr(Model, k)
                if op == 'eq':
                    q = q.filter(col == v)
                elif op == 'ne':
                    q = q.filter(col != v)
        if orderby:
            try:
                cols = [c.strip() for c in orderby.split(',')]
                for c in cols:
                    bits = c.split()
                    col = bits[0]
                    desc = (len(bits) > 1 and bits[1].lower().startswith('desc'))
                    if hasattr(Model, col):
                        q = q.order_by(getattr(Model, col).desc() if desc else getattr(Model, col).asc())
            except Exception:
                pass
        idx = 0
        page = int(page_size) or 1000
        while True:
            if cancel_event is not None and getattr(cancel_event, 'is_set', lambda: False)():
                break
            chunk = q.offset(idx * page).limit(page).all()
            if not chunk:
                break
            yield [_row_from_model(r) for r in chunk]
            idx += 1
            if max_pages is not None and idx >= int(max_pages):
                break
    finally:
        s.close()


def _pk_name_for_model(Model) -> str:
    # first PK column name
    for c in Model.__table__.columns:
        if c.primary_key:
            return c.name
    return 'id'


def dv_create(entity_set: str, payload: Dict[str, Any]) -> str:
    Model = _model_for_set(entity_set)
    if Model is None:
        raise RuntimeError(f"Unknown entity_set {entity_set}")
    s = _Session()
    try:
        data = dict(payload or {})
        # translate @odata.bind for warehouse to inv_warehouseid
        for k in list(data.keys()):
            if k.endswith('@odata.bind') and 'warehouse' in k:
                v = data.pop(k)
                # v like '/<set>(<guid>)'
                gid = v.split('(')[-1].rstrip(')')
                data[_PREFIX + 'warehouseid'] = gid
        obj = Model()
        for k,v in data.items():
            if hasattr(obj, k):
                setattr(obj, k, v)
        # ensure a PK exists
        pk = _pk_name_for_model(Model)
        if not getattr(obj, pk, None):
            setattr(obj, pk, _uuid())
        s.add(obj); s.commit()
        # return an OData-EntityId like string for compatibility
        return f"{entity_set}({getattr(obj, pk)})"
    finally:
        s.close()


def dv_update(entity_set: str, guid: str, payload: Dict[str, Any]):
    return dv_update_if_match(entity_set, guid, payload, etag=None)


def dv_update_raw(entity_set: str, guid: str, payload: Dict[str, Any]):
    return dv_update_if_match(entity_set, guid, payload, etag=None)


def dv_delete(entity_set: str, guid: str) -> bool:
    Model = _model_for_set(entity_set)
    if Model is None:
        return False
    s = _Session()
    try:
        pk = _pk_name_for_model(Model)
        obj = s.query(Model).filter(getattr(Model, pk) == guid).first()
        if not obj:
            return False
        s.delete(obj); s.commit()
        return True
    finally:
        s.close()


def dv_get_by_id(entity_set: str, guid: str, select: str | None = None) -> Tuple[Dict[str, Any] | None, str | None]:
    Model = _model_for_set(entity_set)
    if Model is None:
        return None, None
    s = _Session()
    try:
        pk = _pk_name_for_model(Model)
        obj = s.query(Model).filter(getattr(Model, pk) == guid).first()
        if not obj:
            return None, None
        row = _row_from_model(obj)
        # fake ETag with updated timestamp if available, else UUID-based
        etag = f"W/\"{row.get('createdon') or str(time.time())}\""
        return row, etag
    finally:
        s.close()


def dv_update_if_match(entity_set: str, guid: str, payload: Dict[str, Any], etag: str | None) -> bool:
    Model = _model_for_set(entity_set)
    if Model is None:
        return False
    s = _Session()
    try:
        pk = _pk_name_for_model(Model)
        obj = s.query(Model).filter(getattr(Model, pk) == guid).first()
        if not obj:
            return False
        for k,v in (payload or {}).items():
            if hasattr(obj, k):
                setattr(obj, k, v)
        s.add(obj); s.commit()
        return True
    finally:
        s.close()

# --- Stock helpers ---

def adjust_stock(masanpham: str, warehouse: str, delta: int) -> int:
    """Increase/decrease stock by delta for a given product and warehouse.
    Returns the new quantity (clamped to >= 0). Creates the row if missing.
    """
    Model = StockBalance
    s = _Session()
    try:
        row = s.query(Model).filter(
            getattr(Model, _PREFIX + 'masanpham') == masanpham,
            getattr(Model, _PREFIX + 'warehouse') == warehouse,
        ).first()
        if not row:
            row = Model()
            setattr(row, _PREFIX + 'masanpham', masanpham)
            setattr(row, _PREFIX + 'warehouse', warehouse)
            setattr(row, _PREFIX + 'soluongton', 0)
            s.add(row)
            s.flush()
        curr = int(getattr(row, _PREFIX + 'soluongton') or 0)
        newv = curr + int(delta)
        if newv < 0:
            newv = 0
        setattr(row, _PREFIX + 'soluongton', newv)
        s.add(row); s.commit()
        return newv
    finally:
        s.close()

# --- Auth helpers ---

def _ensure_user_permission_columns():
    if _engine is None:
        return
    try:
        inspector = inspect(_engine)
        cols = {c['name'] for c in inspector.get_columns('users')}
    except Exception:
        return
    statements = []
    if 'is_admin' not in cols:
        statements.append("ALTER TABLE users ADD COLUMN is_admin BOOLEAN DEFAULT 0")
    if 'permissions' not in cols:
        statements.append("ALTER TABLE users ADD COLUMN permissions TEXT")
    for stmt in statements:
        try:
            with _engine.begin() as conn:
                conn.execute(text(stmt))
        except Exception:
            # best-effort: ignore if column already exists or ALTER not supported
            pass


def _ensure_default_admin():
    """Ensure a default admin user exists when the database is empty.
    Behavior:
      - If any user exists, do nothing.
      - Otherwise, create ADMIN_USER/ADMIN_PASS if provided via env;
        if not provided, create username 'admin' with password 'admin'.
    """
    s = _Session()
    try:
        any_user = s.query(User).first()
        if any_user:
            return
        user = os.getenv('ADMIN_USER') or 'admin'
        pwd = os.getenv('ADMIN_PASS') or 'admin'
        if user and pwd:
            u = User(username=user, password_hash=generate_password_hash(pwd), is_active=True, is_admin=True)
            s.add(u); s.commit()
    except Exception:
        s.rollback()
    finally:
        s.close()

def get_user_by_username(username: str):
    s = _Session()
    try:
        return s.query(User).filter(User.username == username).first()
    finally:
        s.close()

def get_user_by_id(uid: str):
    s = _Session()
    try:
        return s.query(User).filter(User.id == uid).first()
    finally:
        s.close()

def create_user(username: str, password: str, is_active: bool = True, is_admin: bool = False, permissions: str | None = None):
    s = _Session()
    try:
        u = User(
            username=username,
            password_hash=generate_password_hash(password),
            is_active=is_active,
            is_admin=is_admin,
            permissions=permissions,
        )
        s.add(u); s.commit()
        return u
    finally:
        s.close()

def verify_password(password: str, password_hash: str) -> bool:
    try:
        return check_password_hash(password_hash or '', password or '')
    except Exception:
        return False

def update_user(user_id: str, password: str | None = None, is_active: bool | None = None,
                is_admin: bool | None = None, permissions: str | None = None):
    s = _Session()
    try:
        u = s.query(User).filter(User.id == user_id).first()
        if not u:
            return None
        if password:
            u.password_hash = generate_password_hash(password)
        if is_active is not None:
            u.is_active = is_active
        if is_admin is not None:
            u.is_admin = is_admin
        if permissions is not None:
            u.permissions = permissions
        s.add(u); s.commit()
        return u
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()

def list_users():
    s = _Session()
    try:
        return s.query(User).order_by(User.createdon.asc()).all()
    finally:
        s.close()

def count_admin_users() -> int:
    s = _Session()
    try:
        return s.query(User).filter(User.is_admin == True).count()
    finally:
        s.close()

# Flask integration: allow app to signal session removal on teardown
def remove_session():
    try:
        if hasattr(_Session, 'remove'):
            _Session.remove()
    except Exception:
        pass
