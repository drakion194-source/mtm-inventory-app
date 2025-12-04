from __future__ import annotations
import os, time, unicodedata, csv, io, urllib.parse as up, json
from datetime import datetime, timezone, timedelta
try:
    # Python 3.9+: zoneinfo in stdlib
    from zoneinfo import ZoneInfo
except Exception:
    ZoneInfo = None
from flask import Flask, render_template, request, redirect, url_for, flash, make_response, abort, jsonify
from flask_login import LoginManager, login_user, login_required, logout_user, UserMixin, current_user

# SQL backend adapter
import sql_backend as SQLB

PREFIX = os.getenv('PUBLISHER_PREFIX', 'inv_').strip() or 'inv_'
SETS = {
    'product':   f"{PREFIX}products",
    'warehouse': f"{PREFIX}warehouses",
    'serial':    f"{PREFIX}serials",
    'export':    f"{PREFIX}exportlogs",
    'transfer':  f"{PREFIX}transferlogs",
    'borrow':    f"{PREFIX}borrowlogs",
    'customer':  f"{PREFIX}customers",
    'warranty':  f"{PREFIX}warrantytickets",
    'stock':     f"{PREFIX}stockbalances",
}

PERMISSION_GROUPS = [
    {'key': 'stock', 'label': 'Tồn kho', 'actions': {'view': 'Xem báo cáo', 'edit': 'Điều chỉnh/ghi log'}},
    {'key': 'products', 'label': 'Sản phẩm', 'actions': {'view': 'Xem', 'edit': 'Thêm/Sửa/Xóa'}},
    {'key': 'customers', 'label': 'Khách hàng', 'actions': {'view': 'Xem', 'edit': 'Thêm/Sửa/Xóa'}},
    {'key': 'serials', 'label': 'Serial & nhập kho', 'actions': {'view': 'Tra cứu', 'edit': 'Nhập serial/điều chỉnh'}},
    {'key': 'export', 'label': 'Xuất kho', 'actions': {'view': 'Mở form', 'edit': 'Thực hiện xuất'}},
    {'key': 'demo', 'label': 'Hàng Demo', 'actions': {'view': 'Mở form', 'edit': 'Thực hiện chuyển'}},
    {'key': 'transfer', 'label': 'Chuyển kho', 'actions': {'view': 'Mở form', 'edit': 'Thực hiện chuyển'}},
    {'key': 'borrow', 'label': 'Cho mượn', 'actions': {'view': 'Mở form', 'edit': 'Ghi nhận'}},
    {'key': 'warranty', 'label': 'Bảo hành', 'actions': {'view': 'Xem', 'edit': 'Cập nhật phiếu'}},
    {'key': 'reports', 'label': 'Báo cáo/Lịch sử', 'actions': {'view': 'Xem/Tải về'}},
]

_PERM_ACTIONS = {g['key']: list(g['actions'].keys()) for g in PERMISSION_GROUPS}

def _blank_permissions() -> dict:
    return {k: {act: False for act in acts} for k, acts in _PERM_ACTIONS.items()}

def _parse_permissions(raw) -> dict:
    base = _blank_permissions()
    if not raw:
        return base
    try:
        data = json.loads(raw) if isinstance(raw, str) else dict(raw)
    except Exception:
        data = {}
    for feature, actions in data.items():
        if feature not in base:
            continue
        try:
            for act, val in actions.items():
                if act in base[feature]:
                    base[feature][act] = bool(val)
        except Exception:
            continue
    return base

def _compress_permissions(perms: dict) -> str:
    payload = {}
    for feature, actions in (perms or {}).items():
        active = {act: True for act, val in (actions or {}).items() if bool(val)}
        if active:
            payload[feature] = active
    return json.dumps(payload)


def _collect_permissions_from_form(form) -> dict:
    perms = _blank_permissions()
    for feature, actions in perms.items():
        for action in actions.keys():
            field = f"perm_{feature}_{action}"
            actions[action] = bool(form.get(field))
    return perms

# Init engine (DATABASE_URL, AUTO_MIGRATE from env)
SQLB.init_engine_from_env(PREFIX, SETS)

# Re-export helpers for brevity
from sql_backend import dv_list, dv_list_all, dv_create, dv_update, dv_delete

app = Flask(__name__)
app.secret_key = os.getenv('FLASK_SECRET', 'change-me')

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# Ensure DB sessions are cleaned up at the end of each app context/request
@app.teardown_appcontext
def _cleanup_db_session(exception=None):
    try:
        if hasattr(SQLB, 'remove_session'):
            SQLB.remove_session()
    except Exception:
        pass

# Jinja filters
@app.template_filter('split')
def jinja_split(value, sep='|'):
    try:
        s = value if isinstance(value, str) else ('' if value is None else str(value))
        return [x for x in s.split(sep)]
    except Exception:
        return []


@app.template_filter('fmt_dt')
def jinja_fmt_dt(value, fmt: str = '%d/%m/%Y %H:%M'):
    """Format an ISO timestamp (Z or offset-aware) into a human friendly local datetime string.

    If parsing fails, return the original value as string.
    """
    if not value:
        return ''
    try:
        s = str(value)
        # Accept legacy UTC 'Z' format
        if s.endswith('Z'):
            d = datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
        else:
            # fromisoformat handles offsets like +07:00 and naive local strings
            d = datetime.fromisoformat(s)
        # If datetime has tzinfo, convert to application timezone for display
        try:
            if _APP_TZ and d.tzinfo is not None:
                d = d.astimezone(_APP_TZ)
            elif d.tzinfo is not None:
                d = d.astimezone()
            else:
                # naive datetime -> assume it's already in app tz if available
                if _APP_TZ:
                    d = d.replace(tzinfo=_APP_TZ)
        except Exception:
            pass
        return d.strftime(fmt)
    except Exception:
        try:
            return str(value)
        except Exception:
            return ''

class WebUser(UserMixin):
    def __init__(self, obj):
        # obj is a SQLAlchemy User or dict-like
        self._obj = obj
        self.id = getattr(obj, 'id', None)
        self.username = getattr(obj, 'username', None)
        self.is_admin = bool(getattr(obj, 'is_admin', False) or (getattr(obj, 'username', '') == 'admin'))
        self.permissions = _parse_permissions(getattr(obj, 'permissions', None))

    def get_id(self):
        return str(self.id)

    @property
    def is_active(self):
        # Flask-Login's UserMixin defines is_active as a property; don't assign, override via property
        return bool(getattr(self._obj, 'is_active', True))

@login_manager.user_loader
def load_user(user_id: str):
    u = SQLB.get_user_by_id(user_id)
    return WebUser(u) if u else None


_APP_TZ_NAME = os.getenv('APP_TZ', 'Asia/Ho_Chi_Minh')
try:
    _APP_TZ = ZoneInfo(_APP_TZ_NAME) if ZoneInfo else None
except Exception:
    _APP_TZ = None


def now_iso():
    """Return current time as an ISO8601 string including local timezone offset.

    Previously the app used UTC with a trailing Z which caused displayed hours
    to differ from the local expectations. Emit a timezone-aware ISO string
    (no microseconds) so stored timestamps reflect local time. Examples:
      2025-11-12T15:04:05+07:00
    """
    try:
        if _APP_TZ:
            dt = datetime.now(_APP_TZ)
        else:
            dt = datetime.now().astimezone()
        return dt.replace(microsecond=0).isoformat()
    except Exception:
        # Fallback to naive local time in familiar format
        return datetime.now().strftime('%Y-%m-%dT%H:%M:%S')

def _is_admin_user() -> bool:
    try:
        if not current_user.is_authenticated:
            return False
        if getattr(current_user, 'is_admin', False):
            return True
        return getattr(current_user, 'username', '') == 'admin'
    except Exception:
        return False


def _has_permission(feature: str, action: str) -> bool:
    if _is_admin_user():
        return True
    try:
        if not current_user.is_authenticated:
            return False
        perms = getattr(current_user, 'permissions', None) or {}
        return bool(perms.get(feature, {}).get(action))
    except Exception:
        return False


ROUTE_PERMISSIONS = {
    'products': ('products', 'view'),
    'product_update': ('products', 'edit'),
    'product_delete': ('products', 'edit'),
    'customers': ('customers', 'view'),
    'customer_update': ('customers', 'edit'),
    'customer_delete': ('customers', 'edit'),
    'customers_csv': ('customers', 'view'),
    'warehouses': ('stock', 'edit'),
    'warehouses_csv': ('stock', 'view'),
    'serials': ('serials', 'view'),
    'import_serials': ('serials', 'view'),
    'export_serials': ('export', 'view'),
    'delivery_note': ('export', 'view'),
    'products_in_wh': ('serials', 'view'),
    'resolve_dest': ('demo', 'view'),
    'transfer_serials': ('transfer', 'view'),
    'transfer_note': ('transfer', 'view'),
    'demo_transfer': ('demo', 'view'),
    'muon_transfer': ('borrow', 'view'),
    'borrow': ('borrow', 'view'),
    'stock_report': ('stock', 'view'),
    'stock_csv': ('stock', 'view'),
    'special_details': ('stock', 'view'),
    'history': ('reports', 'view'),
    'history_export_csv': ('reports', 'view'),
    'history_transfer_csv': ('reports', 'view'),
    'warranty': ('warranty', 'view'),
    'warranty_update': ('warranty', 'edit'),
}


@app.before_request
def _enforce_permissions_for_routes():
    try:
        if not current_user.is_authenticated:
            return
    except Exception:
        return
    endpoint = request.endpoint
    if not endpoint:
        return
    required = ROUTE_PERMISSIONS.get(endpoint)
    if not required:
        return
    feature, action = required
    if not _has_permission(feature, action):
        flash('Bạn không có quyền truy cập chức năng này', 'error')
        return redirect(url_for('index'))


def _is_guid_like(s: str) -> bool:
    try:
        v = (s or '').strip()
        return len(v) == 36 and all(c in '0123456789abcdef-' for c in v.lower())
    except Exception:
        return False

def _canon(value: str | None) -> str:
    try:
        return str(value or '').strip().upper()
    except Exception:
        return ''

WARRANTY_STATUS_LABELS = {
    'received': 'Tiếp nhận',
    'processing': 'Đang xử lý',
    'done': 'Hoàn tất',
}

def _resolve_warehouse(value: str) -> tuple[str, str | None, dict | None]:
    """Return (code, id, row) for a warehouse input value that can be GUID or code.
    code = inv_makho, id = inv_warehouseid
    """
    v = (value or '').strip()
    if not v:
        return '', None, None
    try:
        if _is_guid_like(v):
            rows = dv_list(SETS['warehouse'], top=1, filter_q=f"{PREFIX}warehouseid eq '{v}'")
            if rows:
                r = rows[0]
                return (r.get(f"{PREFIX}makho") or '').strip(), r.get(f"{PREFIX}warehouseid"), r
            return '', v, None
        # not a guid -> treat as code
        rows = dv_list(SETS['warehouse'], top=1, filter_q=f"{PREFIX}makho eq '{v}'")
        if rows:
            r = rows[0]
            return (r.get(f"{PREFIX}makho") or '').strip(), r.get(f"{PREFIX}warehouseid"), r
        return v, None, None
    except Exception:
        return v, None, None

def _region_from_code(code: str) -> str:
    """Normalize a warehouse code like 'KHO-HN'/'HN'/'DN'/'ĐN'/'HCM' to region key HN/DN/HCM.
    Returns '' if cannot determine.
    """
    try:
        mk = (code or '').strip().upper()
    except Exception:
        mk = ''
    if not mk:
        return ''
    # direct match
    if mk in {'HN','DN','ĐN','HCM'}:
        return 'DN' if mk in {'DN','ĐN'} else mk
    # substring patterns
    if 'HCM' in mk:
        return 'HCM'
    if 'HN' in mk:
        return 'HN'
    if 'DN' in mk or 'ĐN' in mk:
        return 'DN'
    return ''

def _resolve_product_filter(params) -> dict:
    """Unified hierarchical product filter resolution used across reporting/search routes.

    Hierarchy / rules:
    1. Optional hierarchy: loại -> thương hiệu (brand list is constrained within selected loại).
    2. Product identity equivalence: when both mã (code) and tên (name substring) are provided, a product passes
       if EITHER condition matches (OR logic). When only one provided, it must match.
    3. Serial override: if a serial is supplied and resolves to a product code, restrict to that single code.
    4. If no filters at all (none of mã, tên, loại, thương hiệu, serial) then all products are allowed.

    Returns dict with keys:
      allowed_codes: set[str]
      serial_code: Optional[str]
      loai_options, brand_options: lists for UI selection
      prod_meta: code -> product row
    """
    ma = (params.get('ma') or '').strip()
    tensp = (params.get('tensp') or '').strip()
    loai = (params.get('loai') or '').strip()
    thuonghieu = (params.get('thuonghieu') or '').strip()
    serial = (params.get('serial') or '').strip()
    try:
        all_prods = dv_list(SETS['product'], top=5000)
    except Exception:
        all_prods = []
    prod_meta = {}
    for p in all_prods:
        code = (p.get(f"{PREFIX}masanpham") or '').strip()
        if code:
            prod_meta[code] = p
    # Options
    loai_options = sorted({ (p.get(f"{PREFIX}loai") or '').strip() for p in all_prods if (p.get(f"{PREFIX}loai") or '').strip() })
    source_for_brands = [p for p in all_prods if ((p.get(f"{PREFIX}loai") or '').strip() == loai)] if loai else all_prods
    brand_options = sorted({ (p.get(f"{PREFIX}thuonghieu") or '').strip() for p in source_for_brands if (p.get(f"{PREFIX}thuonghieu") or '').strip() })

    # Serial resolution
    serial_code = None
    if serial:
        try:
            srows = dv_list(SETS['serial'], top=1, filter_q=f"{PREFIX}serial eq '{serial}'")
        except Exception:
            srows = []
        if srows:
            serial_code = (srows[0].get(f"{PREFIX}masanpham") or '').strip()

    allowed_codes = set()
    for p in all_prods:
        code = (p.get(f"{PREFIX}masanpham") or '').strip()
        if not code:
            continue
        pname = (p.get(f"{PREFIX}tensanpham") or '').strip()
        ploai = (p.get(f"{PREFIX}loai") or '').strip()
        pbrand = (p.get(f"{PREFIX}thuonghieu") or '').strip()
        if loai and ploai != loai:
            continue
        if thuonghieu and pbrand != thuonghieu:
            continue
        if ma and tensp:
            if (ma.lower() not in code.lower()) and (tensp.lower() not in pname.lower()):
                continue
        else:
            if ma and (ma.lower() not in code.lower()):
                continue
            if tensp and (tensp.lower() not in pname.lower()):
                continue
        if serial_code and code != serial_code:
            continue
        allowed_codes.add(code)
    if not (ma or tensp or loai or thuonghieu or serial_code):
        allowed_codes = { (p.get(f"{PREFIX}masanpham") or '').strip() for p in all_prods if (p.get(f"{PREFIX}masanpham") or '').strip() }
    return {
        'allowed_codes': allowed_codes,
        'serial_code': serial_code,
        'loai_options': loai_options,
        'brand_options': brand_options,
        'prod_meta': prod_meta,
    }

def _resolve_special_dest(frm_region: str, kind: str) -> tuple[str, str | None]:
    """Resolve destination warehouse for special flows (DEMO/MUON) based on source region.
    Returns (code, id) if found, else ('', None).
    Tries common makho patterns: '<REGION>-KIND', 'KHO-<REGION>-KIND', 'KHO-KIND', 'KHO_KIND', 'KIND'.
    """
    region = (frm_region or '').strip().upper()
    kindu = (kind or '').strip().upper()
    if kindu not in {'DEMO','MUON'}:
        return '', None
    # Build candidate patterns. If region is provided, prefer region-scoped names first.
    candidates = []
    if region:
        candidates.extend([
            f"{region}-{kindu}",
            f"KHO-{region}-{kindu}",
            f"{region}_{kindu}",
        ])
    candidates.extend([
        f"KHO-{kindu}",
        f"KHO_{kindu}",
        f"{kindu}",
    ])
    for mk in candidates:
        try:
            rows = dv_list(SETS['warehouse'], top=1, filter_q=f"{PREFIX}makho eq '{mk}'")
        except Exception:
            rows = []
        if rows:
            r = rows[0]
            return (str(r.get(f"{PREFIX}makho") or '').strip(), r.get(f"{PREFIX}warehouseid"))
    # As a broader fallback, try contains search by name for the kind and region
    try:
        allw = dv_list(SETS['warehouse'], top=1000)
    except Exception:
        allw = []
    for r in allw:
        mk = str(r.get(f"{PREFIX}makho") or '').upper()
        nm = str(r.get(f"{PREFIX}tenkho") or '').upper()
        # match by kind anywhere in code or name; if region provided prefer matching region too
        if (kindu in mk or kindu in nm):
            if not region or (region in mk or region in nm or not any(x in mk for x in ('HN','DN','HCM'))):
                return (str(r.get(f"{PREFIX}makho") or '').strip(), r.get(f"{PREFIX}warehouseid"))
    return '', None


def _resolve_main_warehouse(region: str) -> tuple[str, str | None]:
    """Return the main warehouse (code, id) for a given region (HN/DN/HCM).

    Prefers warehouses whose code contains the region and which are not DEMO/MUON.
    """
    r = (region or '').strip().upper()
    if not r:
        return '', None
    try:
        allw = dv_list_all(SETS['warehouse'])
    except Exception:
        try:
            allw = dv_list(SETS['warehouse'], top=1000)
        except Exception:
            allw = []
    # prefer exact region patterns first
    for w in allw:
        mk = (w.get(f"{PREFIX}makho") or '').upper()
        kv = (w.get(f"{PREFIX}khuvuc") or '').upper()
        if r in mk and 'DEMO' not in mk and 'MUON' not in mk:
            return (w.get(f"{PREFIX}makho") or '').strip(), w.get(f"{PREFIX}warehouseid")
        if kv == r and 'DEMO' not in mk and 'MUON' not in mk:
            return (w.get(f"{PREFIX}makho") or '').strip(), w.get(f"{PREFIX}warehouseid")
    # fallback: any warehouse containing region and not DEMO/MUON
    for w in allw:
        mk = (w.get(f"{PREFIX}makho") or '').upper()
        if r in mk and 'DEMO' not in mk and 'MUON' not in mk:
            return (w.get(f"{PREFIX}makho") or '').strip(), w.get(f"{PREFIX}warehouseid")
    return '', None

def _fmt_customer_display(val: str) -> str:
    v = (val or '').strip()
    if not v:
        return ''
    if ' - ' in v:
        return v
    try:
        row = None
        rows = dv_list(SETS['customer'], top=1, filter_q=f"{PREFIX}makhachhang eq '{v}'")
        if rows:
            row = rows[0]
        if not row:
            allc = dv_list_all(SETS['customer'])
            vlow = v.lower()
            for r in allc:
                code = str(r.get(f"{PREFIX}makhachhang") or '').strip()
                if code.lower() == vlow:
                    row = r
                    break
        if row:
            code = (row.get(f"{PREFIX}makhachhang") or '').strip()
            name = (row.get(f"{PREFIX}tenkhachhang") or '').strip()
            return f"{code} - {name}" if code and name else (name or code or v)
        return v
    except Exception:
        return v

def _append_kh_tag(note_txt: str, cust_val: str) -> str:
    disp = _fmt_customer_display(cust_val)
    if not disp:
        return note_txt
    low = (note_txt or '').lower()
    if 'kh:' in low:
        return note_txt
    sep = ' | ' if (note_txt or '').strip() else ''
    return f"{note_txt}{sep}KH: {disp}"

def _extract_customer_from_note(note_txt: str) -> str:
    """Best-effort parse customer info from a note containing 'KH: ...'."""
    if not note_txt:
        return ''
    try:
        raw = str(note_txt)
    except Exception:
        raw = note_txt
    low = raw.lower()
    key = 'kh:'
    if key not in low:
        return ''
    idx = low.index(key) + len(key)
    tail = raw[idx:].strip()
    if '|' in tail:
        tail = tail.split('|', 1)[0].strip()
    return tail

def _lookup_warranty_context(serial: str) -> dict:
    serial_val = (serial or '').strip()
    info = {
        'serial': serial_val,
        'ma': '',
        'product_name': '',
        'customer': '',
        'warehouse': '',
        'last_timestamp': '',
        'last_timestamp_human': '',
    }
    if not serial_val:
        return info
    try:
        srows = dv_list(SETS['serial'], top=1, filter_q=f"{PREFIX}serial eq '{serial_val}'")
    except Exception:
        srows = []
    if srows:
        info['ma'] = (srows[0].get(f"{PREFIX}masanpham") or '').strip()
        info['warehouse'] = (srows[0].get(f"{PREFIX}warehouse") or '').strip()
    if info['ma']:
        try:
            prows = dv_list(SETS['product'], top=1, filter_q=f"{PREFIX}masanpham eq '{info['ma']}'")
        except Exception:
            prows = []
        if prows:
            info['product_name'] = (prows[0].get(f"{PREFIX}tensanpham") or '').strip()
    try:
        exps = dv_list(SETS['export'], top=1, filter_q=f"{PREFIX}serial eq '{serial_val}'", orderby=f"{PREFIX}timestamp desc")
    except Exception:
        exps = []
    if exps:
        note = exps[0].get(f"{PREFIX}note") or ''
        info['customer'] = (exps[0].get(f"{PREFIX}customer") or '').strip() or _extract_customer_from_note(note)
        ts = exps[0].get(f"{PREFIX}timestamp") or exps[0].get('createdon')
        if ts:
            info['last_timestamp'] = ts
            info['last_timestamp_human'] = jinja_fmt_dt(ts)
    return info

def _strip_accents(s: str) -> str:
    try:
        nf = unicodedata.normalize('NFKD', s)
        return ''.join(ch for ch in nf if not unicodedata.combining(ch))
    except Exception:
        return s

def _canon_customer_header(h: str) -> str:
    """Map various Vietnamese/ASCII header variants to canonical keys.
    Canonical keys: makhachhang, tenkhachhang, nguoilienhe1, sdt1, nguoilienhe2, sdt2, diachi, diachigiaohang
    """
    if not h:
        return ''
    base = _strip_accents(h).lower()
    for ch in [' ', '\\t', '-', '.', ',', ';', ':', '/', '\\']:
        base = base.replace(ch, '')
    # common patterns
    if base in ('mkh', 'makh', 'ma', 'ma_kh') or 'makhach' in base or ('ma' in base and 'khach' in base):
        return 'makhachhang'
    if base in ('ten', 'tenkh', 'ten_kh') or ('ten' in base and 'khach' in base):
        return 'tenkhachhang'
    if base in ('lh1', 'lienhe1', 'nguoilienhe1', 'nguoi_lien_he1', 'nguoilienhe_1'):
        return 'nguoilienhe1'
    if base in ('lh2', 'lienhe2', 'nguoilienhe2', 'nguoi_lien_he2', 'nguoilienhe_2'):
        return 'nguoilienhe2'
    if base in ('sdt1', 'sodienthoai1', 'so_dt1', 'dt1') or ('sdt' in base and '1' in base):
        return 'sdt1'
    if base in ('sdt2', 'sodienthoai2', 'so_dt2', 'dt2') or ('sdt' in base and '2' in base):
        return 'sdt2'
    if base.startswith('diachigiaohang') or base in ('giaohang','diachigh'):
        return 'diachigiaohang'
    if base.startswith('diachi'):
        return 'diachi'
    # exact canonical
    if base in ('makhachhang','tenkhachhang','diachi','diachigiaohang','nguoilienhe1','nguoilienhe2','sdt1','sdt2'):
        return base
    return base

def _default_warehouses_seed():
    """Return default warehouses list (code, name, region) aligned with Dataverse setup.
    Attempts to load from warehouses_seeds.json if present; otherwise returns a sensible default.
    Each item: { 'makho': str, 'tenkho': str, 'khuvuc': str }
    """
    try:
        import json
        path = os.path.join(os.path.dirname(__file__), 'warehouses_seeds.json')
        if os.path.exists(path):
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                items = []
                for it in data or []:
                    items.append({
                        'makho': (it.get('makho') or '').strip(),
                        'tenkho': (it.get('tenkho') or '').strip(),
                        'khuvuc': (it.get('khuvuc') or '').strip(),
                    })
                return [x for x in items if x['makho'] and x['tenkho']]
    except Exception:
        pass
    # Fallback defaults
    return [
        {'makho': 'KHO-HCM', 'tenkho': 'Kho Hồ Chí Minh', 'khuvuc': 'HCM'},
        {'makho': 'KHO-HN',  'tenkho': 'Kho Hà Nội',      'khuvuc': 'HN'},
        {'makho': 'KHO-DN',  'tenkho': 'Kho Đà Nẵng',     'khuvuc': 'DN'},
    ]


@app.route('/')
@login_required
def index():
    # quick counts (best-effort)
    try:
        prods = dv_list(SETS['product'], top=100)
        serials = dv_list(SETS['serial'], top=100)
        stocks = dv_list(SETS['stock'], top=100)
    except Exception:
        prods, serials, stocks = [], [], []
    return render_template('index.html', prods_count=len(prods), serials_count=len(serials), stocks_count=len(stocks))


@app.route('/products', methods=['GET', 'POST'])
@login_required
def products():
    if request.method == 'POST':
        if not _has_permission('products', 'edit'):
            flash('Bạn không có quyền chỉnh sửa sản phẩm', 'error')
            return redirect(url_for('products'))
        ma = (request.form.get('ma') or '').strip()
        ten = (request.form.get('ten') or '').strip()
        # Cho phép vừa chọn từ danh sách (datalist/select) vừa gõ mới
        # Ưu tiên giá trị đã gõ (loai, thuonghieu), fallback sang *_select nếu có
        loai = (request.form.get('loai') or request.form.get('loai_select') or '').strip()
        thuonghieu = (request.form.get('thuonghieu') or request.form.get('thuonghieu_select') or '').strip()
        donvi = (request.form.get('donvi') or '').strip()
        if not ma or not ten:
            flash('Vui lòng nhập Mã SP và Tên SP', 'error')
            return redirect(url_for('products'))
        try:
            dv_create(SETS['product'], {
                f"{PREFIX}masanpham": ma,
                f"{PREFIX}tensanpham": ten,
                f"{PREFIX}loai": loai,
                f"{PREFIX}thuonghieu": thuonghieu,
                f"{PREFIX}donvi": donvi,
            })
            flash('Đã tạo sản phẩm', 'info')
        except Exception as e:
            flash(f'Lỗi: {e}', 'error')
        return redirect(url_for('products'))
    q = (request.args.get('q') or '').strip()
    ma_q = (request.args.get('ma_q') or '').strip()
    try:
        page = max(1, int(request.args.get('page') or '1'))
    except Exception:
        page = 1
    page_size = 50
    try:
        all_products = dv_list_all(SETS['product'], orderby=f"{PREFIX}masanpham asc")
    except Exception:
        all_products = []

    filtered = all_products
    if ma_q:
        target = ma_q.strip().lower()
        filtered = [r for r in all_products if (str(r.get(f"{PREFIX}masanpham") or '').strip().lower() == target)]
    elif q:
        needle = q.lower()
        filtered = [
            r for r in all_products
            if (needle in str(r.get(f"{PREFIX}masanpham") or '').lower()) or (needle in str(r.get(f"{PREFIX}tensanpham") or '').lower())
        ]

    total = len(filtered)
    total_pages = max(1, (total + page_size - 1) // page_size) if total else 1
    if page > total_pages:
        page = total_pages
    start = (page - 1) * page_size
    end = start + page_size
    rows = filtered[start:end]
    showing_from = start + 1 if total else 0
    showing_to = min(end, total) if total else 0
    page_numbers = list(range(max(1, page - 2), min(total_pages, page + 2) + 1))

    # tập hợp sẵn danh sách loại/thuơng hiệu hiện có để hiển thị trong dropdown
    types = sorted({(r.get(f"{PREFIX}loai") or '').strip() for r in all_products if (r.get(f"{PREFIX}loai") or '').strip()})
    brands = sorted({(r.get(f"{PREFIX}thuonghieu") or '').strip() for r in all_products if (r.get(f"{PREFIX}thuonghieu") or '').strip()})
    return render_template('products.html',
                           rows=rows,
                           q=q,
                           ma_q=ma_q,
                           page=page,
                           page_size=page_size,
                           total=total,
                           total_pages=total_pages,
                           showing_from=showing_from,
                           showing_to=showing_to,
                           page_numbers=page_numbers,
                           PREFIX=PREFIX,
                           types=types,
                           brands=brands,
                           search_applied=bool(q or ma_q))

@app.post('/products/<gid>/update')
@login_required
def product_update(gid: str):
    ma = (request.form.get('ma') or '').strip()
    ten = (request.form.get('ten') or '').strip()
    # Accept either typed value or selected value from the dropdown (loai_select / thuonghieu_select)
    loai = (request.form.get('loai') or request.form.get('loai_select') or '').strip()
    thuonghieu = (request.form.get('thuonghieu') or request.form.get('thuonghieu_select') or '').strip()
    donvi = (request.form.get('donvi') or '').strip()
    payload = {}
    if ma:
        payload[f"{PREFIX}masanpham"] = ma
    if ten:
        payload[f"{PREFIX}tensanpham"] = ten
    payload[f"{PREFIX}loai"] = loai
    payload[f"{PREFIX}thuonghieu"] = thuonghieu
    payload[f"{PREFIX}donvi"] = donvi
    try:
        dv_update(SETS['product'], gid, payload)
        flash('Đã cập nhật sản phẩm', 'info')
    except Exception as e:
        flash(f'Lỗi: {e}', 'error')
    return redirect(url_for('products'))

@app.post('/products/<gid>/delete')
@login_required
def product_delete(gid: str):
    if not _is_admin_user():
        flash('Bạn không có quyền xóa sản phẩm', 'error')
        return redirect(url_for('products'))
    try:
        # Guard: prevent delete when product is referenced by serials or stock
        code = None
        try:
            rowp = dv_list(SETS['product'], top=1, filter_q=f"{PREFIX}productid eq '{gid}'")
            if rowp:
                code = (rowp[0].get(f"{PREFIX}masanpham") or '').strip()
        except Exception:
            code = None
        if code:
            has_serial = dv_list(SETS['serial'], top=1, filter_q=f"{PREFIX}masanpham eq '{code}'")
            has_stock = dv_list(SETS['stock'], top=1, filter_q=f"{PREFIX}masanpham eq '{code}'")
            if (has_serial and len(has_serial) > 0) or (has_stock and len(has_stock) > 0):
                flash('Không thể xóa sản phẩm vì còn Serial hoặc Tồn kho liên quan', 'error')
                return redirect(url_for('products'))
        ok = dv_delete(SETS['product'], gid)
        if ok:
            flash('Đã xóa sản phẩm', 'info')
        else:
            flash('Không tìm thấy sản phẩm để xóa', 'error')
    except Exception as e:
        flash(f'Lỗi khi xóa: {e}', 'error')
    return redirect(url_for('products'))


@app.route('/import', methods=['GET', 'POST'])
@login_required
def import_serials():
    if request.method == 'POST':
        ma = (request.form.get('ma') or '').strip()
        wh_raw = (request.form.get('wh') or '').strip()
        wh_code, wh_id, _wrow = _resolve_warehouse(wh_raw)
        serials = (request.form.get('serials') or '').strip()
        # optional file upload to populate serials
        try:
            fobj = request.files.get('serial_file')
            if fobj and getattr(fobj, 'filename', ''):
                data = fobj.read()
                try:
                    txt = data.decode('utf-8')
                except Exception:
                    try:
                        txt = data.decode('utf-16')
                    except Exception:
                        txt = data.decode('latin-1', errors='ignore')
                if ('\n' not in txt) and (',' in txt):
                    serials = '\n'.join([t.strip() for t in txt.split(',') if t.strip()])
                else:
                    serials = txt
        except Exception:
            pass
        qty = (request.form.get('qty') or '').strip()
        if not (ma and wh_code and (serials or qty)):
            flash('Vui lòng nhập đủ Mã SP, Kho, và Serial hoặc Số lượng', 'error')
            return redirect(url_for('import_serials'))
        now = now_iso()
        note_params: dict[str, str] = {}
        try:
            if serials:
                # Build list and validate
                items = [s.strip() for s in serials.splitlines() if s.strip()]
                items_norm = [s.upper() for s in items]
                # 1) Quantity must equal number of serials if provided
                if qty:
                    try:
                        qn = int(qty)
                    except Exception:
                        flash('Số lượng không hợp lệ', 'error')
                        return redirect(url_for('import_serials'))
                    if qn != len(items):
                        flash('Đã bỏ qua giá trị Số lượng vì danh sách serial đã được cung cấp. Hệ thống sẽ tự đếm.', 'warning')
                qty = ''  # rely on serial count
                # 2) No duplicates within the provided list (case-insensitive)
                seen = set()
                dup_in_list_idx = [i for i, sn in enumerate(items_norm) if (sn in seen) or (seen.add(sn) or False)]
                if dup_in_list_idx:
                    samples = [items[i] for i in dup_in_list_idx[:10]]
                    flash(f'Có serial trùng lặp trong danh sách: {", ".join(samples)}...', 'error')
                    return redirect(url_for('import_serials'))
                # 3) No duplicates already in serial table (global, any product or status)
                try:
                    existing = dv_list_all(SETS['serial'])
                except Exception:
                    existing = []
                existing_set = {str((r.get(f"{PREFIX}serial") or '')).strip().upper() for r in existing}
                dup_in_db_idx = [i for i, sn in enumerate(items_norm) if sn in existing_set]
                skipped_existing = []
                if dup_in_db_idx:
                    skipped_existing = [items[i] for i in dup_in_db_idx]
                    dup_norms = {items_norm[i] for i in dup_in_db_idx}
                    filtered = [(orig, norm) for orig, norm in zip(items, items_norm) if norm not in dup_norms]
                    items = [orig for orig, _ in filtered]
                    items_norm = [norm for _, norm in filtered]
                    sample_msg = ', '.join(skipped_existing[:10])
                    more = '...' if len(skipped_existing) > 10 else ''
                    flash(f'Bỏ qua {len(skipped_existing)} serial đã tồn tại: {sample_msg}{more}', 'warning')
                if not items:
                    flash('Không có serial mới sau khi loại bỏ serial trùng.', 'warning')
                    return redirect(url_for('import_serials'))
                # Passed validation: create all
                ok, fail = 0, 0
                for s in items:
                    try:
                        dv_create(SETS['serial'], {
                            f"{PREFIX}masanpham": ma,
                            f"{PREFIX}serial": s,
                            f"{PREFIX}warehouse": wh_code,
                            f"{PREFIX}warehouseid": wh_id,
                            f"{PREFIX}ngaynhap": now,
                        })
                        # tăng tồn kho theo serial nhập
                        try:
                            SQLB.adjust_stock(ma, wh_code, +1)
                        except Exception:
                            pass
                        ok += 1
                    except Exception:
                        fail += 1
                flash(f'Đã nhập {ok} serial, lỗi {fail}', 'info')
                if ok > 0:
                    note_params = {
                        'note_ma': ma,
                        'note_wh': wh_code,
                        'note_qty': str(ok),
                        'note_ts': now,
                        'note_serial': '1',
                    }
            else:
                # quantity-only: update/create stock row (simple merge)
                try:
                    qty_val = int(qty)
                except Exception:
                    flash('Số lượng không hợp lệ', 'error')
                    return redirect(url_for('import_serials'))
                if qty_val <= 0:
                    flash('Số lượng phải lớn hơn 0', 'error')
                    return redirect(url_for('import_serials'))
                try:
                    # find existing stock
                    rows = dv_list(SETS['stock'], top=1, filter_q=f"{PREFIX}masanpham eq '{ma}' and {PREFIX}warehouse eq '{wh_code}'")
                except Exception:
                    rows = []
                if rows:
                    row = rows[0]
                    guid = row.get(f"{PREFIX}stockbalancetid") or row.get('id')
                    curr = int(row.get(f"{PREFIX}soluongton") or 0)
                    newv = curr + qty_val
                    dv_update(SETS['stock'], guid, {f"{PREFIX}soluongton": newv})
                    flash(f'Đã cộng {qty_val}. Tồn hiện tại: {newv}', 'info')
                else:
                    dv_create(SETS['stock'], {
                        f"{PREFIX}masanpham": ma,
                        f"{PREFIX}warehouse": wh_code,
                        f"{PREFIX}warehouseid": wh_id,
                        f"{PREFIX}soluongton": qty_val,
                    })
                    flash(f'Đã tạo dòng tồn kho mới: {ma} @ {wh_code} = {qty_val}', 'info')
                note_params = {
                    'note_ma': ma,
                    'note_wh': wh_code,
                    'note_qty': str(qty_val),
                    'note_ts': now,
                    'note_serial': '0',
                }
        except Exception as e:
            flash(f'Lỗi: {e}', 'error')
        if note_params:
            note_params['open_import_note'] = '1'
            return redirect(url_for('import_serials', **note_params))
        return redirect(url_for('import_serials'))
    # GET: show form with warehouse list and product taxonomy filters
    loai = (request.args.get('loai') or '').strip()
    thuonghieu = (request.args.get('thuonghieu') or '').strip()
    try:
        warehouses = dv_list(SETS['warehouse'], top=1000, orderby=f"{PREFIX}makho asc")
    except Exception:
        warehouses = []
    # Chỉ cho phép nhập hàng vào kho chính (không DEMO/MƯỢN)
    try:
        filtered = []
        for w in warehouses:
            code = (w.get(f"{PREFIX}makho") or '').strip()
            if not code:
                continue
            code_upper = code.upper()
            if 'DEMO' in code_upper or 'MUON' in code_upper or 'MƯỢN' in code_upper:
                continue
            filtered.append(w)
        warehouses = filtered
    except Exception:
        pass
    try:
        products = dv_list(SETS['product'], top=1000, orderby=f"{PREFIX}masanpham asc")
    except Exception:
        products = []
    # Build options similar to Serials page, enforcing hierarchy: brand within loại
    loai_options = sorted({ (p.get(f"{PREFIX}loai") or '').strip() for p in products if (p.get(f"{PREFIX}loai") or '').strip() })
    _prods_for_brand = [p for p in products if ((p.get(f"{PREFIX}loai") or '').strip() == loai)] if loai else products
    brand_options = sorted({ (p.get(f"{PREFIX}thuonghieu") or '').strip() for p in _prods_for_brand if (p.get(f"{PREFIX}thuonghieu") or '').strip() })
    if thuonghieu and thuonghieu not in brand_options:
        thuonghieu = ''
    ma_options = []
    for p in products:
        code = (p.get(f"{PREFIX}masanpham") or '').strip()
        name = (p.get(f"{PREFIX}tensanpham") or '').strip()
        if not code:
            continue
        if loai and (p.get(f"{PREFIX}loai") or '').strip() != loai:
            continue
        if thuonghieu and (p.get(f"{PREFIX}thuonghieu") or '').strip() != thuonghieu:
            continue
        ma_options.append((code, name))
    ma_options.sort(key=lambda x: (x[0] or ''))
    note_ts = (request.args.get('note_ts') or '').strip()
    note_ma = (request.args.get('note_ma') or '').strip()
    note_wh = (request.args.get('note_wh') or '').strip()
    note_qty = (request.args.get('note_qty') or '').strip()
    note_serial = (request.args.get('note_serial') or '').strip()
    open_import_note = (request.args.get('open_import_note') or '').strip() == '1'
    import_note_ctx = {'shouldOpen': False, 'query': {}}
    if open_import_note and note_ts and note_ma and note_wh:
        import_note_ctx = {
            'shouldOpen': True,
            'query': {
                'ts': note_ts,
                'ma': note_ma,
                'wh': note_wh,
                'qty': note_qty,
                'serial_mode': note_serial or '0',
            },
        }
    return render_template('import.html',
                           warehouses=warehouses,
                           products=products,
                           ma_options=ma_options,
                           loai_options=loai_options,
                           brand_options=brand_options,
                           loai=loai,
                           thuonghieu=thuonghieu,
                           PREFIX=PREFIX,
                           import_note_ctx=import_note_ctx)


@app.route('/import_note')
@login_required
def import_note():
    ts = (request.args.get('ts') or '').strip()
    ma = (request.args.get('ma') or '').strip()
    wh = (request.args.get('wh') or '').strip()
    qty_raw = (request.args.get('qty') or '0').strip()
    serial_mode = (request.args.get('serial_mode') or '').strip()
    if not (ts and ma and wh):
        flash('Thiếu tham số để in phiếu nhập', 'error')
        return redirect(url_for('import_serials'))
    try:
        qty = int(qty_raw)
    except Exception:
        qty = 0
    if qty < 0:
        qty = 0
    try:
        if ts.endswith('Z'):
            dtd = datetime.strptime(ts, '%Y-%m-%dT%H:%M:%SZ')
        else:
            dtd = datetime.fromisoformat(ts)
        dmy = dtd.strftime('%d/%m/%Y')
        hm = dtd.strftime('%H:%M')
    except Exception:
        dmy = ts
        hm = ''
    try:
        docno = ''.join(ch for ch in ts if ch.isdigit()) or ts
    except Exception:
        docno = ts
    product_row = None
    try:
        prows = dv_list(SETS['product'], top=1, filter_q=f"{PREFIX}masanpham eq '{ma}'")
        if prows:
            product_row = prows[0]
    except Exception:
        product_row = None
    product_name = ''
    product_unit = ''
    product_brand = ''
    product_type = ''
    if product_row:
        product_name = (product_row.get(f"{PREFIX}tensanpham") or '').strip()
        product_unit = (product_row.get(f"{PREFIX}donvi") or '').strip()
        product_brand = (product_row.get(f"{PREFIX}thuonghieu") or '').strip()
        product_type = (product_row.get(f"{PREFIX}loai") or '').strip()
    wh_name = ''
    try:
        wrows = dv_list(SETS['warehouse'], top=1, filter_q=f"{PREFIX}makho eq '{wh}'")
        if wrows:
            wh_name = (wrows[0].get(f"{PREFIX}tenkho") or '').strip()
    except Exception:
        wh_name = ''
    wh_display = f"{wh} - {wh_name}" if wh_name else wh
    serials = []
    try:
        filter_q = f"{PREFIX}masanpham eq '{ma}' and {PREFIX}warehouse eq '{wh}' and {PREFIX}ngaynhap eq '{ts}'"
        serial_rows = dv_list_all(SETS['serial'], filter_q=filter_q)
    except Exception:
        serial_rows = []
    for row in serial_rows:
        val = (row.get(f"{PREFIX}serial") or '').strip()
        if val:
            serials.append(val)
    serials = sorted(serials)
    serial_count = len(serials)
    mode = serial_mode or ('1' if serial_count else '0')
    company_name = os.getenv('COMPANY_NAME', '')
    company_addr = os.getenv('COMPANY_ADDRESS', '')
    company_phone = os.getenv('COMPANY_PHONE', '')
    try:
        brand_name = (company_name.split(' ')[0].lower() if company_name else 'multimex')
    except Exception:
        brand_name = 'multimex'
    prepared_by = ''
    try:
        prepared_by = getattr(current_user, 'username', '') or current_user.get_id() or ''
    except Exception:
        prepared_by = ''
    return render_template(
        'import_note.html',
        ts=ts,
        dmy=dmy,
        hm=hm,
        docno=docno,
        ma=ma,
        product_name=product_name,
        product_unit=product_unit,
        product_brand=product_brand,
        product_type=product_type,
        qty=qty,
        serials=serials,
        serial_count=serial_count,
        serial_mode=mode,
        warehouse_code=wh,
        warehouse_name=wh_name,
        warehouse_display=wh_display,
        prepared_by=prepared_by,
        company_name=company_name,
        company_addr=company_addr,
        company_phone=company_phone,
        brand_name=brand_name,
        PREFIX=PREFIX,
    )


@app.route('/export', methods=['GET', 'POST'])
@login_required
def export_serials():
    if request.method == 'POST':
        # Common fields
        wh_raw = (request.form.get('wh') or '').strip()
        wh_code, wh_id, _wrow = _resolve_warehouse(wh_raw)
        note = (request.form.get('note') or '').strip()
        customer = (request.form.get('customer') or '').strip()
        # Editable customer fields (optional)
        cust_contact_edit = (request.form.get('cust_contact_edit') or '').strip()
        cust_phone_edit = (request.form.get('cust_phone_edit') or '').strip()
        cust_ship_edit = (request.form.get('cust_ship_edit') or '').strip()
        # Extract customer code for redirect/printing
        cust_code = ''
        if customer:
            val = customer.strip()
            if ' - ' in val:
                cust_code = val.split(' - ', 1)[0].strip()
            else:
                cust_code = val
        if customer:
            note = _append_kh_tag(note, customer)
        # If customer edit fields provided, update the customer record first (best-effort)
        try:
            if cust_code and (cust_contact_edit or cust_phone_edit or cust_ship_edit):
                rows_c = dv_list(SETS['customer'], top=1, filter_q=f"{PREFIX}makhachhang eq '{cust_code}'")
                if rows_c:
                    gid_c = rows_c[0].get(f"{PREFIX}customerid") or rows_c[0].get('id')
                    payload_c = {}
                    if cust_contact_edit:
                        payload_c[f"{PREFIX}nguoilienhe"] = cust_contact_edit
                    if cust_phone_edit:
                        payload_c[f"{PREFIX}sodienthoai"] = cust_phone_edit
                    if cust_ship_edit:
                        payload_c[f"{PREFIX}diachigiaohang"] = cust_ship_edit
                    if payload_c:
                        dv_update(SETS['customer'], gid_c, payload_c)
                        flash('Đã cập nhật thông tin khách hàng.', 'info')
        except Exception:
            # Do not block export if updating customer fails
            pass

        # Support both single-item and multi-item form submissions
        ma_list = request.form.getlist('ma[]') or request.form.getlist('ma')
        qty_list = request.form.getlist('qty[]') or request.form.getlist('qty')
        serials_list = request.form.getlist('serials[]') or request.form.getlist('serials')
        # Normalize to parallel arrays
        if not ma_list and not qty_list and not serials_list:
            flash('Vui lòng thêm ít nhất 1 dòng sản phẩm để xuất', 'error')
            return redirect(url_for('export_serials'))
        # If single values provided as scalars, wrap them
        if isinstance(ma_list, str):
            ma_list = [ma_list]
        if isinstance(qty_list, str):
            qty_list = [qty_list]
        if isinstance(serials_list, str):
            serials_list = [serials_list]
        # Pad lists to same length
        n = max(len(ma_list), len(qty_list), len(serials_list))
        ma_list = (ma_list + ['']*n)[:n]
        qty_list = (qty_list + ['']*n)[:n]
        serials_list = (serials_list + ['']*n)[:n]
        if not wh_code:
            flash('Vui lòng chọn Kho xuất', 'error')
            return redirect(url_for('export_serials'))

        now = now_iso()

        def process_one(ma: str, qty: str, serials: str) -> tuple[int, int]:
            """Return (ok, fail) for this line."""
            ma = (ma or '').strip()
            qty = (qty or '').strip()
            serials = (serials or '').strip()
            if not ma:
                # If serials provided but product code missing, try resolve product from first serial
                if serials:
                    try:
                        first = next((s.strip() for s in serials.splitlines() if s.strip()), '')
                    except Exception:
                        first = ''
                    if first:
                        try:
                            srow = dv_list(SETS['serial'], top=1, filter_q=f"{PREFIX}serial eq '{first}'")
                        except Exception:
                            srow = []
                        if srow:
                            ma = (srow[0].get(f"{PREFIX}masanpham") or '').strip()
                if not ma:
                    return (0, 0)  # skip when still unknown
            # Prefer serial-based export; otherwise quantity-only
            if serials:
                items = [s.strip() for s in serials.splitlines() if s.strip()]
                items_norm = [s.upper() for s in items]
                # Quantity must match count of serials when provided
                if qty:
                    try:
                        qn = int(qty)
                    except Exception:
                        return (0, 1)
                    if qn != len(items):
                        return (0, 1)
                # Validate duplicates within list
                seen = set()
                dup_idx = [i for i, sn in enumerate(items_norm) if (sn in seen) or (seen.add(sn) or False)]
                if dup_idx:
                    return (0, len(items))
                # Validate exist + not yet exported for this product
                try:
                    existing = dv_list_all(SETS['serial'], filter_q=f"{PREFIX}masanpham eq '{ma}'") if ma else dv_list_all(SETS['serial'])
                except Exception:
                    existing = []
                existing_set = {str((r.get(f"{PREFIX}serial") or '')).strip().upper()
                                 for r in existing
                                 if not (r.get(f"{PREFIX}ngayxuat") or '').strip()}
                not_found = [items[i] for i, sn in enumerate(items_norm) if sn not in existing_set]
                if not_found:
                    return (0, len(not_found))
                # Enforce all serials map to the same product code
                try:
                    serial_rows = [r for r in existing if str((r.get(f"{PREFIX}serial") or '')).strip().upper() in set(items_norm)]
                    codes_seen = { (r.get(f"{PREFIX}masanpham") or '').strip() for r in serial_rows }
                    if len(codes_seen) > 1:
                        return (0, len(items))
                    if not ma and codes_seen:
                        ma = next(iter(codes_seen))
                except Exception:
                    pass
                ok = fail = 0
                for s in items:
                    try:
                        rows = dv_list(SETS['serial'], top=1, filter_q=f"{PREFIX}masanpham eq '{ma}' and {PREFIX}serial eq '{s}'")
                        if rows:
                            guid = rows[0].get(f"{PREFIX}serialid") or rows[0].get('id')
                            dv_update(SETS['serial'], guid, {f"{PREFIX}ngayxuat": now})
                            # adjust stock (use serial's current warehouse when possible)
                            src_wh = rows[0].get(f"{PREFIX}warehouse")
                            if not src_wh:
                                sid = rows[0].get(f"{PREFIX}warehouseid")
                                if sid:
                                    s_code, _sid, _ = _resolve_warehouse(sid)
                                    src_wh = s_code or wh_code
                            src_wh = src_wh or wh_code
                            try:
                                if src_wh:
                                    SQLB.adjust_stock(ma, src_wh, -1)
                            except Exception:
                                pass
                        dv_create(SETS['export'], {
                            f"{PREFIX}exportlogname": f"EXP-{ma}-{now}",
                            f"{PREFIX}timestamp": now,
                            f"{PREFIX}masanpham": ma,
                            f"{PREFIX}serial": s,
                            f"{PREFIX}warehousefrom": wh_code,
                            f"{PREFIX}note": note,
                            f"{PREFIX}quantity": 1,
                        })
                        ok += 1
                    except Exception:
                        fail += 1
                return (ok, fail)
            else:
                # quantity-only
                try:
                    need = int(qty)
                except Exception:
                    return (0, 1)
                rows = dv_list(SETS['stock'], top=1, filter_q=f"{PREFIX}masanpham eq '{ma}' and {PREFIX}warehouse eq '{wh_code}'")
                curr = int(rows[0].get(f"{PREFIX}soluongton") or 0) if rows else 0
                if curr < need:
                    return (0, 1)
                if rows:
                    guid = rows[0].get(f"{PREFIX}stockbalancetid") or rows[0].get('id')
                    dv_update(SETS['stock'], guid, {f"{PREFIX}soluongton": curr - need})
                dv_create(SETS['export'], {
                    f"{PREFIX}exportlogname": f"EXPQ-{ma}-{now}",
                    f"{PREFIX}timestamp": now,
                    f"{PREFIX}masanpham": ma,
                    f"{PREFIX}warehousefrom": wh_code,
                    f"{PREFIX}note": note,
                    f"{PREFIX}quantity": need,
                })
                return (need, 0)

        total_ok = total_fail = 0
        # iterate rows
        for ma, qty, serials in zip(ma_list, qty_list, serials_list):
            if not (ma or qty or serials):
                continue
            if not ma:
                total_fail += 1
                continue
            ok, fail = process_one(ma, qty, serials)
            total_ok += ok
            total_fail += fail
        if total_ok:
            flash(f'Đã xuất thành công {total_ok} dòng/serial. Lỗi: {total_fail}', 'info')
            # Only pass specific product filter to biên bản khi chỉ có 1 mã trong lô
            non_empty_codes = [(m or '').strip() for m in ma_list if (m or '').strip()]
            unique_codes = list(dict.fromkeys(non_empty_codes))  # preserve order
            redirect_args = {'ts': now, 'cust': cust_code, 'open': '1'}
            if len(unique_codes) == 1:
                redirect_args['ma'] = unique_codes[0]
            return redirect(url_for('export_serials', **redirect_args))
        else:
            flash('Không có dòng nào được xuất (vui lòng kiểm tra dữ liệu nhập)', 'error')
            return redirect(url_for('export_serials'))
    # GET
    ts = (request.args.get('ts') or '').strip()
    cust = (request.args.get('cust') or '').strip()
    ma = (request.args.get('ma') or '').strip()
    ma_lower = ma.lower()
    open_flag = (request.args.get('open') or '').strip()
    try:
        warehouses = dv_list(SETS['warehouse'], top=1000, orderby=f"{PREFIX}makho asc")
    except Exception:
        warehouses = []
    # Chỉ cho phép xuất hàng từ kho chính (không DEMO/MƯỢN)
    try:
        filtered = []
        for w in warehouses:
            code = (w.get(f"{PREFIX}makho") or '').strip()
            if not code:
                continue
            code_upper = code.upper()
            if 'DEMO' in code_upper or 'MUON' in code_upper or 'MƯỢN' in code_upper:
                continue
            filtered.append(w)
        warehouses = filtered
    except Exception:
        pass
    try:
        customers = dv_list_all(SETS['customer'])
    except Exception:
        customers = []
    try:
        prods = dv_list(SETS['product'], top=1000, orderby=f"{PREFIX}masanpham asc")
    except Exception:
        prods = []
    # customers for selection
    try:
        customers = dv_list(SETS['customer'], top=1000, orderby=f"{PREFIX}makhachhang asc")
    except Exception:
        customers = []
    product_catalog = []
    loai_options = set()
    brand_options = set()
    for p in prods:
        code = (p.get(f"{PREFIX}masanpham") or '').strip()
        name = (p.get(f"{PREFIX}tensanpham") or '').strip()
        loai_val = (p.get(f"{PREFIX}loai") or '').strip()
        brand_val = (p.get(f"{PREFIX}thuonghieu") or '').strip()
        if not code:
            continue
        product_catalog.append({
            'code': code,
            'name': name,
            'loai': loai_val,
            'brand': brand_val,
        })
        if loai_val:
            loai_options.add(loai_val)
        if brand_val:
            brand_options.add(brand_val)
    product_catalog.sort(key=lambda x: x['code'] or '')
    loai_options = sorted(loai_options)
    brand_options = sorted(brand_options)
    return render_template('export.html', warehouses=warehouses, customers=customers,
                           product_catalog=product_catalog, loai_options=loai_options,
                           brand_options=brand_options, ts=ts, cust=cust,
                           open_flag=open_flag, ma=ma, PREFIX=PREFIX)

@app.route('/delivery_note')
@login_required
def delivery_note():
    ts = (request.args.get('ts') or '').strip()
    cust = (request.args.get('cust') or '').strip()
    ma_filter = (request.args.get('ma') or '').strip()
    if not ts:
        flash('Thiếu tham số thời gian xuất (ts)', 'error')
        return redirect(url_for('export_serials'))
    # Load export logs for that batch timestamp
    try:
        logs = dv_list_all(SETS['export'], filter_q=f"{PREFIX}timestamp eq '{ts}'")
    except Exception:
        logs = []
    if not logs:
        flash('Không tìm thấy dữ liệu xuất để in', 'error')
        return redirect(url_for('export_serials'))
    # Derive basic info (support multiple products in one batch)
    wh = logs[0].get(f"{PREFIX}warehousefrom") or ''
    note = logs[0].get(f"{PREFIX}note") or ''
    # Group by product code (optionally filter by a specific product code `ma`)
    items_map = {}
    for l in logs:
        code = (l.get(f"{PREFIX}masanpham") or '').strip()
        if ma_filter and code != ma_filter:
            continue
        qty_l = int(l.get(f"{PREFIX}quantity") or 0)
        ser = (l.get(f"{PREFIX}serial") or '').strip()
        if not code:
            code = '__UNKNOWN__'
        e = items_map.get(code) or {'ma': code, 'qty': 0, 'serials': []}
        e['qty'] += qty_l
        if ser:
            e['serials'].append(ser)
        items_map[code] = e
    # Fetch product names and units
    items = []
    total_qty = 0
    try:
        for code, e in items_map.items():
            pname = ''
            donvi = ''
            try:
                pr = dv_list(SETS['product'], top=1, filter_q=f"{PREFIX}masanpham eq '{code}'")
                if pr:
                    pname = pr[0].get(f"{PREFIX}tensanpham") or ''
                    donvi = pr[0].get(f"{PREFIX}donvi") or ''
            except Exception:
                pass
            items.append({
                'ma': code,
                'pname': pname,
                'donvi': donvi,
                'qty': e['qty'],
                'serials': e['serials'],
            })
            total_qty += e['qty']
    except Exception:
        pass
    # If user requested a specific ma but none found in the batch, notify and redirect
    if ma_filter and not items:
        flash('Không tìm thấy sản phẩm được chọn trong lô xuất để in', 'error')
        return redirect(url_for('export_serials'))
    # Format document date (dd/mm/YYYY) and a compact doc number
    try:
        # Support both legacy UTC 'Z' format and newer offset-aware ISO strings
        if ts.endswith('Z'):
            dtd = datetime.strptime(ts, '%Y-%m-%dT%H:%M:%SZ')
        else:
            # fromisoformat supports offsets like +07:00
            dtd = datetime.fromisoformat(ts)
        dmy = dtd.strftime('%d/%m/%Y')
    except Exception:
        dmy = ts
    # Build a compact doc number using only digits from the timestamp so both
    # '2025-11-12T15:04:05Z' and '2025-11-12T15:04:05+07:00' become comparable
    try:
        docno = ''.join(ch for ch in (ts or '') if ch.isdigit())
    except Exception:
        docno = (ts or '')
    # Customer lookup
    cust_row = None
    if cust:
        try:
            rows = dv_list(SETS['customer'], top=1, filter_q=f"{PREFIX}makhachhang eq '{cust}'")
            if rows:
                cust_row = rows[0]
        except Exception:
            cust_row = None
    # Resolve customer printable fields
    cust_name = ''
    cust_phone = ''
    cust_addr = ''
    cust_ship = ''
    try:
        if cust_row:
            cust_name = (cust_row.get(f"{PREFIX}tenkhachhang") or '').strip()
            cust_phone = (cust_row.get(f"{PREFIX}sodienthoai") or '').strip()
            cust_addr = (cust_row.get(f"{PREFIX}diachi") or '').strip()
            cust_ship = (cust_row.get(f"{PREFIX}diachigiaohang") or '').strip()
        else:
            # Fallback to code in title if name not found
            cust_name = cust
    except Exception:
        cust_name = cust or ''
    # Warehouse name
    wname = ''
    try:
        whs = dv_list(SETS['warehouse'], top=1, filter_q=f"{PREFIX}makho eq '{wh}'")
        if whs:
            wname = whs[0].get(f"{PREFIX}tenkho") or ''
    except Exception:
        pass
    wh_display = f"{wh} - {wname}" if wname else wh
    # Company info (optional via ENV)
    company_name = os.getenv('COMPANY_NAME', '')
    company_addr = os.getenv('COMPANY_ADDRESS', '')
    company_phone = os.getenv('COMPANY_PHONE', '')
    try:
        brand_name = (company_name.split(' ')[0].lower() if company_name else 'multimex')
    except Exception:
        brand_name = 'multimex'
    return render_template(
        'delivery_note.html',
        ts=ts,
        dmy=dmy,
        docno=docno,
        wh=wh,
        wname=wname,
        wh_display=wh_display,
        items=items,
        total_qty=total_qty,
        note=note,
        cust=cust,
        cust_row=cust_row,
        cust_name=cust_name,
        cust_phone=cust_phone,
        cust_addr=cust_addr,
        cust_ship=cust_ship,
        company_name=company_name,
        company_addr=company_addr,
        company_phone=company_phone,
        brand_name=brand_name,
        ma_filter=ma_filter,
        PREFIX=PREFIX,
    )


@app.route('/transfer', methods=['GET', 'POST'])
@login_required
def transfer_serials():
    if request.method == 'POST':
        frm_raw = (request.form.get('frm') or '').strip()
        to_raw = (request.form.get('to') or '').strip()
        frm_code, frm_id, _ = _resolve_warehouse(frm_raw)
        to_code, to_id, _ = _resolve_warehouse(to_raw)
        note = (request.form.get('note') or '').strip()
        # Only allow transfers between specific warehouses (regions)
        ALLOWED_REGIONS = {'HN', 'DN', 'HCM'}
        if not (frm_code and to_code):
            flash('Vui lòng chọn Kho đi và Kho đến', 'error')
            return redirect(url_for('transfer_serials'))
        frm_region = _region_from_code(frm_code)
        to_region = _region_from_code(to_code)
        if frm_region not in ALLOWED_REGIONS or to_region not in ALLOWED_REGIONS:
            flash('Chỉ cho phép điều chuyển giữa các kho HN, ĐN, HCM', 'error')
            return redirect(url_for('transfer_serials'))
        # Support multiple lines similar to export: arrays ma[], qty[], serials[]
        ma_list = request.form.getlist('ma[]') or request.form.getlist('ma')
        qty_list = request.form.getlist('qty[]') or request.form.getlist('qty')
        serials_list = request.form.getlist('serials[]') or request.form.getlist('serials')
        # Basic validations
        if frm_code == to_code:
            flash('Kho đi và Kho đến không được trùng nhau', 'error')
            return redirect(url_for('transfer_serials'))
        if not (ma_list or qty_list or serials_list):
            flash('Vui lòng thêm ít nhất 1 dòng sản phẩm để điều chuyển', 'error')
            return redirect(url_for('transfer_serials'))
        # Normalize lists
        if isinstance(ma_list, str):
            ma_list = [ma_list]
        if isinstance(qty_list, str):
            qty_list = [qty_list]
        if isinstance(serials_list, str):
            serials_list = [serials_list]
        n = max(len(ma_list), len(qty_list), len(serials_list))
        ma_list = (ma_list + ['']*n)[:n]
        qty_list = (qty_list + ['']*n)[:n]
        serials_list = (serials_list + ['']*n)[:n]

        now = now_iso()

        def process_one(ma: str, qty: str, serials: str) -> tuple[int, int]:
            ma = (ma or '').strip()
            qty = (qty or '').strip()
            serials = (serials or '').strip()
            if not ma:
                return (0, 0)
            # Prefer serial-based transfer; otherwise quantity-only
            if serials:
                items = [s.strip() for s in serials.splitlines() if s.strip()]
                items_norm = [s.upper() for s in items]
                # Quantity must match count of serials when provided
                if qty:
                    try:
                        qn = int(qty)
                    except Exception:
                        return (0, 1)
                    if qn != len(items):
                        return (0, 1)
                # Validate duplicates within list
                seen = set()
                dup_idx = [i for i, sn in enumerate(items_norm) if (sn in seen) or (seen.add(sn) or False)]
                if dup_idx:
                    return (0, len(items))
                # Validate exist + currently at source warehouse
                try:
                    existing = dv_list_all(SETS['serial'], filter_q=f"{PREFIX}masanpham eq '{ma}' and {PREFIX}warehouse eq '{frm_code}'")
                except Exception:
                    existing = []
                existing_set = {str((r.get(f"{PREFIX}serial") or '')).strip().upper() for r in existing}
                not_found = [items[i] for i, sn in enumerate(items_norm) if sn not in existing_set]
                if not_found:
                    return (0, len(not_found))
                ok = fail = 0
                for s in items:
                    try:
                        rows = dv_list(SETS['serial'], top=1, filter_q=f"{PREFIX}masanpham eq '{ma}' and {PREFIX}serial eq '{s}' and {PREFIX}warehouse eq '{frm_code}'")
                        if rows:
                            guid = rows[0].get(f"{PREFIX}serialid") or rows[0].get('id')
                            dv_update(SETS['serial'], guid, {f"{PREFIX}warehouse": to_code, f"{PREFIX}warehouseid": to_id})
                            # adjust stock in both warehouses
                            try:
                                SQLB.adjust_stock(ma, frm_code, -1)
                                SQLB.adjust_stock(ma, to_code, +1)
                            except Exception:
                                pass
                        dv_create(SETS['transfer'], {
                            f"{PREFIX}timestamp": now,
                            f"{PREFIX}serial": s,
                            f"{PREFIX}masanpham": ma,
                            f"{PREFIX}from": frm_code,
                            f"{PREFIX}to": to_code,
                            f"{PREFIX}note": note,
                            f"{PREFIX}is_demo": False,
                            f"{PREFIX}flow_type": 'transfer',
                        })
                        ok += 1
                    except Exception:
                        fail += 1
                return (ok, fail)
            else:
                # quantity-only transfer: adjust stock balances
                try:
                    need = int(qty)
                except Exception:
                    return (0, 1)
                # ensure source has enough
                try:
                    rows = dv_list(SETS['stock'], top=1, filter_q=f"{PREFIX}masanpham eq '{ma}' and {PREFIX}warehouse eq '{frm_code}'")
                except Exception:
                    rows = []
                curr = int(rows[0].get(f"{PREFIX}soluongton") or 0) if rows else 0
                if curr < need:
                    return (0, 1)
                # adjust via SQL backend (best-effort); optionally reflect in Dataverse stock if desired later
                try:
                    SQLB.adjust_stock(ma, frm_code, -need)
                    SQLB.adjust_stock(ma, to_code, +need)
                except Exception:
                    pass
                # log a summary transfer without serials
                try:
                    dv_create(SETS['transfer'], {
                        f"{PREFIX}timestamp": now,
                        f"{PREFIX}serial": '',
                        f"{PREFIX}masanpham": ma,
                        f"{PREFIX}from": frm_code,
                        f"{PREFIX}to": to_code,
                        f"{PREFIX}note": (note + f" | QTY={need}").strip(' |'),
                        f"{PREFIX}is_demo": False,
                        f"{PREFIX}flow_type": 'transfer',
                    })
                except Exception:
                    pass
                return (need, 0)

        total_ok = total_fail = 0
        for ma, qty, serials in zip(ma_list, qty_list, serials_list):
            if not (ma or qty or serials):
                continue
            if not ma:
                total_fail += 1
                continue
            ok, fail = process_one(ma, qty, serials)
            total_ok += ok
            total_fail += fail
        if total_ok:
            flash(f'Điều chuyển xong {total_ok} dòng/serial. Lỗi: {total_fail}', 'info')
            # After success, return to page with flags so client can open printable transfer note in a new tab
            return redirect(url_for('transfer_serials', ts=now, frm=frm_code, to=to_code, open=1))
        else:
            flash('Không có dòng nào được điều chuyển (vui lòng kiểm tra dữ liệu nhập)', 'error')
        return redirect(url_for('transfer_serials'))
    try:
        warehouses = dv_list(SETS['warehouse'], top=1000, orderby=f"{PREFIX}makho asc")
    except Exception:
        warehouses = []
    # Restrict to allowed warehouses only for transfer UI (exactly 3: HN, ĐN, HCM)
    def _norm_region(val: str) -> str:
        v = (val or '').strip().upper()
        if v == 'ĐN':
            return 'DN'
        return v
    def _region_of(w) -> str:
        # Prefer explicit region field if present
        try:
            r = _norm_region(w.get(f"{PREFIX}khuvuc") or '')
        except Exception:
            r = ''
        if r in {'HN','DN','HCM'}:
            return r
        # Derive from code patterns
        try:
            mk = (w.get(f"{PREFIX}makho") or '').strip().upper()
        except Exception:
            mk = ''
        for key in ('HN','HCM','DN','ĐN'):
            if key in mk:
                return _norm_region(key)
        return ''
    try:
        wanted = ['HN','DN','HCM']  # display DN as ĐN in UI if needed
        picked = {}
        for w in warehouses:
            r = _region_of(w)
            if r in wanted and r not in picked:
                picked[r] = w
        # Build final list in order HN, ĐN, HCM (DN normalized for internal key)
        warehouses = [picked[k] for k in wanted if k in picked]
    except Exception:
        # Fallback: keep original list but it's okay if empty; template shows text input then
        pass
    try:
        products = dv_list(SETS['product'], top=1000, orderby=f"{PREFIX}masanpham asc")
    except Exception:
        products = []
    # Build simple ma_options for code->name mapping
    ma_options = []
    for p in products:
        code = (p.get(f"{PREFIX}masanpham") or '').strip()
        name = (p.get(f"{PREFIX}tensanpham") or '').strip()
        if code:
            ma_options.append((code, name))
    ma_options.sort(key=lambda x: (x[0] or ''))
    loai_options = sorted({ (p.get(f"{PREFIX}loai") or '').strip() for p in products if (p.get(f"{PREFIX}loai") or '').strip() })
    product_catalog = []
    for p in products:
        code = (p.get(f"{PREFIX}masanpham") or '').strip()
        if not code:
            continue
        name = (p.get(f"{PREFIX}tensanpham") or '').strip()
        loai_val = (p.get(f"{PREFIX}loai") or '').strip()
        brand_val = (p.get(f"{PREFIX}thuonghieu") or '').strip()
        product_catalog.append({
            'code': code,
            'name': name,
            'loai': loai_val,
            'brand': brand_val,
        })
    product_catalog.sort(key=lambda x: x['code'] or '')
    # flags for opening print after success
    ts = (request.args.get('ts') or '').strip()
    frm = (request.args.get('frm') or '').strip()
    to = (request.args.get('to') or '').strip()
    open_flag = bool(request.args.get('open'))
    def _warehouse_display(code_val: str) -> str:
        code_val = (code_val or '').strip()
        if not code_val:
            return ''
        for w in warehouses or []:
            wcode = (w.get(f"{PREFIX}makho") or '').strip()
            if wcode == code_val:
                wname = (w.get(f"{PREFIX}tenkho") or '').strip()
                return f"{wcode} - {wname}" if wname else wcode
        return code_val
    frm_display = _warehouse_display(frm)
    to_display = _warehouse_display(to)
    return render_template(
        'transfer.html',
        warehouses=warehouses,
        ma_options=ma_options,
        PREFIX=PREFIX,
        ts=ts or None,
        frm=frm or None,
        to=to or None,
        open_flag=open_flag,
        product_catalog=product_catalog,
        loai_options=loai_options,
        frm_display=frm_display or None,
        to_display=to_display or None,
    )


@app.route('/transfer_note')
@login_required
def transfer_note():
    """Printable transfer note for a given timestamp and from/to warehouses.
    Query transfer logs by exact timestamp and from/to to reconstruct items and serials.
    """
    ts = (request.args.get('ts') or '').strip()
    frm = (request.args.get('frm') or '').strip()
    to = (request.args.get('to') or '').strip()
    if not (ts and frm and to):
        abort(400)
    # Fetch transfer logs for this batch
    try:
        rows = dv_list_all(SETS['transfer'], filter_q=f"{PREFIX}timestamp eq '{ts}' and {PREFIX}from eq '{frm}' and {PREFIX}to eq '{to}'", orderby=f"createdon asc")
    except Exception:
        rows = []
    if not rows:
        flash('Không tìm thấy dữ liệu điều chuyển để in (theo batch đã chọn).', 'error')
        return redirect(url_for('transfer_serials'))
    # Group by product code
    by_ma: dict[str, dict] = {}
    for r in rows:
        ma = str(r.get(f"{PREFIX}masanpham") or '').strip()
        if not ma:
            continue
        ent = by_ma.setdefault(ma, {"ma": ma, "ten": '', "serials": [], "qty_extra": 0})
        s = str(r.get(f"{PREFIX}serial") or '').strip()
        if s:
            ent["serials"].append(s)
        else:
            # try parse quantity from note like "... | QTY=5"
            raw_note = str(r.get(f"{PREFIX}note") or '')
            m = None
            try:
                import re
                m = re.search(r"QTY\s*=\s*(\d+)", raw_note)
            except Exception:
                m = None
            if m:
                try:
                    ent["qty_extra"] += int(m.group(1))
                except Exception:
                    pass
    # Fetch product names for involved codes
    for ma, ent in by_ma.items():
        try:
            prow = dv_list(SETS['product'], top=1, filter_q=f"{PREFIX}masanpham eq '{ma}'")
        except Exception:
            prow = []
        if prow:
            ent["ten"] = str(prow[0].get(f"{PREFIX}tensanpham") or '').strip()
    items = []
    total_qty = 0
    for ma, ent in by_ma.items():
        serials = ent.get("serials") or []
        qty = len(serials) + int(ent.get("qty_extra") or 0)
        total_qty += qty
        items.append({
            "ma": ent.get("ma"),
            "ten": ent.get("ten"),
            "qty": qty,
            "serials": serials,
        })
    # Warehouse display names
    def _pick_wh_display(code: str) -> tuple[str, str]:
        try:
            rs = dv_list(SETS['warehouse'], top=1, filter_q=f"{PREFIX}makho eq '{code}'")
        except Exception:
            rs = []
        if rs:
            wname = str(rs[0].get(f"{PREFIX}tenkho") or '').strip()
        else:
            wname = ''
        return code, wname
    frm_code, frm_name = _pick_wh_display(frm)
    to_code, to_name = _pick_wh_display(to)
    frm_display = f"{frm_code} - {frm_name}" if frm_name else frm_code
    to_display = f"{to_code} - {to_name}" if to_name else to_code
    # Customer lookup (optional)
    cust = (request.args.get('cust') or '').strip()
    cust_row = None
    cust_name = cust_phone = cust_addr = cust_ship = ''
    if cust:
        try:
            # Accept either code or "code - name" style input
            code = cust
            if ' - ' in code:
                try:
                    code = code.split(' - ')[0].strip()
                except Exception:
                    code = cust
            rows = dv_list(SETS['customer'], top=1, filter_q=f"{PREFIX}makhachhang eq '{code}'")
            if rows:
                cust_row = rows[0]
        except Exception:
            cust_row = None
    try:
        if cust_row:
            cust_name = (cust_row.get(f"{PREFIX}tenkhachhang") or '').strip()
            cust_phone = (cust_row.get(f"{PREFIX}sodienthoai") or '').strip()
            cust_addr = (cust_row.get(f"{PREFIX}diachi") or '').strip()
            cust_ship = (cust_row.get(f"{PREFIX}diachigiaohang") or '').strip()
        else:
            cust_name = cust
    except Exception:
        cust_name = cust or ''
    # Company info
    company_name = os.getenv('COMPANY_NAME', '')
    company_addr = os.getenv('COMPANY_ADDRESS', '')
    company_phone = os.getenv('COMPANY_PHONE', '')
    # doc number and date
    try:
        if ts:
            if ts.endswith('Z'):
                dtd = datetime.strptime(ts, '%Y-%m-%dT%H:%M:%SZ')
            else:
                dtd = datetime.fromisoformat(ts)
            dmy = dtd.strftime('%d/%m/%Y')
        else:
            dmy = datetime.now().strftime('%d/%m/%Y')
    except Exception:
        dmy = datetime.now().strftime('%d/%m/%Y')
    # Keep doc number compact digits based on timestamp; the template adds prefix
    try:
        docno = ''.join(ch for ch in (ts or '') if ch.isdigit())
    except Exception:
        docno = ts or ''
    try:
        brand_name = (company_name.split(' ')[0].lower() if company_name else 'multimex')
    except Exception:
        brand_name = 'multimex'
    return render_template('transfer_note.html',
                           ts=ts,
                           dmy=dmy,
                           docno=docno,
                           frm=frm_code,
                           to=to_code,
                           frm_display=frm_display,
                           to_display=to_display,
                           items=items,
                           total_qty=total_qty,
                           company_name=company_name,
                           company_addr=company_addr,
                           company_phone=company_phone,
                           brand_name=brand_name,
                           cust_name=cust_name,
                           cust_phone=cust_phone,
                           cust_addr=cust_addr,
                           cust_ship=cust_ship,
                           PREFIX=PREFIX)


@app.route('/_resolve_dest')
@login_required
def resolve_dest():
    """AJAX helper: given frm (warehouse id or code) and kind (DEMO or MUON), return destination warehouse code/id/display."""
    frm_raw = (request.args.get('frm') or '').strip()
    kind = (request.args.get('kind') or '').strip().upper()
    if not frm_raw or kind not in ('DEMO', 'MUON'):
        return jsonify({'ok': False, 'msg': 'missing parameters'}), 400
    frm_code, frm_id, _ = _resolve_warehouse(frm_raw)
    if not frm_code:
        return jsonify({'ok': False, 'msg': 'unknown source warehouse'}), 400
    frm_region = _region_from_code(frm_code)
    # allow resolving demo/muon globally; don't restrict by region
    to_code, to_id = _resolve_special_dest(frm_region, kind)
    if not to_code:
        return jsonify({'ok': False, 'msg': 'destination not found'}), 404
    # try get display name
    try:
        rows = dv_list(SETS['warehouse'], top=1, filter_q=f"{PREFIX}makho eq '{to_code}'")
    except Exception:
        rows = []
    name = rows[0].get(f"{PREFIX}tenkho") if rows else ''
    display = f"{to_code} - {name}" if name else to_code
    return jsonify({'ok': True, 'code': to_code, 'id': to_id, 'display': display})


@app.route('/_products_in_wh')
@login_required
def products_in_wh():
    """AJAX: given wh (warehouse id or code), return list of products available in that warehouse.

    Returns JSON: { ok: True, items: [{code,name}, ...] }
    """
    wh_raw = (request.args.get('wh') or '').strip()
    if not wh_raw:
        return jsonify({'ok': False, 'items': [], 'msg': 'missing wh'}), 400
    # Resolve to code/id
    wh_code, wh_id, _ = _resolve_warehouse(wh_raw)
    codes = {}
    try:
        # Prefer stock balances (fast) if available
        try:
            rows = dv_list(SETS['stock'], top=1000, filter_q=f"{PREFIX}warehouse eq '{wh_code}'")
        except Exception:
            rows = []
        for r in rows:
            code = (r.get(f"{PREFIX}masanpham") or '').strip()
            if not code:
                continue
            codes[code] = ''
        # If none from stock, fallback to serials present in that warehouse
        if not codes:
            try:
                srows = dv_list(SETS['serial'], top=1000, filter_q=f"{PREFIX}warehouse eq '{wh_code}'")
            except Exception:
                srows = []
            for r in srows:
                code = (r.get(f"{PREFIX}masanpham") or '').strip()
                if not code:
                    continue
                codes[code] = ''
        # Fetch product names for collected codes
        items = []
        if codes:
            # Try get product names in bulk via dv_list_all then filter
            try:
                allp = dv_list_all(SETS['product'])
            except Exception:
                allp = []
            pmap = { (p.get(f"{PREFIX}masanpham") or '').strip(): (p.get(f"{PREFIX}tensanpham") or '').strip() for p in allp }
            for c in sorted(codes.keys()):
                items.append({'code': c, 'name': pmap.get(c,'')})
        return jsonify({'ok': True, 'items': items})
    except Exception as e:
        return jsonify({'ok': False, 'items': [], 'msg': str(e)}), 500


@app.route('/demo', methods=['GET', 'POST'])
@login_required
def demo_transfer():
    """Like export UI but move items to the region's DEMO warehouse instead of exporting."""
    if request.method == 'POST':
        wh_raw = (request.form.get('wh') or '').strip()
        from_code, from_id, _ = _resolve_warehouse(wh_raw)
        note = (request.form.get('note') or '').strip()
        if not from_code:
            flash('Vui lòng chọn Kho đi', 'error')
            return redirect(url_for('demo_transfer'))
        action = (request.form.get('action') or '').strip().upper()  # DEMO or RETURN
        cust = (request.form.get('cust') or '').strip()
        giver = (request.form.get('giver') or '').strip()
        is_return = action in ('RETURN', 'TRA', 'TRAD', 'TR')
        if not is_return and not cust:
            flash('Vui lòng nhập Khách hàng (bắt buộc cho điều chuyển DEMO)', 'error')
            return redirect(url_for('demo_transfer'))
        # Append customer to note (KH: ...) for easier visibility in logs/exports
        if cust:
            try:
                note = _append_kh_tag(note, cust)
            except Exception:
                pass
    # is_return computed above
        # Destination: allow user to pick any destination warehouse (no region restriction)
        dest_raw = (request.form.get('dest') or '').strip()
        dest_id_raw = (request.form.get('dest_id') or '').strip()
        if dest_raw:
            to_code, to_id, _ = _resolve_warehouse(dest_raw)
            if not to_code:
                flash('Kho đến được chọn không hợp lệ', 'error')
                return redirect(url_for('demo_transfer'))
        elif dest_id_raw:
            to_code, to_id, _ = _resolve_warehouse(dest_id_raw)
            if not to_code:
                flash('Kho đến được chọn không hợp lệ', 'error')
                return redirect(url_for('demo_transfer'))
        else:
            # Do not auto-resolve demo destination; require user to choose destination explicitly
            flash('Vui lòng chọn Kho đến (DEMO) bằng tay.', 'error')
            return redirect(url_for('demo_transfer'))

        # DEMO transfers: flexible across regions. If dest not provided we may auto-resolve
        # a DEMO destination (for demo action) or a main destination (for return), but
        # we do not enforce same-region restrictions here. This keeps demo flows
        # flexible as requested; stricter regional rules remain in the 'muon' flow.
        # Do not auto-resolve return destination; require explicit selection by user
        ma_list = request.form.getlist('ma[]') or request.form.getlist('ma')
        qty_list = request.form.getlist('qty[]') or request.form.getlist('qty')
        serials_list = request.form.getlist('serials[]') or request.form.getlist('serials')
        if isinstance(ma_list, str): ma_list = [ma_list]
        if isinstance(qty_list, str): qty_list = [qty_list]
        if isinstance(serials_list, str): serials_list = [serials_list]
        n = max(len(ma_list), len(qty_list), len(serials_list)) if (ma_list or qty_list or serials_list) else 0
        if n == 0:
            flash('Vui lòng thêm ít nhất 1 dòng sản phẩm', 'error')
            return redirect(url_for('demo_transfer'))
        ma_list = (ma_list + ['']*n)[:n]
        qty_list = (qty_list + ['']*n)[:n]
        serials_list = (serials_list + ['']*n)[:n]
        now = now_iso()

        blocked_serials: list[str] = []

        def process_one(ma: str, qty: str, serials: str) -> tuple[int, int]:
            ma = (ma or '').strip(); qty = (qty or '').strip(); serials = (serials or '').strip()
            if not ma:
                # Allow resolving product code from first serial when missing
                if serials:
                    try:
                        first = next((s.strip() for s in serials.splitlines() if s.strip()), '')
                    except Exception:
                        first = ''
                    if first:
                        try:
                            srow = dv_list(SETS['serial'], top=1, filter_q=f"{PREFIX}serial eq '{first}'")
                        except Exception:
                            srow = []
                        if srow:
                            ma = (srow[0].get(f"{PREFIX}masanpham") or '').strip()
                if not ma:
                    return (0,0)
            if serials:
                items = [s.strip() for s in serials.splitlines() if s.strip()]
                items_norm = [s.upper() for s in items]
                if qty:
                    try: qn = int(qty)
                    except Exception: return (0,1)
                    if qn != len(items): return (0,1)
                seen=set(); dup_idx=[i for i,sn in enumerate(items_norm) if (sn in seen) or (seen.add(sn) or False)]
                if dup_idx: return (0, len(items))
                try:
                    existing = dv_list_all(SETS['serial'], filter_q=f"{PREFIX}masanpham eq '{ma}' and {PREFIX}warehouse eq '{from_code}'")
                except Exception:
                    existing = []
                existing_map = {}
                for r in existing:
                    key = str((r.get(f"{PREFIX}serial") or '')).strip().upper()
                    if key:
                        existing_map[key] = r
                existing_set = set(existing_map.keys())
                not_found = [items[i] for i,sn in enumerate(items_norm) if sn not in existing_set]
                if not_found: return (0, len(not_found))
                # Validate all serials map to the same product code
                try:
                    serial_rows = [existing_map.get(sn) for sn in items_norm if existing_map.get(sn)]
                    codes_seen = { (r.get(f"{PREFIX}masanpham") or '').strip() for r in serial_rows }
                    if len(codes_seen) > 1:
                        return (0, len(items))
                except Exception:
                    pass
                ok=fail=0
                for s in items:
                    try:
                        row = existing_map.get(s.upper())
                        if row:
                            exported_flag = str(row.get(f"{PREFIX}ngayxuat") or '').strip()
                            if exported_flag and not is_return:
                                blocked_serials.append(s)
                                fail += 1
                                continue
                            gid = row.get(f"{PREFIX}serialid") or row.get('id')
                            dv_update(SETS['serial'], gid, {f"{PREFIX}warehouse": to_code, f"{PREFIX}warehouseid": to_id})
                            try:
                                SQLB.adjust_stock(ma, from_code, -1)
                                SQLB.adjust_stock(ma, to_code, +1)
                            except Exception:
                                pass
                        dv_create(SETS['transfer'], {
                            f"{PREFIX}timestamp": now,
                            f"{PREFIX}serial": s,
                            f"{PREFIX}masanpham": ma,
                            f"{PREFIX}from": from_code,
                            f"{PREFIX}to": to_code,
                            f"{PREFIX}note": (note + (is_return and ' | RETURN DEMO' or ' | DEMO')).strip(' |'),
                            f"{PREFIX}customer": cust or '',
                            f"{PREFIX}giver": giver or '',
                            f"{PREFIX}is_demo": True,
                            f"{PREFIX}flow_type": 'demo',
                        })
                        ok += 1
                    except Exception:
                        fail += 1
                return (ok,fail)
            else:
                try: need = int(qty)
                except Exception: return (0,1)
                try:
                    rows = dv_list(SETS['stock'], top=1, filter_q=f"{PREFIX}masanpham eq '{ma}' and {PREFIX}warehouse eq '{from_code}'")
                except Exception:
                    rows = []
                curr = int(rows[0].get(f"{PREFIX}soluongton") or 0) if rows else 0
                if curr < need: return (0,1)
                try:
                    SQLB.adjust_stock(ma, from_code, -need)
                    SQLB.adjust_stock(ma, to_code, +need)
                except Exception:
                    pass
                try:
                    dv_create(SETS['transfer'], {
                        f"{PREFIX}timestamp": now,
                        f"{PREFIX}serial": '',
                        f"{PREFIX}masanpham": ma,
                        f"{PREFIX}from": from_code,
                        f"{PREFIX}to": to_code,
                        f"{PREFIX}note": (note + (is_return and f" | RETURN DEMO QTY={need}" or f" | DEMO QTY={need}")).strip(' |'),
                        f"{PREFIX}customer": cust or '',
                        f"{PREFIX}giver": giver or '',
                        f"{PREFIX}is_demo": True,
                        f"{PREFIX}flow_type": 'demo',
                    })
                except Exception:
                    pass
                return (need,0)

        total_ok = total_fail = 0
        for ma, qty, serials in zip(ma_list, qty_list, serials_list):
            if not (ma or qty or serials):
                continue
            ok, fail = process_one(ma, qty, serials)
            total_ok += ok; total_fail += fail
        if blocked_serials:
            sample = ', '.join(blocked_serials[:5])
            more = '' if len(blocked_serials) <= 5 else '...'
            flash(f"Không thể điều chuyển DEMO serial đã ghi xuất: {sample}{more}. Vui lòng nhập lại kho chính trước khi điều chuyển DEMO.", 'error')

        if total_ok:
            flash(f'Đã điều chuyển DEMO {total_ok} dòng/serial. Lỗi: {total_fail}', 'info')
            # include customer code in redirect so print can show full info
            try:
                cust_code = (cust.split(' - ')[0].strip() if (' - ' in cust) else cust)
            except Exception:
                cust_code = cust or ''
            redirect_args = {
                'ts': now,
                'frm': from_code,
                'to': to_code,
                'cust': cust_code or '',
                'open': 1,
            }
            if from_id:
                redirect_args['frm_id'] = from_id
            if to_id:
                redirect_args['to_id'] = to_id
            return redirect(url_for('demo_transfer', **redirect_args))
        else:
            if not blocked_serials:
                flash('Không có dòng nào được điều chuyển DEMO', 'error')
            return redirect(url_for('demo_transfer'))
    # GET: show form
    try:
        warehouses = dv_list(SETS['warehouse'], top=1000, orderby=f"{PREFIX}makho asc")
    except Exception:
        warehouses = []
    # Ẩn các kho MƯỢN khỏi danh sách lựa chọn cho điều chuyển demo
    try:
        filtered = []
        for w in warehouses:
            code = (w.get(f"{PREFIX}makho") or '').strip()
            if not code:
                continue
            code_upper = code.upper()
            if 'MUON' in code_upper or 'MƯỢN' in code_upper:
                continue
            filtered.append(w)
        warehouses = filtered
    except Exception:
        pass
    # do not restrict source warehouses for demo flows — allow global selection
    # Product filters for UI (Loại/Thương hiệu)
    loai = (request.args.get('loai') or '').strip()
    thuonghieu = (request.args.get('thuonghieu') or '').strip()
    try:
        prods = dv_list(SETS['product'], top=1000, orderby=f"{PREFIX}masanpham asc")
    except Exception:
        prods = []
    loai_options = sorted({ (p.get(f"{PREFIX}loai") or '').strip() for p in prods if (p.get(f"{PREFIX}loai") or '').strip() })
    _prods_for_brand = [p for p in prods if ((p.get(f"{PREFIX}loai") or '').strip() == loai)] if loai else prods
    brand_options = sorted({ (p.get(f"{PREFIX}thuonghieu") or '').strip() for p in _prods_for_brand if (p.get(f"{PREFIX}thuonghieu") or '').strip() })
    if thuonghieu and thuonghieu not in brand_options:
        thuonghieu = ''
    product_catalog = []
    for p in prods:
        code = (p.get(f"{PREFIX}masanpham") or '').strip()
        if not code:
            continue
        name = (p.get(f"{PREFIX}tensanpham") or '').strip()
        loai_val = (p.get(f"{PREFIX}loai") or '').strip()
        brand_val = (p.get(f"{PREFIX}thuonghieu") or '').strip()
        product_catalog.append({
            'code': code,
            'name': name,
            'loai': loai_val,
            'brand': brand_val,
        })
    product_catalog.sort(key=lambda x: x['code'] or '')
    # flags for opening print after success
    ts = (request.args.get('ts') or '').strip()
    frm = (request.args.get('frm') or '').strip()
    to = (request.args.get('to') or '').strip()
    cust = (request.args.get('cust') or '').strip()
    frm_id = (request.args.get('frm_id') or '').strip()
    to_id = (request.args.get('to_id') or '').strip()
    open_flag = bool(request.args.get('open'))
    # ensure we have customers list (full rows for template JS)
    try:
        customers = dv_list(SETS['customer'], top=1000, orderby=f"{PREFIX}makhachhang asc")
    except Exception:
        customers = []

    def _warehouse_display(code_val: str) -> str:
        mk = (code_val or '').strip()
        if not mk:
            return ''
        for w in warehouses:
            wcode = (w.get(f"{PREFIX}makho") or '').strip()
            if wcode == mk:
                wname = (w.get(f"{PREFIX}tenkho") or '').strip()
                return f"{wcode} - {wname}" if wname else wcode
        return mk

    frm_display = _warehouse_display(frm)
    to_display = _warehouse_display(to)

    cust_display = ''
    if cust:
        ccode = cust.strip()
        for c in customers:
            code = (c.get(f"{PREFIX}makhachhang") or '').strip()
            if code and code.lower() == ccode.lower():
                name = (c.get(f"{PREFIX}tenkhachhang") or '').strip()
                cust_display = f"{code} - {name}" if name else code
                break
        if not cust_display:
            cust_display = ccode

    return render_template('demo.html', warehouses=warehouses, customers=customers, PREFIX=PREFIX,
                           loai_options=loai_options, brand_options=brand_options, loai=loai, thuonghieu=thuonghieu,
                           ts=ts or None, frm=frm or None, to=to or None, cust=cust or None, open_flag=open_flag,
                           product_catalog=product_catalog, frm_display=frm_display or None,
                           to_display=to_display or None, cust_display=cust_display or None,
                           frm_id=frm_id or None, to_id=to_id or None)


@app.route('/muon', methods=['GET', 'POST'])
@login_required
def muon_transfer():
    """Like export UI but move items to the region's MƯỢN warehouse instead of exporting."""
    if request.method == 'POST':
        wh_raw = (request.form.get('wh') or '').strip()
        frm_code, frm_id, _ = _resolve_warehouse(wh_raw)
        note = (request.form.get('note') or '').strip()
        borrower = (request.form.get('borrower') or '').strip()
        reason = (request.form.get('reason') or '').strip()
        if not frm_code:
            msg = 'Vui lòng chọn Kho đi'
            flash(msg, 'error')
            return make_response(msg, 400)
        # Borrower and reason are mandatory for MUON flows
        if not borrower or not reason:
            msg = 'Vui lòng nhập Người mượn và Lý do mượn'
            flash(msg, 'error')
            return make_response(msg, 400)
        frm_region = _region_from_code(frm_code)
        action = (request.form.get('action') or '').strip().upper()  # MUON or RETURN
        cust = (request.form.get('cust') or '').strip()
        is_return = action in ('RETURN', 'TRA', 'TRAD', 'TR')
        # Allow explicit destination override from the form (dest or dest_id). If not provided
        # fall back to auto-resolve behavior.
        dest_raw = (request.form.get('dest') or '').strip()
        dest_id_raw = (request.form.get('dest_id') or '').strip()
        if dest_raw:
            to_code, to_id, _ = _resolve_warehouse(dest_raw)
            if not to_code:
                msg = 'Kho đến được chọn không hợp lệ'
                flash(msg, 'error')
                return make_response(msg, 400)
        elif dest_id_raw:
            to_code, to_id, _ = _resolve_warehouse(dest_id_raw)
            if not to_code:
                msg = 'Kho đến được chọn không hợp lệ'
                flash(msg, 'error')
                return make_response(msg, 400)
        else:
            if is_return:
                # returning from MUON -> frm_code
                src_code, src_id = _resolve_special_dest(frm_region, 'MUON')
                if not src_code:
                    msg = 'Không tìm thấy kho MƯỢN để trả. Vui lòng cấu hình kho MUON.'
                    flash(msg, 'error')
                    return make_response(msg, 400)
                from_code = src_code
                from_id = src_id
                to_code = frm_code
                to_id = frm_id
            else:
                # normal muon: from frm_code -> MUON
                to_code, to_id = _resolve_special_dest(frm_region, 'MUON')
                if not to_code:
                    msg = 'Không tìm thấy kho MƯỢN tương ứng. Vui lòng cấu hình kho MUON.'
                    flash(msg, 'error')
                    return make_response(msg, 400)
                from_code = frm_code
                from_id = frm_id
        # If dest was provided explicitly, derive from_code/from_id appropriately
        if dest_raw or dest_id_raw:
            if is_return:
                # For return, if user provided dest as main, set to_code accordingly and attempt to
                # set from_code to the MUON warehouse of the same region; otherwise, keep provided 'wh' as from.
                muon_code, muon_id = _resolve_special_dest(frm_region, 'MUON')
                if muon_code:
                    from_code, from_id = muon_code, muon_id
                else:
                    from_code, from_id = frm_code, frm_id
            else:
                # Borrow: use provided wh as from, and provided dest as destination
                from_code, from_id = frm_code, frm_id
        # Validate strict regional muon rules
        try:
            # Debug: log resolved warehouses and regions (temporary)
            # debug prints removed
            # Refresh region names for to_code
            to_region = _region_from_code(to_code)
            if is_return:
                # Source should be MUON warehouse
                if 'MUON' not in (from_code or '').upper():
                    msg = 'Khi trả mượn, Kho đi phải là kho MƯỢN'
                    flash(msg, 'error')
                    return make_response(msg, 400)
                # Destination must be main warehouse (not MUON/DEMO) and in same region
                if ('MUON' in (to_code or '').upper()) or ('DEMO' in (to_code or '').upper()) or (to_region != frm_region):
                    msg = 'Kho đến khi trả mượn phải là kho chính cùng vùng'
                    flash(msg, 'error')
                    return make_response(msg, 400)
            else:
                # Borrow: source must be main (not MUON/DEMO)
                if ('MUON' in (from_code or '').upper()) or ('DEMO' in (from_code or '').upper()):
                    msg = 'Khi mượn, Kho đi phải là kho chính (không phải DEMO/MUON)'
                    flash(msg, 'error')
                    return make_response(msg, 400)
                # Destination must be MUON and same region
                if ('MUON' not in (to_code or '').upper()) or (to_region != frm_region):
                    msg = 'Kho đến khi mượn phải là kho MƯỢN cùng vùng'
                    flash(msg, 'error')
                    return make_response(msg, 400)
        except Exception as e:
            # Re-raise HTTP exceptions (abort()) so they are not swallowed by this blanket except
            try:
                from werkzeug.exceptions import HTTPException
                if isinstance(e, HTTPException):
                    raise
            except Exception:
                # If werkzeug not available or other issue, fallthrough
                pass
            # otherwise ignore and continue
            pass
        ma_list = request.form.getlist('ma[]') or request.form.getlist('ma')
        qty_list = request.form.getlist('qty[]') or request.form.getlist('qty')
        serials_list = request.form.getlist('serials[]') or request.form.getlist('serials')
        if isinstance(ma_list, str): ma_list = [ma_list]
        if isinstance(qty_list, str): qty_list = [qty_list]
        if isinstance(serials_list, str): serials_list = [serials_list]
        n = max(len(ma_list), len(qty_list), len(serials_list)) if (ma_list or qty_list or serials_list) else 0
        if n == 0:
            flash('Vui lòng thêm ít nhất 1 dòng sản phẩm', 'error')
            return redirect(url_for('muon_transfer'))
        ma_list = (ma_list + ['']*n)[:n]
        qty_list = (qty_list + ['']*n)[:n]
        serials_list = (serials_list + ['']*n)[:n]
        now = now_iso()

        def process_one(ma: str, qty: str, serials: str) -> tuple[int, int]:
            ma = (ma or '').strip(); qty = (qty or '').strip(); serials = (serials or '').strip()
            if not ma:
                # Resolve product code from serials if possible
                if serials:
                    try:
                        first = next((s.strip() for s in serials.splitlines() if s.strip()), '')
                    except Exception:
                        first = ''
                    if first:
                        try:
                            srow = dv_list(SETS['serial'], top=1, filter_q=f"{PREFIX}serial eq '{first}'")
                        except Exception:
                            srow = []
                        if srow:
                            ma = (srow[0].get(f"{PREFIX}masanpham") or '').strip()
                if not ma:
                    return (0,0)
            if serials:
                items = [s.strip() for s in serials.splitlines() if s.strip()]
                items_norm = [s.upper() for s in items]
                if qty:
                    try: qn = int(qty)
                    except Exception: return (0,1)
                    if qn != len(items): return (0,1)
                seen=set(); dup_idx=[i for i,sn in enumerate(items_norm) if (sn in seen) or (seen.add(sn) or False)]
                if dup_idx: return (0, len(items))
                try:
                    existing = dv_list_all(SETS['serial'], filter_q=f"{PREFIX}masanpham eq '{ma}' and {PREFIX}warehouse eq '{frm_code}'")
                except Exception:
                    existing = []
                existing_set = {str((r.get(f"{PREFIX}serial") or '')).strip().upper() for r in existing}
                not_found = [items[i] for i,sn in enumerate(items_norm) if sn not in existing_set]
                if not_found: return (0, len(not_found))
                # Validate that all serials belong to the same product code
                try:
                    serial_rows = [r for r in existing if str((r.get(f"{PREFIX}serial") or '')).strip().upper() in set(items_norm)]
                    codes_seen = { (r.get(f"{PREFIX}masanpham") or '').strip() for r in serial_rows }
                    if len(codes_seen) > 1:
                        return (0, len(items))
                except Exception:
                    pass
                ok=fail=0
                for s in items:
                    try:
                        rows = dv_list(SETS['serial'], top=1, filter_q=f"{PREFIX}masanpham eq '{ma}' and {PREFIX}serial eq '{s}' and {PREFIX}warehouse eq '{from_code}'")
                        if rows:
                            gid = rows[0].get(f"{PREFIX}serialid") or rows[0].get('id')
                            dv_update(SETS['serial'], gid, {f"{PREFIX}warehouse": to_code, f"{PREFIX}warehouseid": to_id})
                            try:
                                SQLB.adjust_stock(ma, from_code, -1)
                                SQLB.adjust_stock(ma, to_code, +1)
                            except Exception:
                                pass
                        dv_create(SETS['transfer'], {
                            f"{PREFIX}timestamp": now,
                            f"{PREFIX}serial": s,
                            f"{PREFIX}masanpham": ma,
                            f"{PREFIX}from": from_code,
                            f"{PREFIX}to": to_code,
                            f"{PREFIX}note": (note + (is_return and ' | RETURN MUON' or ' | MUON')).strip(' |'),
                            f"{PREFIX}customer": cust or '',
                            f"{PREFIX}borrower": borrower,
                            f"{PREFIX}reason": reason,
                            f"{PREFIX}is_demo": False,
                            f"{PREFIX}flow_type": 'muon',
                        })
                        ok += 1
                    except Exception:
                        fail += 1
                return (ok,fail)
            else:
                try: need = int(qty)
                except Exception: return (0,1)
                try:
                    rows = dv_list(SETS['stock'], top=1, filter_q=f"{PREFIX}masanpham eq '{ma}' and {PREFIX}warehouse eq '{frm_code}'")
                except Exception:
                    rows = []
                curr = int(rows[0].get(f"{PREFIX}soluongton") or 0) if rows else 0
                if curr < need: return (0,1)
                try:
                    SQLB.adjust_stock(ma, from_code, -need)
                    SQLB.adjust_stock(ma, to_code, +need)
                except Exception:
                    pass
                try:
                    dv_create(SETS['transfer'], {
                        f"{PREFIX}timestamp": now,
                        f"{PREFIX}serial": '',
                        f"{PREFIX}masanpham": ma,
                        f"{PREFIX}from": from_code,
                        f"{PREFIX}to": to_code,
                        f"{PREFIX}note": (note + (is_return and f" | RETURN MUON QTY={need}" or f" | MUON QTY={need}")).strip(' |'),
                        f"{PREFIX}customer": cust or '',
                        f"{PREFIX}borrower": borrower,
                        f"{PREFIX}reason": reason,
                        f"{PREFIX}is_demo": False,
                        f"{PREFIX}flow_type": 'muon',
                    })
                except Exception:
                    pass
                return (need,0)

        total_ok = total_fail = 0
        for ma, qty, serials in zip(ma_list, qty_list, serials_list):
            if not (ma or qty or serials):
                continue
            ok, fail = process_one(ma, qty, serials)
            total_ok += ok; total_fail += fail
        if total_ok:
            flash(f'Đã điều chuyển hàng mượn {total_ok} dòng/serial. Lỗi: {total_fail}', 'info')
            return redirect(url_for('muon_transfer', ts=now, frm=frm_code, to=to_code, cust=cust or '', open=1))
        else:
            flash('Không có dòng nào được điều chuyển hàng mượn', 'error')
            return redirect(url_for('muon_transfer'))
    # GET: show form
    try:
        warehouses_all = dv_list(SETS['warehouse'], top=1000, orderby=f"{PREFIX}makho asc")
    except Exception:
        warehouses_all = []
    def _region_of(w):
        try: r = (w.get(f"{PREFIX}khuvuc") or '').strip().upper()
        except Exception: r=''
        if r in {'HN','DN','HCM'}: return r
        mk = str(w.get(f"{PREFIX}makho") or '').upper()
        for key in ('HN','HCM','DN','ĐN'):
            if key in mk: return 'DN' if key in ('DN','ĐN') else key
        return ''
    # Filter to only main warehouses (exclude DEMO/MUON) for borrowing UI
    def _is_main_wh(w):
        mk = (w.get(f"{PREFIX}makho") or '').upper()
        if 'DEMO' in mk or 'MUON' in mk or 'MƯỢN' in mk:
            return False
        return _region_of(w) in {'HN','DN','HCM'}
    warehouses = [w for w in warehouses_all if _is_main_wh(w)]
    # MUON warehouses for destination selection
    muon_warehouses = []
    for w in warehouses_all:
        code_up = (w.get(f"{PREFIX}makho") or '').upper()
        if 'MUON' in code_up and 'DEMO' not in code_up:
            muon_warehouses.append(w)
    # Product filters for UI (Loại/Thương hiệu)
    loai = (request.args.get('loai') or '').strip()
    thuonghieu = (request.args.get('thuonghieu') or '').strip()
    try:
        prods = dv_list(SETS['product'], top=1000, orderby=f"{PREFIX}masanpham asc")
    except Exception:
        prods = []
    loai_options = sorted({ (p.get(f"{PREFIX}loai") or '').strip() for p in prods if (p.get(f"{PREFIX}loai") or '').strip() })
    _prods_for_brand = [p for p in prods if ((p.get(f"{PREFIX}loai") or '').strip() == loai)] if loai else prods
    brand_options = sorted({ (p.get(f"{PREFIX}thuonghieu") or '').strip() for p in _prods_for_brand if (p.get(f"{PREFIX}thuonghieu") or '').strip() })
    if thuonghieu and thuonghieu not in brand_options:
        thuonghieu = ''
    product_catalog = []
    for p in prods:
        code = (p.get(f"{PREFIX}masanpham") or '').strip()
        if not code:
            continue
        product_catalog.append({
            'code': code,
            'name': (p.get(f"{PREFIX}tensanpham") or '').strip(),
            'loai': (p.get(f"{PREFIX}loai") or '').strip(),
            'brand': (p.get(f"{PREFIX}thuonghieu") or '').strip(),
        })
    product_catalog.sort(key=lambda x: x['code'] or '')

    ts = (request.args.get('ts') or '').strip()
    frm = (request.args.get('frm') or '').strip()
    to = (request.args.get('to') or '').strip()
    cust = (request.args.get('cust') or '').strip()
    open_flag = bool(request.args.get('open'))
    # provide customers for selection
    try:
        customers_raw = dv_list(SETS['customer'], top=1000, orderby=f"{PREFIX}makhachhang asc")
    except Exception:
        customers_raw = []
    cust_options = []
    for c in customers_raw:
        code = (c.get(f"{PREFIX}makhachhang") or '').strip()
        name = (c.get(f"{PREFIX}tenkhachhang") or '').strip()
        if code:
            cust_options.append((code, name))
    cust_options.sort(key=lambda x: (x[0] or ''))

    def _warehouse_display(code_val: str) -> str:
        mk = (code_val or '').strip()
        if not mk:
            return ''
        for w in warehouses_all:
            wcode = (w.get(f"{PREFIX}makho") or '').strip()
            if wcode == mk:
                wname = (w.get(f"{PREFIX}tenkho") or '').strip()
                return f"{wcode} - {wname}" if wname else wcode
        return mk

    frm_display = _warehouse_display(frm)
    to_display = _warehouse_display(to)

    cust_display = ''
    if cust:
        for c in customers_raw:
            code = (c.get(f"{PREFIX}makhachhang") or '').strip()
            if code and code.lower() == cust.lower():
                name = (c.get(f"{PREFIX}tenkhachhang") or '').strip()
                cust_display = f"{code} - {name}" if name else code
                break
        if not cust_display:
            cust_display = cust

    default_action = 'RETURN' if (frm and 'MUON' in frm.upper()) else 'MUON'

    return render_template('muon.html', warehouses=warehouses, muon_warehouses=muon_warehouses,
                           customers=cust_options, product_catalog=product_catalog, PREFIX=PREFIX,
                           loai_options=loai_options, brand_options=brand_options, loai=loai, thuonghieu=thuonghieu,
                           ts=ts or None, frm=frm or None, to=to or None, cust=cust or None, open_flag=open_flag,
                           frm_display=frm_display or None, to_display=to_display or None,
                           cust_display=cust_display or None, default_action=default_action)


# Warehouses management
@app.route('/warehouses', methods=['GET', 'POST'])
@login_required
def warehouses():
    # Admin-only for create
    if request.method == 'POST':
        if not _is_admin_user():
            flash('Bạn không có quyền tạo kho', 'error')
            return redirect(url_for('warehouses'))
        makho = (request.form.get('makho') or '').strip()
        tenkho = (request.form.get('tenkho') or '').strip()
        khuvuc = (request.form.get('khuvuc') or '').strip()
        if not makho or not tenkho:
            flash('Vui lòng nhập Mã kho và Tên kho', 'error')
            return redirect(url_for('warehouses'))
        # prevent duplicate makho
        try:
            dup = dv_list(SETS['warehouse'], top=1, filter_q=f"{PREFIX}makho eq '{makho}'")
        except Exception:
            dup = []
        if dup:
            flash('Mã kho đã tồn tại', 'error')
            return redirect(url_for('warehouses'))
        try:
            dv_create(SETS['warehouse'], {
                f"{PREFIX}makho": makho,
                f"{PREFIX}tenkho": tenkho,
                f"{PREFIX}khuvuc": khuvuc,
            })
            # Auto-create DEMO and MUON variants for this main warehouse if they don't exist.
            created_variants = []
            try:
                demo_code = f"{makho}-DEMO"
                muon_code = f"{makho}-MUON"
                # DEMO
                dup_demo = dv_list(SETS['warehouse'], top=1, filter_q=f"{PREFIX}makho eq '{demo_code}'")
                if not dup_demo:
                    dv_create(SETS['warehouse'], {
                        f"{PREFIX}makho": demo_code,
                        f"{PREFIX}tenkho": f"{tenkho} - DEMO",
                        f"{PREFIX}khuvuc": khuvuc,
                    })
                    created_variants.append(demo_code)
                # MUON
                dup_muon = dv_list(SETS['warehouse'], top=1, filter_q=f"{PREFIX}makho eq '{muon_code}'")
                if not dup_muon:
                    dv_create(SETS['warehouse'], {
                        f"{PREFIX}makho": muon_code,
                        f"{PREFIX}tenkho": f"{tenkho} - MUON",
                        f"{PREFIX}khuvuc": khuvuc,
                    })
                    created_variants.append(muon_code)
            except Exception:
                # non-fatal: ignore failures creating variants
                created_variants = created_variants if 'created_variants' in locals() else []
            flash('Đã tạo kho' + (f" và các kho phụ ({', '.join(created_variants)})" if created_variants else ''), 'info')
        except Exception as e:
            flash(f'Lỗi tạo kho: {e}', 'error')
        return redirect(url_for('warehouses'))
    # GET list
    rows = dv_list(SETS['warehouse'], top=1000, orderby=f"{PREFIX}makho asc")
    return render_template('warehouses.html', rows=rows, PREFIX=PREFIX)

@app.post('/admin/backfill_warehouse_ids')
@login_required
def admin_backfill_warehouse_ids():
    if not _is_admin_user():
        flash('Bạn không có quyền thực hiện thao tác này', 'error')
        return redirect(url_for('warehouses'))
    s_code_to_id = s_id_to_code = st_code_to_id = st_id_to_code = 0
    try:
        serials = dv_list_all(SETS['serial'])
        for r in serials:
            gid = r.get(f"{PREFIX}serialid") or r.get('id')
            code = (r.get(f"{PREFIX}warehouse") or '').strip()
            wid = (r.get(f"{PREFIX}warehouseid") or '').strip()
            payload = {}
            if code and not wid:
                _code, _id, _ = _resolve_warehouse(code)
                if _id:
                    payload[f"{PREFIX}warehouseid"] = _id
                    s_code_to_id += 1
            if wid and not code:
                _code, _id, _ = _resolve_warehouse(wid)
                if _code:
                    payload[f"{PREFIX}warehouse"] = _code
                    s_id_to_code += 1
            if payload and gid:
                dv_update(SETS['serial'], gid, payload)
    except Exception as e:
        flash(f'Lỗi backfill Serial: {e}', 'error')
    try:
        stocks = dv_list_all(SETS['stock'])
        for r in stocks:
            gid = r.get(f"{PREFIX}stockbalancetid") or r.get('id')
            code = (r.get(f"{PREFIX}warehouse") or '').strip()
            wid = (r.get(f"{PREFIX}warehouseid") or '').strip()
            payload = {}
            if code and not wid:
                _code, _id, _ = _resolve_warehouse(code)
                if _id:
                    payload[f"{PREFIX}warehouseid"] = _id
                    st_code_to_id += 1
            if wid and not code:
                _code, _id, _ = _resolve_warehouse(wid)
                if _code:
                    payload[f"{PREFIX}warehouse"] = _code
                    st_id_to_code += 1
            if payload and gid:
                dv_update(SETS['stock'], gid, payload)
    except Exception as e:
        flash(f'Lỗi backfill Tồn kho: {e}', 'error')
    flash(f'Backfill xong: Serial code->id {s_code_to_id}, id->code {s_id_to_code}; Stock code->id {st_code_to_id}, id->code {st_id_to_code}', 'info')
    return redirect(url_for('warehouses'))

@app.post('/admin/seed_warehouses')
@login_required
def admin_seed_warehouses():
    if not _is_admin_user():
        flash('Bạn không có quyền thực hiện thao tác này', 'error')
        return redirect(url_for('warehouses'))
    seeds = _default_warehouses_seed()
    created, skipped = 0, 0
    try:
        for it in seeds:
            code = it.get('makho')
            name = it.get('tenkho')
            area = it.get('khuvuc')
            if not code or not name:
                skipped += 1
                continue
            try:
                dup = dv_list(SETS['warehouse'], top=1, filter_q=f"{PREFIX}makho eq '{code}'")
            except Exception:
                dup = []
            if dup:
                skipped += 1
                continue
            dv_create(SETS['warehouse'], {
                f"{PREFIX}makho": code,
                f"{PREFIX}tenkho": name,
                f"{PREFIX}khuvuc": area,
            })
            created += 1
        flash(f'Tạo sẵn kho: thêm {created}, bỏ qua {skipped}', 'info')
    except Exception as e:
        flash(f'Lỗi seed kho: {e}', 'error')
    return redirect(url_for('warehouses'))


@app.post('/admin/create_missing_variants')
@login_required
def admin_create_missing_variants():
    if not _is_admin_user():
        flash('Bạn không có quyền thực hiện thao tác này', 'error')
        return redirect(url_for('warehouses'))
    created = []
    skipped = 0
    try:
        rows = dv_list_all(SETS['warehouse'])
        for w in rows:
            code = (w.get(f"{PREFIX}makho") or '').strip()
            name = (w.get(f"{PREFIX}tenkho") or '').strip()
            area = (w.get(f"{PREFIX}khuvuc") or '').strip()
            if not code or not name:
                continue
            # skip variants themselves
            upper = code.upper()
            if 'DEMO' in upper or 'MUON' in upper:
                continue
            demo_code = f"{code}-DEMO"
            muon_code = f"{code}-MUON"
            # create DEMO if missing
            try:
                dups = dv_list(SETS['warehouse'], top=1, filter_q=f"{PREFIX}makho eq '{demo_code}'")
            except Exception:
                dups = []
            if not dups:
                try:
                    dv_create(SETS['warehouse'], {f"{PREFIX}makho": demo_code, f"{PREFIX}tenkho": f"{name} - DEMO", f"{PREFIX}khuvuc": area})
                    created.append(demo_code)
                except Exception:
                    skipped += 1
            # create MUON if missing
            try:
                dups2 = dv_list(SETS['warehouse'], top=1, filter_q=f"{PREFIX}makho eq '{muon_code}'")
            except Exception:
                dups2 = []
            if not dups2:
                try:
                    dv_create(SETS['warehouse'], {f"{PREFIX}makho": muon_code, f"{PREFIX}tenkho": f"{name} - MUON", f"{PREFIX}khuvuc": area})
                    created.append(muon_code)
                except Exception:
                    skipped += 1
    except Exception as e:
        flash(f'Lỗi khi kiểm tra kho: {e}', 'error')
        return redirect(url_for('warehouses'))
    flash(f'Đã tạo: {len(created)} kho phụ ({", ".join(created)})' if created else 'Không có kho phụ nào cần tạo', 'info')
    if skipped:
        flash(f'Có {skipped} kho phụ không tạo được do lỗi', 'warning')
    return redirect(url_for('warehouses'))

@app.post('/warehouses/<gid>/update')
@login_required
def warehouse_update(gid: str):
    if not _is_admin_user():
        flash('Bạn không có quyền cập nhật kho', 'error')
        return redirect(url_for('warehouses'))
    makho = (request.form.get('makho') or '').strip()
    tenkho = (request.form.get('tenkho') or '').strip()
    khuvuc = (request.form.get('khuvuc') or '').strip()
    payload = {}
    if makho:
        payload[f"{PREFIX}makho"] = makho
    if tenkho:
        payload[f"{PREFIX}tenkho"] = tenkho
    payload[f"{PREFIX}khuvuc"] = khuvuc
    try:
        dv_update(SETS['warehouse'], gid, payload)
        flash('Đã cập nhật kho', 'info')
    except Exception as e:
        flash(f'Lỗi: {e}', 'error')
    return redirect(url_for('warehouses'))

@app.post('/warehouses/<gid>/delete')
@login_required
def warehouse_delete(gid: str):
    if not _is_admin_user():
        flash('Bạn không có quyền xóa kho', 'error')
        return redirect(url_for('warehouses'))
    try:
        # guard: prevent delete if references exist
        code = None
        try:
            rows = dv_list(SETS['warehouse'], top=1, filter_q=f"{PREFIX}warehouseid eq '{gid}'")
            if rows:
                code = (rows[0].get(f"{PREFIX}makho") or '').strip()
        except Exception:
            code = None
        if code:
            has_serial = dv_list(SETS['serial'], top=1, filter_q=f"{PREFIX}warehouse eq '{code}' or {PREFIX}warehouseid eq '{gid}'")
            has_stock = dv_list(SETS['stock'], top=1, filter_q=f"{PREFIX}warehouse eq '{code}'")
            if (has_serial and len(has_serial) > 0) or (has_stock and len(has_stock) > 0):
                flash('Không thể xóa kho vì còn dữ liệu Serial hoặc Tồn kho liên quan', 'error')
                return redirect(url_for('warehouses'))
        ok = dv_delete(SETS['warehouse'], gid)
        flash('Đã xóa kho' if ok else 'Không tìm thấy kho để xóa', 'info' if ok else 'error')
    except Exception as e:
        flash(f'Lỗi khi xóa: {e}', 'error')
    return redirect(url_for('warehouses'))

@app.route('/warehouses.csv')
@login_required
def warehouses_csv():
    rows = dv_list(SETS['warehouse'], top=1000, orderby=f"{PREFIX}makho asc")
    import csv, io
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['makho','tenkho','khuvuc'])
    for r in rows:
        writer.writerow([r.get(f"{PREFIX}makho"), r.get(f"{PREFIX}tenkho"), r.get(f"{PREFIX}khuvuc")])
    resp = make_response('\ufeff' + output.getvalue())
    resp.headers['Content-Type'] = 'text/csv; charset=utf-8'
    resp.headers['Content-Disposition'] = 'attachment; filename=warehouses.csv'
    return resp


@app.route('/history')
@login_required
def history():
    # Enhanced history: support serial-centric search and date-range filtering, CSV export, and pagination.
    # Query params:
    #   serial=SERIAL        -> search events for a given serial
    #   date_from=YYYY-MM-DD -> start date (inclusive)
    #   date_to=YYYY-MM-DD   -> end date (inclusive)
    #   export=csv           -> return CSV of full result (ignores pagination)
    #   page, page_size      -> pagination for HTML view
    serial_q = (request.args.get('serial') or '').strip()
    ma_q = (request.args.get('ma') or '').strip()
    tensp_q = (request.args.get('tensp') or '').strip()
    loai_q = (request.args.get('loai') or '').strip()
    thuonghieu_q = (request.args.get('thuonghieu') or '').strip()
    date_from_q = (request.args.get('date_from') or '').strip()
    date_to_q = (request.args.get('date_to') or '').strip()
    etype = (request.args.get('etype') or '').strip().lower()
    auto_refresh = (request.args.get('auto_refresh') or '').strip() == '1'
    export_csv = (request.args.get('export') or '').lower() == 'csv'
    if export_csv:
        auto_refresh = False
    try:
        page = max(1, int(request.args.get('page') or 1))
    except Exception:
        page = 1
    try:
        page_size = int(request.args.get('page_size') or 50)
    except Exception:
        page_size = 50

    def _parse_ts(ts):
        if not ts:
            return None
        try:
            s = str(ts)
            if s.endswith('Z'):
                d = datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
            else:
                d = datetime.fromisoformat(s)
            # normalize to app tz for comparisons and display
            if getattr(d, 'tzinfo', None) is not None:
                try:
                    if _APP_TZ:
                        d = d.astimezone(_APP_TZ)
                    else:
                        d = d.astimezone()
                except Exception:
                    pass
            else:
                # naive -> assume app tz if available
                if _APP_TZ:
                    d = d.replace(tzinfo=_APP_TZ)
            return d
        except Exception:
            return None

    # Build date range (inclusive) from date_from_q and date_to_q (expected format YYYY-MM-DD)
    def _parse_date_bound(s: str, is_start: bool):
        if not s:
            return None
        try:
            parts = s.split('-')
            if len(parts) >= 3:
                y = int(parts[0]); m = int(parts[1]); d = int(parts[2])
                if _APP_TZ:
                    if is_start:
                        return datetime(y, m, d, 0, 0, 0, tzinfo=_APP_TZ)
                    else:
                        return datetime(y, m, d, 23, 59, 59, 999999, tzinfo=_APP_TZ)
                else:
                    if is_start:
                        return datetime(y, m, d, 0, 0, 0)
                    else:
                        return datetime(y, m, d, 23, 59, 59, 999999)
        except Exception:
            return None

    date_from_dt = _parse_date_bound(date_from_q, True)
    date_to_dt = _parse_date_bound(date_to_q, False)

    qs_no_auto = up.urlencode([(k, v) for k, v in request.args.items(multi=True) if k != 'auto_refresh'])

    # Resolve canonical serial (case-insensitive) so users can type any casing
    serial_filter_value = serial_q
    if serial_q:
        try:
            # Try exact match first
            srows = dv_list(SETS['serial'], top=1, filter_q=f"{PREFIX}serial eq '{serial_q}'")
        except Exception:
            srows = []
        if srows:
            serial_filter_value = (srows[0].get(f"{PREFIX}serial") or '').strip()
        else:
            # Fallback: scan and match case-insensitive (best-effort)
            try:
                all_s = dv_list_all(SETS['serial'])
            except Exception:
                all_s = []
            sq_low = serial_q.lower()
            for r in all_s:
                val = str(r.get(f"{PREFIX}serial") or '').strip()
                if val.lower() == sq_low:
                    serial_filter_value = val
                    break

    # Precompute ISO strings for DB filter usage to avoid closure evaluation issues
    date_from_iso = date_from_dt.replace(microsecond=0).isoformat() if date_from_dt else None
    date_to_iso = date_to_dt.replace(microsecond=0).isoformat() if date_to_dt else None

    # Only validate when the user actually triggered a search (dropdown auto-refresh should not count)
    has_filters = bool(serial_q or date_from_q or date_to_q or etype or export_csv or ma_q or tensp_q or loai_q or thuonghieu_q)
    is_search = (not auto_refresh) and has_filters
    if is_search:
        # Validation: require either serial OR a date range (both from and to) with max 7 days
        if not serial_q:
            if not date_from_dt or not date_to_dt:
                flash('Vui lòng nhập Serial hoặc chọn cả Từ ngày và Đến ngày (tối đa 7 ngày).', 'error')
                return redirect(url_for('history'))
            # ensure date_from <= date_to
            if date_from_dt > date_to_dt:
                flash('Ngày bắt đầu phải nhỏ hơn hoặc bằng ngày kết thúc.', 'error')
                return redirect(url_for('history'))
            # limit to 7 days inclusive
            delta = (date_to_dt.date() - date_from_dt.date()).days
            if delta < 0 or delta > 7:
                flash('Khoảng thời gian tối đa là 7 ngày.', 'error')
                return redirect(url_for('history'))

    # We'll use DB-level filtering with dv_list to reduce memory. Build filter_q per set.
    # Map set -> date column name to use for range filtering
    # Prefer string-based inv_timestamp where available to avoid SQLite lexicographic issues
    date_col_map = {
        SETS['serial']: 'timestamp',  # serials use a datetime column named 'timestamp'
        SETS['export']: f"{PREFIX}timestamp",   # string ISO stored by app
        SETS['transfer']: f"{PREFIX}timestamp", # string ISO stored by app
        SETS['borrow']: f"{PREFIX}timestamp",   # string ISO stored by app
        SETS['warranty']: 'createdon',           # fallback
    }

    def build_filter_q(entity_set: str):
        parts = []
        if serial_filter_value:
            parts.append(f"{PREFIX}serial eq '{serial_filter_value}'")
        dcol = date_col_map.get(entity_set)
        if dcol:
            if date_from_iso:
                parts.append(f"{dcol} ge '{date_from_iso}'")
            if date_to_iso:
                parts.append(f"{dcol} le '{date_to_iso}'")
        # Note: do not force DB-level flow_type filtering here because older rows
        # may not have been backfilled yet; we will post-filter by note for demo events
        # so demo results show up even if backfill hasn't been run.
        return ' and '.join(parts) if parts else None

    # Decide which entity sets to query based on etype filter
    available_sets = []
    if not etype:
        available_sets = [SETS['serial'], SETS['export'], SETS['transfer'], SETS['borrow'], SETS['warranty']]
    else:
        if etype == 'import':
            available_sets = [SETS['serial']]
        elif etype == 'export':
            available_sets = [SETS['export']]
        elif etype == 'transfer':
            available_sets = [SETS['transfer']]
        elif etype == 'demo':
            # demo events are stored as transfer entries with a note containing 'DEMO'
            available_sets = [SETS['transfer']]
            demo_only = True
        elif etype == 'borrow':
            available_sets = [SETS['borrow']]
        elif etype == 'warranty':
            available_sets = [SETS['warranty']]
        else:
            available_sets = [SETS['serial'], SETS['export'], SETS['transfer'], SETS['borrow'], SETS['warranty']]
            demo_only = False

    FETCH_PER_SET = max(1000, page_size * 5)
    # If user hasn't performed a search yet (no params), render form only (do not auto-load)
    if not is_search:
        # Provide product taxonomy options for empty initial render
        _pf_empty = _resolve_product_filter(request.args)
        return render_template('history.html', events=[], search_performed=False, serial_q=serial_q,
                               date_from_q=date_from_q, date_to_q=date_to_q,
                               ma=ma_q, tensp=tensp_q, loai=loai_q, thuonghieu=thuonghieu_q,
                               loai_options=_pf_empty['loai_options'], brand_options=_pf_empty['brand_options'],
                               product_codes=sorted(_pf_empty['prod_meta'].keys()),
                               product_names=[(c, ( _pf_empty['prod_meta'][c].get(f"{PREFIX}tensanpham") or '').strip()) for c in sorted(_pf_empty['prod_meta'].keys())],
                       PREFIX=PREFIX, page=1, page_size=page_size, total=0, total_pages=0,
                       qs_no_auto=qs_no_auto)

    events = []
    # Resolve product filters (reusing unified helper). This loads product metadata once.
    _pf = _resolve_product_filter(request.args)
    allowed_codes = _pf['allowed_codes']
    serial_code = _pf['serial_code']
    demo_only = False
    for es in available_sets:
        try:
            fq = build_filter_q(es)
            order_col = date_col_map.get(es)
            orderby = f"{order_col} desc" if order_col else None
            rows = dv_list(es, top=FETCH_PER_SET, filter_q=fq, orderby=orderby)
        except Exception:
            rows = []
        for r in rows:
            s = str(r.get(f"{PREFIX}serial") or '').strip()
            ma = r.get(f"{PREFIX}masanpham")
            dc = date_col_map.get(es)
            if dc:
                ts = r.get(dc) or r.get('createdon') or r.get(f"{PREFIX}ngaynhap")
            else:
                ts = r.get('createdon') or r.get(f"{PREFIX}ngaynhap") or r.get('timestamp')
            note = r.get(f"{PREFIX}note") or ''
            note_l = (note or '').lower()
            # If we're filtering only demo events, skip non-demo transfer rows
            if es == SETS['transfer'] and (request.args.get('etype') or '').strip().lower() == 'demo' and 'demo' not in note_l:
                continue
            if es == SETS['serial']:
                events.append({'type': 'import','ts': ts,'ma': ma,'serial': s,'from': None,'to': r.get(f"{PREFIX}warehouse"),'note': note})
            elif es == SETS['export']:
                cust = r.get(f"{PREFIX}customer") or _extract_customer_from_note(note)
                events.append({'type': 'export','ts': ts,'ma': ma,'serial': s,'from': r.get(f"{PREFIX}warehousefrom"),'to': None,'note': note,'customer': cust})
            elif es == SETS['transfer']:
                # Mark transfer events originating from demo flows as 'demo'
                ev_type = 'demo' if 'demo' in note_l else 'transfer'
                events.append({
                    'type': ev_type,
                    'ts': ts,
                    'ma': ma,
                    'serial': s,
                    'from': r.get(f"{PREFIX}from"),
                    'to': r.get(f"{PREFIX}to"),
                    'note': note,
                    'giver': r.get(f"{PREFIX}giver") or '',
                })
            elif es == SETS['borrow']:
                events.append({
                    'type': 'borrow',
                    'ts': ts,
                    'ma': ma,
                    'serial': s,
                    'from': r.get(f"{PREFIX}from"),
                    'to': r.get(f"{PREFIX}to"),
                    'note': note,
                    'borrower': r.get(f"{PREFIX}borrower") or '',
                    'reason': r.get(f"{PREFIX}reason") or '',
                })
            elif es == SETS['warranty']:
                events.append({'type': 'warranty','ts': ts,'ma': ma,'serial': s,'from': None,'to': None,'note': note})

    # Sort events by timestamp desc (unknown/missing ts go last)
    def _sort_key(ev):
        d = _parse_ts(ev.get('ts'))
        return (d.timestamp() if d else 0)

    # Apply product-level filtering to events if product filters active
    prod_filters_active = bool(ma_q or tensp_q or loai_q or thuonghieu_q or serial_code)
    if prod_filters_active:
        events = [e for e in events if (not e.get('ma') or e.get('ma') in allowed_codes)]
    events_sorted = sorted(events, key=_sort_key, reverse=True)

    # If CSV export requested, return whole set as CSV (no pagination)
    if export_csv:
        import csv, io
        output = io.StringIO()
        writer = csv.writer(output)
        # Include extra columns for demo/borrow flows when available
        writer.writerow(['timestamp','type','ma','serial','from','to','customer','note','giver','borrower','reason'])
        for e in events_sorted:
            writer.writerow([
                e.get('ts'),
                e.get('type'),
                e.get('ma'),
                e.get('serial'),
                e.get('from'),
                e.get('to'),
                e.get('customer',''),
                e.get('note'),
                e.get('giver',''),
                e.get('borrower',''),
                e.get('reason',''),
            ])
        resp = make_response('\ufeff' + output.getvalue())
        resp.headers['Content-Type'] = 'text/csv; charset=utf-8'
        resp.headers['Content-Disposition'] = 'attachment; filename=history_export.csv'
        return resp

    # Pagination for HTML view
    total = len(events_sorted)
    total_pages = (total + page_size - 1) // page_size if page_size > 0 else 1
    if page < 1:
        page = 1
    if page > total_pages and total_pages > 0:
        page = total_pages
    start = (page - 1) * page_size
    end = start + page_size
    events_page = events_sorted[start:end]

    return render_template('history.html', events=events_page, serial_q=serial_q, date_from_q=date_from_q, date_to_q=date_to_q,
                           ma=ma_q, tensp=tensp_q, loai=loai_q, thuonghieu=thuonghieu_q,
                           loai_options=_pf['loai_options'], brand_options=_pf['brand_options'],
                           product_codes=sorted(_pf['prod_meta'].keys()),
                           product_names=[(c, (_pf['prod_meta'][c].get(f"{PREFIX}tensanpham") or '').strip()) for c in sorted(_pf['prod_meta'].keys())],
                           PREFIX=PREFIX, page=page, page_size=page_size, total=total, total_pages=total_pages,
                           search_performed=True, qs_no_auto=qs_no_auto)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = (request.form.get('username') or '').strip()
        password = (request.form.get('password') or '').strip()
        u = SQLB.get_user_by_username(username)
        if not u or not SQLB.verify_password(password, getattr(u, 'password_hash', '')):
            flash('Sai tài khoản hoặc mật khẩu', 'error')
            return redirect(url_for('login'))
        if not getattr(u, 'is_active', True):
            flash('Tài khoản bị khóa', 'error')
            return redirect(url_for('login'))
        login_user(WebUser(u))
        return redirect(url_for('index'))
    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/admin/users', methods=['GET', 'POST'])
@login_required
def admin_users():
    if not _is_admin_user():
        flash('Bạn không có quyền truy cập trang này', 'error')
        return redirect(url_for('index'))
    if request.method == 'POST':
        username = (request.form.get('username') or '').strip()
        password = (request.form.get('password') or '').strip()
        active = (request.form.get('active') == 'on')
        is_admin_flag = (request.form.get('is_admin') == 'on')
        if not username or not password:
            flash('Vui lòng nhập đủ Tên đăng nhập và Mật khẩu', 'error')
            return redirect(url_for('admin_users'))
        if SQLB.get_user_by_username(username):
            flash('Tên đăng nhập đã tồn tại', 'error')
            return redirect(url_for('admin_users'))
        perms_payload = None
        if not is_admin_flag:
            perms_payload = _compress_permissions(_collect_permissions_from_form(request.form))
        try:
            SQLB.create_user(username, password, is_active=active, is_admin=is_admin_flag, permissions=perms_payload)
            flash(f'Đã tạo tài khoản {username}', 'info')
        except Exception as e:
            flash(f'Lỗi tạo tài khoản: {e}', 'error')
        return redirect(url_for('admin_users'))
    users = SQLB.list_users()
    user_permissions = {getattr(u, 'id'): _parse_permissions(getattr(u, 'permissions', None)) for u in users}
    edit_id = (request.args.get('edit') or '').strip()
    edit_user = SQLB.get_user_by_id(edit_id) if edit_id else None
    edit_permissions = _parse_permissions(getattr(edit_user, 'permissions', None)) if edit_user else _blank_permissions()
    return render_template('admin_users.html',
                           users=users,
                           perm_groups=PERMISSION_GROUPS,
                           user_permissions=user_permissions,
                           edit_user=edit_user,
                           edit_permissions=edit_permissions)


@app.post('/admin/users/<uid>/update')
@login_required
def admin_user_update(uid: str):
    if not _is_admin_user():
        flash('Bạn không có quyền truy cập trang này', 'error')
        return redirect(url_for('index'))
    target = SQLB.get_user_by_id(uid)
    if not target:
        flash('Không tìm thấy tài khoản cần chỉnh sửa', 'error')
        return redirect(url_for('admin_users'))
    active = (request.form.get('active') == 'on')
    make_admin = (request.form.get('is_admin') == 'on')
    password = (request.form.get('password') or '').strip()
    perms_payload = None
    if not make_admin:
        perms_payload = _compress_permissions(_collect_permissions_from_form(request.form))
    # Prevent removing admin role from the last admin or from self
    target_is_admin = bool(getattr(target, 'is_admin', False) or getattr(target, 'username', '') == 'admin')
    if target_is_admin and not make_admin:
        try:
            admin_count = SQLB.count_admin_users()
        except Exception:
            admin_count = 1
        if admin_count <= 1:
            flash('Cần ít nhất một tài khoản quản trị', 'error')
            return redirect(url_for('admin_users', edit=uid))
        if str(getattr(current_user, 'id', '')) == str(getattr(target, 'id', '')):
            flash('Không thể bỏ quyền quản trị của chính bạn', 'error')
            return redirect(url_for('admin_users', edit=uid))
    try:
        SQLB.update_user(
            uid,
            password=password or None,
            is_active=active,
            is_admin=make_admin,
            permissions=None if make_admin else perms_payload,
        )
        flash('Đã cập nhật tài khoản', 'info')
    except Exception as e:
        flash(f'Lỗi cập nhật: {e}', 'error')
    return redirect(url_for('admin_users', edit=uid))

@app.route('/customers', methods=['GET', 'POST'])
@login_required
def customers():
    if request.method == 'POST':
        if not _has_permission('customers', 'edit'):
            flash('Bạn không có quyền chỉnh sửa khách hàng', 'error')
            return redirect(url_for('customers'))
        # Bulk upload via CSV if provided
        fobj = request.files.get('customers_file')
        if fobj and getattr(fobj, 'filename', ''):
            data = fobj.read()
            text = None
            for enc in ('utf-8-sig', 'utf-8', 'cp1258', 'cp1252', 'latin1'):
                try:
                    text = data.decode(enc)
                    break
                except Exception:
                    continue
            if text is None:
                flash('Không đọc được tệp CSV (encoding không hỗ trợ)', 'error')
                return redirect(url_for('customers'))
            try:
                reader = csv.DictReader(io.StringIO(text))
                created, updated, skipped, errors = 0, 0, 0, 0
                for row in reader:
                    try:
                        # Normalize headers
                        norm = { _canon_customer_header(k): (v or '').strip() for k, v in row.items() }
                        mkh = norm.get('makhachhang','')
                        ten = norm.get('tenkhachhang','')
                        if not mkh or not ten:
                            skipped += 1
                            continue
                        lh1 = norm.get('nguoilienhe1','')
                        lh2 = norm.get('nguoilienhe2','')
                        dt1 = norm.get('sdt1','')
                        dt2 = norm.get('sdt2','')
                        diachi = norm.get('diachi','')
                        diachigiaohang = norm.get('diachigiaohang','')
                        phone = (dt1 + (' | ' + dt2 if dt2 else '')) if (dt1 or dt2) else ''
                        contact = (lh1 + (' | ' + lh2 if lh2 else '')) if (lh1 or lh2) else ''
                        # Upsert by Mã KH
                        exists = dv_list(SETS['customer'], top=1, filter_q=f"{PREFIX}makhachhang eq '{mkh}'")
                        payload = {
                            f"{PREFIX}tenkhachhang": ten,
                            f"{PREFIX}sodienthoai": phone,
                            f"{PREFIX}diachi": diachi,
                            f"{PREFIX}diachigiaohang": diachigiaohang,
                            f"{PREFIX}nguoilienhe": contact,
                        }
                        if exists:
                            gid = exists[0].get(f"{PREFIX}customerid") or exists[0].get('id')
                            dv_update(SETS['customer'], gid, payload)
                            updated += 1
                        else:
                            payload[f"{PREFIX}makhachhang"] = mkh
                            dv_create(SETS['customer'], payload)
                            created += 1
                    except Exception:
                        errors += 1
                flash(f'Nhập CSV: tạo {created}, cập nhật {updated}, bỏ qua {skipped}, lỗi {errors}', 'info')
            except Exception as e:
                flash(f'Lỗi đọc CSV: {e}', 'error')
            return redirect(url_for('customers'))

        # Single-create fallback
        mkh = (request.form.get('mkh') or '').strip()
        ten = (request.form.get('ten') or '').strip()
        # liên hệ 1/2 và sđt 1/2
        lh1 = (request.form.get('nguoilienhe1') or '').strip()
        lh2 = (request.form.get('nguoilienhe2') or '').strip()
        dt1 = (request.form.get('sdt1') or '').strip()
        dt2 = (request.form.get('sdt2') or '').strip()
        diachi = (request.form.get('diachi') or '').strip()
        diachigiaohang = (request.form.get('diachigiaohang') or '').strip()
        if not mkh or not ten:
            flash('Vui lòng nhập Mã KH và Tên KH', 'error')
            return redirect(url_for('customers'))
        # kiểm tra trùng Mã KH
        try:
            dup = dv_list(SETS['customer'], top=1, filter_q=f"{PREFIX}makhachhang eq '{mkh}'")
        except Exception:
            dup = []
        if dup:
            flash('Mã KH đã tồn tại', 'error')
            return redirect(url_for('customers'))
        try:
            dv_create(SETS['customer'], {
                f"{PREFIX}makhachhang": mkh,
                f"{PREFIX}tenkhachhang": ten,
                # lưu gộp sđt 1|sđt 2 và liên hệ 1|liên hệ 2 để tương thích lược đồ cũ
                f"{PREFIX}sodienthoai": (dt1 + (' | ' + dt2 if dt2 else '')) if dt1 or dt2 else None,
                f"{PREFIX}diachi": diachi,
                f"{PREFIX}diachigiaohang": diachigiaohang,
                f"{PREFIX}nguoilienhe": (lh1 + (' | ' + lh2 if lh2 else '')) if lh1 or lh2 else None,
            })
            flash('Đã tạo khách hàng', 'info')
        except Exception as e:
            flash(f'Lỗi: {e}', 'error')
        return redirect(url_for('customers'))

    # GET: list and search with pagination
    q = (request.args.get('q') or '').strip()
    page = int(request.args.get('page') or 1)
    page_size = int(request.args.get('page_size') or 20)
    rows = []
    if q and ("'" not in q and ' ' not in q):
        # lọc chính xác theo Mã KH
        rows = dv_list(SETS['customer'], top=page_size, filter_q=f"{PREFIX}makhachhang eq '{q}'")
    else:
        # tìm gần đúng theo mã/tên/điện thoại/địa chỉ/người liên hệ
        allc = dv_list_all(SETS['customer'])
        ql = q.lower()
        if q:
            allc = [r for r in allc if (ql in str(r.get(f"{PREFIX}makhachhang") or '').lower() or
                                         ql in str(r.get(f"{PREFIX}tenkhachhang") or '').lower() or
                                         ql in str(r.get(f"{PREFIX}sodienthoai") or '').lower() or
                                         ql in str(r.get(f"{PREFIX}diachi") or '').lower() or
                                         ql in str(r.get(f"{PREFIX}nguoilienhe") or '').lower())]
        start = (page-1)*page_size
        rows = allc[start:start+page_size]
    return render_template('customers.html', rows=rows, q=q, page=page, page_size=page_size, PREFIX=PREFIX)

@app.route('/custom')
@login_required
def custom_alias():
    """Alias to Customers page in case of outdated bookmark/path.

    Some users may try to access /custom or expect custom.html; redirect them to /customers.
    """
    return redirect(url_for('customers'))

@app.post('/customers/<gid>/update')
@login_required
def customer_update(gid: str):
    mkh = (request.form.get('mkh') or '').strip()
    ten = (request.form.get('ten') or '').strip()
    lh1 = (request.form.get('nguoilienhe1') or '').strip()
    lh2 = (request.form.get('nguoilienhe2') or '').strip()
    dt1 = (request.form.get('sdt1') or '').strip()
    dt2 = (request.form.get('sdt2') or '').strip()
    diachi = (request.form.get('diachi') or '').strip()
    diachigiaohang = (request.form.get('diachigiaohang') or '').strip()
    payload = {}
    if mkh:
        payload[f"{PREFIX}makhachhang"] = mkh
    if ten:
        payload[f"{PREFIX}tenkhachhang"] = ten
    payload[f"{PREFIX}sodienthoai"] = (dt1 + (' | ' + dt2 if dt2 else '')) if (dt1 or dt2) else ''
    payload[f"{PREFIX}diachi"] = diachi
    payload[f"{PREFIX}diachigiaohang"] = diachigiaohang
    payload[f"{PREFIX}nguoilienhe"] = (lh1 + (' | ' + lh2 if lh2 else '')) if (lh1 or lh2) else ''
    try:
        dv_update(SETS['customer'], gid, payload)
        flash('Đã cập nhật khách hàng', 'info')
    except Exception as e:
        flash(f'Lỗi: {e}', 'error')
    return redirect(url_for('customers'))

@app.post('/customers/<gid>/delete')
@login_required
def customer_delete(gid: str):
    if not _is_admin_user():
        flash('Bạn không có quyền xóa khách hàng', 'error')
        return redirect(url_for('customers'))
    try:
        ok = dv_delete(SETS['customer'], gid)
        flash('Đã xóa khách hàng' if ok else 'Không tìm thấy khách hàng để xóa', 'info' if ok else 'error')
    except Exception as e:
        flash(f'Lỗi khi xóa: {e}', 'error')
    return redirect(url_for('customers'))

@app.route('/customers.csv')
@login_required
def customers_csv():
    q = (request.args.get('q') or '').strip()
    rows = dv_list_all(SETS['customer'])
    if q:
        ql = q.lower()
        rows = [r for r in rows if (ql in str(r.get(f"{PREFIX}makhachhang") or '').lower() or
                                     ql in str(r.get(f"{PREFIX}tenkhachhang") or '').lower() or
                                     ql in str(r.get(f"{PREFIX}sodienthoai") or '').lower() or
                                     ql in str(r.get(f"{PREFIX}diachi") or '').lower() or
                                     ql in str(r.get(f"{PREFIX}nguoilienhe") or '').lower())]
    import csv, io
    output = io.StringIO()
    writer = csv.writer(output)
    # Export separate columns for LH1/LH2 and SDT1/SDT2 for easier use in Excel
    writer.writerow(['makhachhang','tenkhachhang','lienhe1','sdt1','lienhe2','sdt2','diachi','diachigiaohang'])
    for r in rows:
        phones = (r.get(f"{PREFIX}sodienthoai") or '')
        contacts = (r.get(f"{PREFIX}nguoilienhe") or '')
        # split by '|' and trim
        p1, p2 = '', ''
        c1, c2 = '', ''
        try:
            parts_p = [x.strip() for x in str(phones).split('|')]
            p1 = parts_p[0] if len(parts_p) > 0 else ''
            p2 = parts_p[1] if len(parts_p) > 1 else ''
        except Exception:
            p1, p2 = str(phones), ''
        try:
            parts_c = [x.strip() for x in str(contacts).split('|')]
            c1 = parts_c[0] if len(parts_c) > 0 else ''
            c2 = parts_c[1] if len(parts_c) > 1 else ''
        except Exception:
            c1, c2 = str(contacts), ''
        writer.writerow([
            r.get(f"{PREFIX}makhachhang"),
            r.get(f"{PREFIX}tenkhachhang"),
            c1,
            p1,
            c2,
            p2,
            r.get(f"{PREFIX}diachi"),
            r.get(f"{PREFIX}diachigiaohang"),
        ])
    # Prefix BOM so Excel detects UTF-8 correctly
    resp = make_response('\ufeff' + output.getvalue())
    resp.headers['Content-Type'] = 'text/csv; charset=utf-8'
    resp.headers['Content-Disposition'] = 'attachment; filename=customers.csv'
    return resp

@app.route('/warranty_lookup')
@login_required
def warranty_lookup():
    serial = (request.args.get('serial') or '').strip()
    info = _lookup_warranty_context(serial)
    info['found'] = bool(info.get('ma') or info.get('customer') or info.get('product_name'))
    return jsonify(info)

@app.route('/warranty', methods=['GET', 'POST'])
@login_required
def warranty():
    if request.method == 'POST':
        serial = (request.form.get('serial') or '').strip()
        ma = (request.form.get('ma') or '').strip()
        status = (request.form.get('status') or 'received').strip()
        note = (request.form.get('note') or '').strip()
        customer = (request.form.get('customer') or '').strip()
        accessories = (request.form.get('accessories') or '').strip()
        issue = (request.form.get('issue') or '').strip()
        workdone = (request.form.get('workdone') or '').strip()
        if not serial and not ma:
            flash('Vui lòng nhập Serial hoặc Mã SP', 'error')
            return redirect(url_for('warranty'))
        if serial and (not ma or not customer):
            lookup = _lookup_warranty_context(serial)
            if not ma:
                ma = lookup.get('ma') or ma
            if not customer:
                customer = lookup.get('customer') or customer
        completed_ts = None
        if status == 'done':
            try:
                completed_ts = datetime.now(_APP_TZ) if _APP_TZ else datetime.now().astimezone()
            except Exception:
                completed_ts = datetime.now()
        payload = {
                f"{PREFIX}serial": serial,
                f"{PREFIX}masanpham": ma,
                f"{PREFIX}customer": customer,
                f"{PREFIX}accessories": accessories,
                f"{PREFIX}issue": issue,
                f"{PREFIX}workdone": workdone,
                f"{PREFIX}status": status,
                f"{PREFIX}note": note,
        }
        if completed_ts:
            payload[f"{PREFIX}completedon"] = completed_ts
        try:
            dv_create(SETS['warranty'], payload)
            flash('Đã tạo phiếu bảo hành', 'info')
        except Exception as e:
            flash(f'Lỗi: {e}', 'error')
        return redirect(url_for('warranty'))
    st = (request.args.get('st') or '').strip()
    serial_q = (request.args.get('serial') or '').strip()
    cust_q = (request.args.get('cust') or '').strip()
    date_from_q = (request.args.get('date_from') or '').strip()
    date_to_q = (request.args.get('date_to') or '').strip()
    search_flag = (request.args.get('search') or '').strip()

    def _parse_date(s: str, is_start: bool):
        if not s:
            return None
        try:
            parts = s.split('-')
            if len(parts) >= 3:
                y, m, d = int(parts[0]), int(parts[1]), int(parts[2])
                if _APP_TZ:
                    if is_start:
                        return datetime(y, m, d, 0, 0, 0, tzinfo=_APP_TZ)
                    else:
                        return datetime(y, m, d, 23, 59, 59, 999999, tzinfo=_APP_TZ)
                if is_start:
                    return datetime(y, m, d, 0, 0, 0)
                return datetime(y, m, d, 23, 59, 59, 999999)
        except Exception:
            return None

    def _parse_ts(ts_val):
        if not ts_val:
            return None
        try:
            s = str(ts_val)
            if s.endswith('Z'):
                d = datetime.strptime(s, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
            else:
                d = datetime.fromisoformat(s)
            if d.tzinfo is not None and _APP_TZ:
                return d.astimezone(_APP_TZ)
            if d.tzinfo is None and _APP_TZ:
                return d.replace(tzinfo=_APP_TZ)
            return d
        except Exception:
            return None

    date_from_dt = _parse_date(date_from_q, True)
    date_to_dt = _parse_date(date_to_q, False)

    search_performed = bool(search_flag or serial_q or cust_q or st or date_from_q or date_to_q)
    rows = []
    if search_performed:
        filter_q = f"{PREFIX}status eq '{st}'" if st else None
        try:
            base_rows = dv_list(SETS['warranty'], top=500, filter_q=filter_q, orderby='createdon desc')
        except Exception:
            base_rows = []
        try:
            all_products = dv_list_all(SETS['product'])
        except Exception:
            all_products = []
        prod_map = { (p.get(f"{PREFIX}masanpham") or '').strip(): (p.get(f"{PREFIX}tensanpham") or '').strip() for p in all_products }
        serial_q_low = serial_q.lower()
        cust_q_low = cust_q.lower()
        for r in base_rows:
            code = (r.get(f"{PREFIX}masanpham") or '').strip()
            r['_product_name'] = prod_map.get(code, '')
            status_val = (r.get(f"{PREFIX}status") or '').strip()
            r['_status_label'] = WARRANTY_STATUS_LABELS.get(status_val, status_val)
            created_raw = r.get('createdon')
            completed_raw = r.get(f"{PREFIX}completedon")
            keep = True
            serial_val = (r.get(f"{PREFIX}serial") or '').strip()
            if serial_q and serial_q_low not in serial_val.lower():
                keep = False
            cust_val = (r.get(f"{PREFIX}customer") or '').strip()
            if keep and cust_q and cust_q_low not in cust_val.lower():
                keep = False
            created_dt = _parse_ts(created_raw)
            if keep and date_from_dt and created_dt and created_dt < date_from_dt:
                keep = False
            if keep and date_to_dt and created_dt and created_dt > date_to_dt:
                keep = False
            if keep:
                rows.append(r)
    return render_template('warranty.html', rows=rows, st=st, PREFIX=PREFIX,
                           serial_q=serial_q, cust_q=cust_q,
                           date_from_q=date_from_q, date_to_q=date_to_q,
                           search_performed=search_performed,
                           status_labels=WARRANTY_STATUS_LABELS)

@app.post('/warranty/<guid>/update')
@login_required
def warranty_update(guid: str):
    status = (request.form.get('status') or '').strip()
    note = (request.form.get('note') or '').strip()
    workdone = (request.form.get('workdone') or '').strip()
    payload = {}
    if status:
        payload[f"{PREFIX}status"] = status
    if note:
        payload[f"{PREFIX}note"] = note
    if workdone:
        payload[f"{PREFIX}workdone"] = workdone
    if status == 'done':
        try:
            row = dv_list(SETS['warranty'], top=1, filter_q=f"{PREFIX}warrantyticketid eq '{guid}'")
        except Exception:
            row = []
        existing_completed = ''
        if row:
            existing_completed = row[0].get(f"{PREFIX}completedon") or ''
        if not existing_completed:
            try:
                payload[f"{PREFIX}completedon"] = datetime.now(_APP_TZ) if _APP_TZ else datetime.now().astimezone()
            except Exception:
                payload[f"{PREFIX}completedon"] = datetime.now()
    elif status in ('received', 'processing'):
        payload[f"{PREFIX}completedon"] = None
    try:
        if payload:
            dv_update(SETS['warranty'], guid, payload)
            flash('Đã cập nhật phiếu bảo hành', 'info')
    except Exception as e:
        flash(f'Lỗi: {e}', 'error')
    return redirect(url_for('warranty'))

@app.route('/stock')
@login_required
def stock_report():
    """Báo cáo tồn kho tổng hợp theo yêu cầu:

    Cột: Mã SP, Tên SP, HN, ĐN, HCM, DEMO HN, DEMO ĐN, DEMO HCM, MƯỢN HN, MƯỢN ĐN, MƯỢN HCM, Tổng tồn.
    - Tổng tồn = HN + ĐN + HCM (không tính DEMO/MƯỢN).
    - Lọc: ma (mã SP chứa), tensp (tên SP chứa).
    """
    ma = (request.args.get('ma') or '').strip()
    tensp = (request.args.get('tensp') or '').strip()
    loai = (request.args.get('loai') or '').strip()
    thuonghieu = (request.args.get('thuonghieu') or '').strip()
    page = int(request.args.get('page') or 1)
    page_size = int(request.args.get('page_size') or 100)

    # Do not allow serial filtering on stock page; also do not auto-load without explicit search
    # Allow full-warehouse search when user explicitly clicks Tra cứu (search=1) even with no filters
    is_search = bool((request.args.get('search') or '').strip() or ma or tensp or loai or thuonghieu)
    # Use helper but clear serial to ignore any crafted serial query
    _args = request.args.to_dict(flat=True)
    _args['serial'] = ''
    _pf = _resolve_product_filter(_args)
    allowed_codes = _pf['allowed_codes']
    loai_options = _pf['loai_options']
    prod_meta = _pf['prod_meta']

    # Build a brand map for client-side filtering: { loai: [brands...] }
    try:
        brand_map = {}
        all_brands_set = set()
        for p in (prod_meta or {}).values():
            l = str((p.get(f"{PREFIX}loai") or '')).strip()
            b = str((p.get(f"{PREFIX}thuonghieu") or '')).strip()
            if b:
                all_brands_set.add(b)
            if l and b:
                s = brand_map.get(l)
                if not s:
                    s = set()
                    brand_map[l] = s
                s.add(b)
        # convert sets to sorted lists for JSON serialization in templates
        brand_map = { k: sorted(list(v)) for k, v in brand_map.items() }
        all_brands = sorted(list(all_brands_set))
    except Exception:
        brand_map = {}
        all_brands = []

    # For stock page UX: do not constrain brand dropdown by selected loại; always show full brand list
    brand_options = all_brands

    if not is_search:
        # Render empty state until user clicks search
        return render_template('stock.html', rows=[], ma=ma, tensp=tensp, loai=loai, thuonghieu=thuonghieu,
                               loai_options=loai_options, brand_options=brand_options,
                               page=1, page_size=0, total=0, total_pages=0, PREFIX=PREFIX, search_performed=False)

    # Preload warehouse id->code map to resolve entries that only store warehouseid
    try:
        ware_rows = dv_list_all(SETS['warehouse'])
    except Exception:
        ware_rows = []
    wh_id_to_code = {}
    for w in ware_rows:
        wid = str(w.get(f"{PREFIX}warehouseid") or '').strip()
        code = str(w.get(f"{PREFIX}makho") or '').strip()
        if wid and code:
            wh_id_to_code[wid] = code
    def _resolve_wh_code(row: dict) -> str:
        code = str(row.get(f"{PREFIX}warehouse") or '').strip()
        if code:
            return code
        wid = str(row.get(f"{PREFIX}warehouseid") or '').strip()
        if wid:
            return wh_id_to_code.get(wid, '')
        return ''

    # Load stock and aggregate into required columns
    try:
        all_stock = dv_list(SETS['stock'], top=50000)
    except Exception:
        all_stock = []
    rows_map = {}
    def _passes_prod_filters(code_val: str) -> bool:
        return bool(code_val) and (code_val in allowed_codes)
    for r in all_stock:
        code = (r.get(f"{PREFIX}masanpham") or '').strip()
        if not _passes_prod_filters(code):
            continue
        wh_code = _resolve_wh_code(r)
        region = _region_from_code(wh_code)
        if region not in {'HN','DN','HCM'}:
            continue
        try:
            qty = int(r.get(f"{PREFIX}soluongton") or 0)
        except Exception:
            qty = 0
        if qty == 0:
            continue
        mk_upper = (wh_code or '').upper()
        kind = 'MAIN'
        if 'DEMO' in mk_upper:
            kind = 'DEMO'
        elif 'MUON' in mk_upper:
            kind = 'MUON'
        if code not in rows_map:
            p = prod_meta.get(code) or {}
            rows_map[code] = {
                'code': code,
                'name': (p.get(f"{PREFIX}tensanpham") or '').strip(),
                'loai': (p.get(f"{PREFIX}loai") or '').strip(),
                'thuonghieu': (p.get(f"{PREFIX}thuonghieu") or '').strip(),
                'HN': 0, 'DN': 0, 'HCM': 0,
                'DEMO_HN': 0, 'DEMO_DN': 0, 'DEMO_HCM': 0,
                'MUON_HN': 0, 'MUON_DN': 0, 'MUON_HCM': 0,
                'total': 0,
            }
        if kind == 'MAIN':
            rows_map[code][region] += qty
        elif kind == 'DEMO':
            rows_map[code][f'DEMO_{region}'] += qty
        elif kind == 'MUON':
            rows_map[code][f'MUON_{region}'] += qty
    # compute totals and finalize rows list
    rows_all = []
    for code, rec in rows_map.items():
        rec['total'] = int(rec.get('HN', 0)) + int(rec.get('DN', 0)) + int(rec.get('HCM', 0))
        rows_all.append(rec)
    # sort by code
    # Sort only by product code (giữ nguyên thứ tự báo cáo cũ)
    rows_all.sort(key=lambda x: (x.get('code') or ''))

    total = len(rows_all)
    total_pages = (total + page_size - 1) // page_size if page_size > 0 else 1
    if page < 1:
        page = 1
    if page > total_pages and total_pages > 0:
        page = total_pages
    start = (page - 1) * page_size
    end = start + page_size
    rows = rows_all[start:end]

    return render_template('stock.html', rows=rows, ma=ma, tensp=tensp, loai=loai, thuonghieu=thuonghieu,
                           loai_options=loai_options, brand_options=brand_options,
                           page=page, page_size=page_size, total=total, total_pages=total_pages, PREFIX=PREFIX,
                           search_performed=True)


@app.route('/_special_details')
@login_required
def special_details():
    """AJAX: Chi tiết tồn kho theo kho DEMO/MƯỢN cho 1 sản phẩm và vùng.

    Query params:
      - ma: mã sản phẩm (bắt buộc)
      - kind: DEMO | MUON (bắt buộc)
      - region: HN | DN | HCM (bắt buộc)
    Trả về JSON: { ok, ma, kind, region, items: [{warehouse, qty, serials:[...] }], total_qty }
    """
    ma = (request.args.get('ma') or '').strip()
    ma_canon = _canon(ma)
    kind = (request.args.get('kind') or '').strip().upper()
    region = (request.args.get('region') or '').strip().upper()
    if not ma or kind not in {'DEMO','MUON'} or region not in {'HN','DN','HCM'}:
        return jsonify({ 'ok': False, 'msg': 'missing or invalid parameters' }), 400
    # Tìm danh sách kho thuộc vùng và loại (DEMO/MUON)
    try:
        allw = dv_list_all(SETS['warehouse'])
    except Exception:
        try:
            allw = dv_list(SETS['warehouse'], top=2000)
        except Exception:
            allw = []
    warehouse_code_map = {}
    warehouse_region_map = {}
    warehouse_name_map = {}
    for w in allw:
        code_raw = str(w.get(f"{PREFIX}makho") or '').strip()
        wid = str(w.get(f"{PREFIX}warehouseid") or '').strip()
        if wid and code_raw:
            warehouse_code_map[wid] = code_raw
        if wid:
            warehouse_name_map[wid] = str(w.get(f"{PREFIX}tenkho") or '').strip()
        region_raw = _region_from_code(code_raw)
        if not region_raw:
            try:
                region_raw = _region_from_code(w.get(f"{PREFIX}khuvuc") or '')
            except Exception:
                region_raw = ''
        if wid and region_raw:
            warehouse_region_map[wid] = region_raw
    def _code_from_inputs(code_val: str | None, wid_val: str | None) -> str:
        code_val = (code_val or '').strip()
        if code_val:
            return code_val
        wid_val = (wid_val or '').strip()
        if wid_val:
            return warehouse_code_map.get(wid_val, '')
        return ''
    def _region_from_inputs(code_val: str | None, wid_val: str | None) -> str:
        code_val = (code_val or '').strip()
        reg = _region_from_code(code_val) if code_val else ''
        if reg:
            return reg
        wid_val = (wid_val or '').strip()
        if wid_val:
            return warehouse_region_map.get(wid_val, '') or ''
        return ''

    special_code_map: dict[str, str] = {}
    def _register_special(code: str):
        norm = (code or '').strip()
        if not norm:
            return
        special_code_map[norm.upper()] = norm
    for w in allw:
        wid = str(w.get(f"{PREFIX}warehouseid") or '').strip()
        code = _code_from_inputs(w.get(f"{PREFIX}makho") or '', wid)
        if not code:
            continue
        mk = code.upper()
        if _region_from_inputs(code, wid) != region:
            continue
        if kind == 'DEMO' and 'DEMO' in mk:
            _register_special(code)
        elif kind == 'MUON' and 'MUON' in mk:
            _register_special(code)
    try:
        fallback_code, _fid = _resolve_special_dest(region, kind)
        if fallback_code:
            _register_special(fallback_code)
    except Exception:
        pass
    # Gom tồn theo kho và lấy serial chi tiết (nếu có)
    items = []
    total_qty = 0
    try:
        # fetch stock balances for this product (used both for qty + fallback special code detection)
        try:
            stocks = dv_list(SETS['stock'], top=10000, filter_q=f"{PREFIX}masanpham eq '{ma}'")
        except Exception:
            stocks = []
        if not stocks:
            try:
                all_stocks = dv_list_all(SETS['stock'])
            except Exception:
                all_stocks = []
            if all_stocks:
                stocks = [r for r in all_stocks if _canon(r.get(f"{PREFIX}masanpham")) == ma_canon]
        # Fallback: nếu kho DEMO/MƯỢN chưa được khai báo trong danh mục kho, suy ra từ dữ liệu tồn kho
        try:
            for r in stocks:
                wid = str(r.get(f"{PREFIX}warehouseid") or '').strip()
                whc = _code_from_inputs(r.get(f"{PREFIX}warehouse") or '', wid)
                if not whc:
                    continue
                reg_wh = _region_from_inputs(whc, wid)
                if reg_wh != region:
                    continue
                mk = whc.upper()
                if kind == 'DEMO' and 'DEMO' in mk:
                    _register_special(whc)
                elif kind == 'MUON' and 'MUON' in mk:
                    _register_special(whc)
        except Exception:
            pass
        if special_code_map:
            stock_by_wh = {}
            for r in stocks:
                wid = str(r.get(f"{PREFIX}warehouseid") or '').strip()
                whc = _code_from_inputs(r.get(f"{PREFIX}warehouse") or '', wid)
                norm = (whc or '').strip().upper()
                if norm in special_code_map:
                    try:
                        q = int(r.get(f"{PREFIX}soluongton") or 0)
                    except Exception:
                        q = 0
                    stock_by_wh[norm] = stock_by_wh.get(norm, 0) + q
        else:
            stock_by_wh = {}
        try:
            serial_rows = dv_list_all(SETS['serial'], filter_q=f"{PREFIX}masanpham eq '{ma}'")
        except Exception:
            serial_rows = []
        if not serial_rows:
            try:
                serial_rows_all = dv_list_all(SETS['serial'])
            except Exception:
                serial_rows_all = []
            if serial_rows_all:
                serial_rows = [s for s in serial_rows_all if _canon(s.get(f"{PREFIX}masanpham")) == ma_canon]
        serials_by_wh = {}
        serial_value_map = {}
        for s in serial_rows:
            wid = str(s.get(f"{PREFIX}warehouseid") or '').strip()
            whc = _code_from_inputs(s.get(f"{PREFIX}warehouse") or '', wid)
            norm = (whc or '').strip().upper()
            reg_wh = _region_from_inputs(whc, wid)
            if reg_wh == region:
                mk = whc.upper()
                if kind == 'DEMO' and 'DEMO' in mk:
                    _register_special(whc)
                elif kind == 'MUON' and 'MUON' in mk:
                    _register_special(whc)
            # Serial rows can retain ngayxuat from historical exports, so rely on current warehouse instead.
            if norm in special_code_map:
                sval = str(s.get(f"{PREFIX}serial") or '').strip()
                if sval:
                    serials_by_wh.setdefault(norm, []).append(sval)
                    key = sval.strip().upper()
                    if key and key not in serial_value_map:
                        serial_value_map[key] = sval
        if special_code_map:
            stock_by_wh = stock_by_wh or {k: 0 for k in special_code_map.keys()}
            # Build details map: find latest matching transfer for each serial regardless of casing
            serial_detail_map = {}
            transfer_rows_cache = None
            def _all_transfers():
                nonlocal transfer_rows_cache
                if transfer_rows_cache is None:
                    try:
                        transfer_rows_cache = dv_list_all(SETS['transfer'], orderby="createdon desc")
                    except Exception:
                        transfer_rows_cache = []
                return transfer_rows_cache
            serial_targets = { (ser or '').strip().upper() for slist in serials_by_wh.values() for ser in slist if ser }
            if serial_targets:
                fallback_rows = {}
                try:
                    rows_t = dv_list(SETS['transfer'], top=2000, filter_q=f"{PREFIX}masanpham eq '{ma}'", orderby="createdon desc")
                except Exception:
                    rows_t = []
                if not rows_t:
                    rows_t = [r for r in _all_transfers() if _canon(r.get(f"{PREFIX}masanpham")) == ma_canon]
                for tr in rows_t or []:
                    ser_raw = str(tr.get(f"{PREFIX}serial") or '').strip()
                    if not ser_raw:
                        continue
                    ser_key = ser_raw.upper()
                    if ser_key not in serial_targets or ser_key in serial_detail_map:
                        continue
                    note_l = str(tr.get(f"{PREFIX}note") or '').lower()
                    flow = str(tr.get(f"{PREFIX}flow_type") or '').lower()
                    is_demo = bool(tr.get(f"{PREFIX}is_demo") or False)
                    to_code = str(tr.get(f"{PREFIX}to") or '').strip()
                    kind_ok = False
                    if kind == 'DEMO':
                        kind_ok = ('demo' in note_l) or (flow == 'demo') or is_demo
                    else:
                        kind_ok = ('muon' in note_l) or (flow == 'muon')
                    if not kind_ok:
                        continue
                    if to_code and to_code.strip().upper() in special_code_map:
                        serial_detail_map[ser_key] = tr
                        continue
                    if ser_key not in fallback_rows:
                        fallback_rows[ser_key] = tr
                for key, row in fallback_rows.items():
                    if key not in serial_detail_map:
                        serial_detail_map[key] = row
                missing_keys = serial_targets - set(serial_detail_map.keys())
                if missing_keys:
                    for key in missing_keys:
                        orig = serial_value_map.get(key, key)
                        rows_m = []
                        try:
                            rows_m = dv_list(SETS['transfer'], top=20, filter_q=f"{PREFIX}serial eq '{orig}'", orderby="createdon desc")
                        except Exception:
                            rows_m = []
                        if not rows_m:
                            rows_m = [r for r in _all_transfers() if _canon(r.get(f"{PREFIX}serial")) == key]
                        picked = None
                        for tr in rows_m or []:
                            note_l = str(tr.get(f"{PREFIX}note") or '').lower()
                            flow = str(tr.get(f"{PREFIX}flow_type") or '').lower()
                            is_demo = bool(tr.get(f"{PREFIX}is_demo") or False)
                            to_code = str(tr.get(f"{PREFIX}to") or '').strip()
                            kind_ok = False
                            if kind == 'DEMO':
                                kind_ok = ('demo' in note_l) or (flow == 'demo') or is_demo
                            else:
                                kind_ok = ('muon' in note_l) or (flow == 'muon')
                            if not kind_ok:
                                continue
                            if to_code and to_code.strip().upper() in special_code_map:
                                picked = tr
                                break
                            if not picked:
                                picked = tr
                        if picked:
                            serial_detail_map[key] = picked
                # Convert transfer rows into lightweight dicts
                for key, picked in list(serial_detail_map.items()):
                    ts = picked.get(f"{PREFIX}timestamp") or picked.get('createdon')
                    cust = picked.get(f"{PREFIX}customer") or ''
                    if not cust:
                        try:
                            raw_note = str(picked.get(f"{PREFIX}note") or '')
                            if 'KH:' in raw_note:
                                seg = raw_note.split('KH:', 1)[1].strip()
                                if '|' in seg:
                                    seg = seg.split('|', 1)[0].strip()
                                cust = seg
                        except Exception:
                            pass
                    borrower = picked.get(f"{PREFIX}borrower") or ''
                    reason = picked.get(f"{PREFIX}reason") or ''
                    giver = picked.get(f"{PREFIX}giver") or ''
                    serial_raw = serial_value_map.get(key, key)
                    serial_detail_map[key] = {
                        'serial_raw': serial_raw,
                        'timestamp': ts,
                        'customer': cust,
                        'borrower': borrower,
                        'reason': reason,
                        'giver': giver,
                        'from': picked.get(f"{PREFIX}from"),
                        'to': picked.get(f"{PREFIX}to"),
                        'note': picked.get(f"{PREFIX}note"),
                    }
                # ensure serial lists include entries derived from transfer logs
                for key, info in serial_detail_map.items():
                    to_norm = _canon(info.get('to'))
                    if to_norm and to_norm in special_code_map:
                        val = info.get('serial_raw') or serial_value_map.get(key) or key
                        if val:
                            bucket = serials_by_wh.setdefault(to_norm, [])
                            if val not in bucket:
                                bucket.append(val)
            # Build items list for each special warehouse code
            for norm in sorted(special_code_map.keys()):
                display_code = special_code_map.get(norm, norm)
                qty = int(stock_by_wh.get(norm, 0))
                serials = serials_by_wh.get(norm, [])
                # tổng qty: ưu tiên số lượng tồn kho; nếu bằng 0 nhưng có serials, dùng len(serials)
                q_final = qty if qty > 0 else len([s for s in serials if s])
                if q_final > 0:
                    # enrich serials with details if available
                    ser_details = []
                    for s in serials:
                        key = (s or '').strip().upper()
                        info = serial_detail_map.get(key) or {}
                        ser_details.append({
                            'serial': info.get('serial_raw', s) or s,
                            'customer': info.get('customer',''),
                            'borrower': info.get('borrower',''),
                            'reason': info.get('reason',''),
                            'giver': info.get('giver',''),
                            'timestamp': info.get('timestamp',''),
                            'from': info.get('from',''),
                            'to': info.get('to',''),
                            'note': info.get('note','')
                        })
                    items.append({'warehouse': display_code, 'qty': q_final, 'serials': serials, 'serial_details': ser_details})
                    total_qty += q_final
    except Exception:
        items = items if 'items' in locals() else []
    return jsonify({ 'ok': True, 'ma': ma, 'kind': kind, 'region': region, 'items': items, 'total_qty': total_qty })


@app.route('/borrow', methods=['GET', 'POST'])
@login_required
def borrow():
    # The legacy "Mượn/Trả" UI (templates/borrow.html) has been removed.
    # Keep the route to preserve any programmatic integrations, but redirect users
    # to the muon (mượn) page which continues to handle borrow/return workflows.
    flash('Giao diện "Mượn/Trả" đã bị gỡ; vui lòng sử dụng trang "Mượn" để thao tác.', 'info')
    try:
        return redirect(url_for('muon_transfer'))
    except Exception:
        return redirect(url_for('index'))

@app.route('/stock.csv')
@login_required
def stock_csv():
    # Use the same filters and aggregation as the HTML stock report
    ma = (request.args.get('ma') or '').strip()
    tensp = (request.args.get('tensp') or '').strip()
    loai = (request.args.get('loai') or '').strip()
    thuonghieu = (request.args.get('thuonghieu') or '').strip()
    serial = (request.args.get('serial') or '').strip()

    # Resolve product filters
    _pf = _resolve_product_filter(request.args)
    allowed_codes = _pf['allowed_codes']
    prod_meta = _pf['prod_meta']

    # Load stock and aggregate into matrix columns like the HTML view
    try:
        ware_rows = dv_list_all(SETS['warehouse'])
    except Exception:
        ware_rows = []
    wh_id_to_code = {}
    for w in ware_rows:
        wid = str(w.get(f"{PREFIX}warehouseid") or '').strip()
        code = str(w.get(f"{PREFIX}makho") or '').strip()
        if wid and code:
            wh_id_to_code[wid] = code
    def _resolve_wh_code(row: dict) -> str:
        code = str(row.get(f"{PREFIX}warehouse") or '').strip()
        if code:
            return code
        wid = str(row.get(f"{PREFIX}warehouseid") or '').strip()
        if wid:
            return wh_id_to_code.get(wid, '')
        return ''

    try:
        all_stock = dv_list(SETS['stock'], top=50000)
    except Exception:
        all_stock = []
    rows_map = {}
    def _passes(code):
        return bool(code) and (code in allowed_codes)
    for r in all_stock:
        code = (r.get(f"{PREFIX}masanpham") or '').strip()
        if not _passes(code):
            continue
        wh_code = _resolve_wh_code(r)
        region = _region_from_code(wh_code)
        if region not in {'HN','DN','HCM'}:
            continue
        try:
            qty = int(r.get(f"{PREFIX}soluongton") or 0)
        except Exception:
            qty = 0
        if qty == 0:
            continue
        mk_upper = (wh_code or '').upper()
        kind = 'MAIN'
        if 'DEMO' in mk_upper:
            kind = 'DEMO'
        elif 'MUON' in mk_upper:
            kind = 'MUON'
        if code not in rows_map:
            p = prod_meta.get(code) or {}
            rows_map[code] = {
                'code': code,
                'name': (p.get(f"{PREFIX}tensanpham") or '').strip(),
                'HN': 0, 'DN': 0, 'HCM': 0,
                'DEMO_HN': 0, 'DEMO_DN': 0, 'DEMO_HCM': 0,
                'MUON_HN': 0, 'MUON_DN': 0, 'MUON_HCM': 0,
                'total': 0,
            }
        if kind == 'MAIN':
            rows_map[code][region] += qty
        elif kind == 'DEMO':
            rows_map[code][f'DEMO_{region}'] += qty
        elif kind == 'MUON':
            rows_map[code][f'MUON_{region}'] += qty
    # Finalize rows and write CSV
    rows_all = []
    for code, rec in rows_map.items():
        rec['total'] = int(rec.get('HN', 0)) + int(rec.get('DN', 0)) + int(rec.get('HCM', 0))
        rows_all.append(rec)
    rows_all.sort(key=lambda x: (x.get('code') or ''))

    import csv, io
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['masp','tensanpham','HN','DN','HCM','DEMO_HN','DEMO_DN','DEMO_HCM','MUON_HN','MUON_DN','MUON_HCM','tong_ton'])
    for r in rows_all:
        writer.writerow([
            r['code'], r['name'], r['HN'], r['DN'], r['HCM'], r['DEMO_HN'], r['DEMO_DN'], r['DEMO_HCM'], r['MUON_HN'], r['MUON_DN'], r['MUON_HCM'], r['total']
        ])
    resp = make_response('\ufeff' + output.getvalue())
    resp.headers['Content-Type'] = 'text/csv; charset=utf-8'
    resp.headers['Content-Disposition'] = 'attachment; filename=stock_report.csv'
    return resp

@app.route('/history_export.csv')
@login_required
def history_export_csv():
    rows = dv_list_all(SETS['export'], orderby=f"createdon desc")
    import csv, io
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['timestamp','masanpham','serial','warehousefrom','quantity','note'])
    for r in rows:
        writer.writerow([r.get(f"{PREFIX}timestamp"), r.get(f"{PREFIX}masanpham"), r.get(f"{PREFIX}serial"), r.get(f"{PREFIX}warehousefrom"), r.get(f"{PREFIX}quantity"), r.get(f"{PREFIX}note")])
    resp = make_response('\ufeff' + output.getvalue())
    resp.headers['Content-Type'] = 'text/csv; charset=utf-8'
    resp.headers['Content-Disposition'] = 'attachment; filename=history_export.csv'
    return resp

@app.route('/history_transfer.csv')
@login_required
def history_transfer_csv():
    rows = dv_list_all(SETS['transfer'], orderby=f"createdon desc")
    import csv, io
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['timestamp','masanpham','serial','from','to','note'])
    for r in rows:
        writer.writerow([r.get(f"{PREFIX}timestamp"), r.get(f"{PREFIX}masanpham"), r.get(f"{PREFIX}serial"), r.get(f"{PREFIX}from"), r.get(f"{PREFIX}to"), r.get(f"{PREFIX}note")])
    resp = make_response('\ufeff' + output.getvalue())
    resp.headers['Content-Type'] = 'text/csv; charset=utf-8'
    resp.headers['Content-Disposition'] = 'attachment; filename=history_transfer.csv'
    return resp

if __name__ == '__main__':
    port = int(os.getenv('PORT', '8000'))
    app.run(host='0.0.0.0', port=port, debug=True)
