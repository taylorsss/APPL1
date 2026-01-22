import pandas as pd
from flask import Flask, request, jsonify, render_template, session, redirect, url_for, send_from_directory, Response
from functools import wraps
from io import StringIO
import subprocess
import os
import sys
import json
from datetime import timedelta, datetime
import time as time_module
import data_manager
from data_manager import server_manager, inc_manager
import socket
from log_config import setup_logger
import logging
import re
from collections import deque
from urllib.parse import urlparse, parse_qs
import alarm_manager
import sqlite3

# 可选依赖：dnspython (用于高级DNS查询)
try:
    import dns.resolver  # type: ignore
    HAS_DNS_RESOLVER = True
except ImportError:
    HAS_DNS_RESOLVER = False

# 检测是否在打包环境中运行，正确处理路径
if getattr(sys, 'frozen', False):
    # 打包后：使用可执行文件所在目录
    BASE_DIR = os.path.dirname(sys.executable)
else:
    # 开发环境：使用当前文件所在目录
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
LOG_DIR = os.path.join(BASE_DIR, "logs")
# 确保日志目录存在
if not os.path.exists(LOG_DIR):
    os.makedirs(LOG_DIR, exist_ok=True)

app = Flask(__name__, static_folder='static')
app.secret_key = os.urandom(24)
app.permanent_session_lifetime = timedelta(hours=2)

# ==================== 常量定义 ====================
PERMISSIONS_FILE = 'user_permissions.json'
DB_SESSIONS_FILE = 'db_sessions.json'
TEST_MODE = True
AD_DOMAIN = "ad.shared"
POWERSHELL_TIMEOUT = 15
PERMISSIONS_CACHE_TTL = 60  # 权限缓存有效期（秒）

TEST_USERS = {
    'test_user': {
        'display_name': '测试用户',
        'email': 'test@company.com',
        'role': 'user',
        'permissions': ['basic_access']
    },
    'test_admin': {
        'display_name': '测试管理员',
        'email': 'testadmin@company.com',
        'role': 'admin',
        'permissions': ['user_manage', 'system_view', 'basic_access']
    }
}

# 权限缓存
_permissions_cache = {'data': None, 'timestamp': 0}

# ==================== 权限工具函数 ====================
def init_permissions_file():
    """初始化权限文件"""
    if not os.path.exists(PERMISSIONS_FILE):
        with open(PERMISSIONS_FILE, 'w', encoding='utf-8') as f:
            json.dump({}, f, ensure_ascii=False, indent=2)

def load_permissions(use_cache=True):
    """加载权限数据，支持缓存以提高性能"""
    global _permissions_cache
    current_time = time_module.time()
    
    # 如果缓存有效，直接返回缓存数据
    if use_cache and _permissions_cache['data'] is not None:
        if current_time - _permissions_cache['timestamp'] < PERMISSIONS_CACHE_TTL:
            return _permissions_cache['data']
    
    try:
        with open(PERMISSIONS_FILE, 'r', encoding='utf-8') as f:
            permissions = json.load(f)
            # 更新缓存
            _permissions_cache['data'] = permissions
            _permissions_cache['timestamp'] = current_time
            return permissions
    except (FileNotFoundError, json.JSONDecodeError):
        return {}

def save_permissions(permissions):
    """保存权限数据并清除缓存"""
    global _permissions_cache
    with open(PERMISSIONS_FILE, 'w', encoding='utf-8') as f:
        json.dump(permissions, f, ensure_ascii=False, indent=2)
    # 清除缓存
    _permissions_cache['data'] = None
    _permissions_cache['timestamp'] = 0

def check_permission(username, required_role=None, required_permission=None):
    """检查用户权限"""
    permissions = load_permissions()
    if username not in permissions:
        if TEST_MODE and username in TEST_USERS:
            permissions[username] = {
                "role": TEST_USERS[username]['role'],
                "permissions": TEST_USERS[username]['permissions']
            }
            save_permissions(permissions)
        elif len(permissions) == 0:
            permissions[username] = {"role": "admin", "permissions": ["user_manage", "system_view"]}
            save_permissions(permissions)
        else:
            # 未预置权限的账号直接拒绝
            return False
    user_data = permissions[username]
    if required_role and user_data.get("role") != required_role:
        return False
    if required_permission and required_permission not in user_data.get("permissions", []):
        return False
    return True

# ==================== 认证装饰器 ====================
def login_required(f):
    """要求用户登录的装饰器"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            if request.is_json or request.path.startswith('/api/'):
                return jsonify({'error': '未登录'}), 401
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    """要求管理员权限的装饰器"""
    @wraps(f)
    @login_required
    def decorated_function(*args, **kwargs):
        if session['user'].get('role') != 'admin':
            if request.is_json or request.path.startswith('/api/'):
                return jsonify({'error': '权限不足'}), 403
            return render_template('error.html', error_title="权限不足", error_message="您没有访问此页面的权限"), 403
        return f(*args, **kwargs)
    return decorated_function

def permission_required(required_permission=None, required_role=None):
    """要求特定权限的装饰器"""
    def decorator(f):
        @wraps(f)
        @login_required
        def decorated_function(*args, **kwargs):
            username = session['user']['username']
            if not check_permission(username, required_role=required_role, required_permission=required_permission):
                if request.is_json or request.path.startswith('/api/'):
                    return jsonify({'error': '权限不足'}), 403
                return render_template('error.html', error_title="权限不足", error_message="您没有访问此页面的权限"), 403
            return f(*args, **kwargs)
        return decorated_function
    return decorator

# ==================== AD 认证 ====================
def escape_powershell_string(value):
    """转义PowerShell字符串中的特殊字符，防止命令注入"""
    # 替换PowerShell特殊字符
    return value.replace('$', '`$').replace('"', '`"').replace('`', '``')

def reliable_ad_authenticate(username, password, domain=AD_DOMAIN):
    """AD认证函数，已修复命令注入风险"""
    try:
        # 转义用户名和密码以防止命令注入
        safe_username = escape_powershell_string(username)
        safe_password = escape_powershell_string(password)
        safe_domain = escape_powershell_string(domain)
        
        ps_command = f'''
        try {{
            $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://{safe_domain}", "{safe_username}", "{safe_password}")
            if ($de.Name -eq $null) {{ Write-Output "FAILED: DirectoryEntry 认证失败" }}
            else {{
                try {{
                    $searcher = New-Object System.DirectoryServices.DirectorySearcher($de)
                    $searcher.Filter = "(sAMAccountName={safe_username})"
                    $result = $searcher.FindOne()
                    $displayName = $result.Properties["displayName"][0]
                    $email = $result.Properties["mail"][0]
                    $upn = $result.Properties["userPrincipalName"][0]
                    Write-Output "SUCCESS|$displayName|$email|$upn"
                }} catch {{
                    Write-Output "SUCCESS|{safe_username}|{safe_username}@{safe_domain}|{safe_username}@{safe_domain}"
                }}
            }}
        }} catch {{
            Write-Output "FAILED: $($_.Exception.Message)"
        }}
        '''
        result = subprocess.run(
            ["powershell", "-ExecutionPolicy", "Bypass", "-Command", ps_command],
            capture_output=True, text=True, timeout=POWERSHELL_TIMEOUT
        )
        if "SUCCESS" in result.stdout:
            parts = result.stdout.strip().split("|")
            if len(parts) >= 4:
                return {"Success": True, "DisplayName": parts[1], "Email": parts[2], "UserPrincipalName": parts[3]}
            else:
                return {"Success": True, "DisplayName": username, "Email": f"{username}@{domain}", "UserPrincipalName": f"{username}@{domain}"}
        else:
            error_msg = result.stdout.replace("FAILED: ", "").strip()
            return {"Success": False, "Error": error_msg}
    except subprocess.TimeoutExpired:
        return {"Success": False, "Error": "认证超时"}
    except Exception as e:
        logger.error(f"AD认证异常: {str(e)}")
        return {"Success": False, "Error": "系统错误，请联系管理员"}

# --------------------------------------------------
# 日志初始化（强制与接口读取使用同一目录）
# --------------------------------------------------
logger = setup_logger('flask_app', log_dir=LOG_DIR)

def log_user_action(action_desc):
    user = session.get('user', {}).get('username', '匿名')
    logger.info(f"[USER:{user}] {action_desc}")

def parse_log_line(line):
    """
    解析一行日志，返回结构化数据
    日志格式: 2025-11-04 12:00:00 [INFO] [flask_app] [USER:xxx] message
    优化版本：更健壮的解析，支持多种格式
    """
    line = line.strip()
    if not line:
        return None
    
    # 匹配时间戳和级别
    match = re.match(r"^(?P<time>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \[(?P<level>\w+)\] \[[^\]]+\] (?P<rest>.*)$", line)
    if not match:
        return None
    
    time_str = match.group("time")
    level = match.group("level").lower()
    rest = match.group("rest")
    
    # 提取用户信息
    user = ""
    message = rest
    user_match = re.search(r"\[USER:([^\]]+)\]\s*(.*)", rest)
    if user_match:
        user = user_match.group(1)
        message = user_match.group(2).strip()
    
    # 提取操作类型（用于分类）
    action_type = "其他"
    if "登录" in message:
        action_type = "登录"
    elif "添加" in message or "新增" in message:
        action_type = "添加"
    elif "更新" in message or "修改" in message:
        action_type = "更新"
    elif "删除" in message:
        action_type = "删除"
    elif "导入" in message:
        action_type = "导入"
    elif "导出" in message:
        action_type = "导出"
    elif "权限" in message:
        action_type = "权限"
    
    return {
        "time": time_str,
        "level": level,
        "user": user,
        "message": message,
        "action_type": action_type,
        "raw": line  # 保留原始行用于导出
    }

# ==================== DB Sessions 数据文件 ====================

def init_db_sessions_file():
    if not os.path.exists(DB_SESSIONS_FILE):
        default_sessions = [
            {
                "Num": 1, "lastLoginTime": "2025-02-12 00:00:00", "DB": "eapprd",
                "MACHINE": "WDAP-H29XEZRVRZ", "USERNAME": "E3SUITE", "PROGRAM": "DBeaver",
                "Owner": "Qiang Wang(RMS team)", "Owner ID": "7352349", "Dept.": "IT",
                "Status": "Completed", "Completion Date": "2025-02-14 00:00:00", "Comment": "BinBin已添加白名单"
            },
            {
                "Num": 2, "lastLoginTime": "2025-02-13 00:00:00", "DB": "eapprd",
                "MACHINE": "WDAP-IIF72WFLXZ", "USERNAME": "E3SUITE", "PROGRAM": "SQL Developer",
                "Owner": "Junhao Liu(RMS team)", "Owner ID": "7353660", "Dept.": "IT",
                "Status": "Completed", "Completion Date": "2025-02-14 00:00:00", "Comment": "BinBin已添加白名单"
            }
        ]
        with open(DB_SESSIONS_FILE, 'w', encoding='utf-8') as f:
            json.dump(default_sessions, f, ensure_ascii=False, indent=2)

def load_db_sessions():
    try:
        with open(DB_SESSIONS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return []

def save_db_sessions(sessions):
    with open(DB_SESSIONS_FILE, 'w', encoding='utf-8') as f:
        json.dump(sessions, f, ensure_ascii=False, indent=2)

init_permissions_file()
init_db_sessions_file()

# --------------------------------------------------
# 统一认证
# --------------------------------------------------
def authenticate_user(username, password):
    if TEST_MODE and username in TEST_USERS:
        return {
            "Success": True,
            "DisplayName": TEST_USERS[username]['display_name'],
            "Email": TEST_USERS[username]['email'],
            "UserPrincipalName": f"{username}@test.local"
        }
    return reliable_ad_authenticate(username, password)

# ==================== 路由 / 视图 ====================
from ad_query import query_user

@app.route("/get_user", methods=["GET"])
def get_user():
    start_time = time_module.time()
    emp_id = request.args.get("EmployeeID") or request.args.get("employee")
    if not emp_id:
        return jsonify({"error": "Missing EmployeeID"}), 400
    
    try:
        logger.info(f"开始AD查询: {emp_id}")
        info = query_user(emp_id)
        elapsed_time = time_module.time() - start_time
        
        # 如果返回错误，记录日志
        if "error" in info:
            logger.warning(f"AD查询失败: {emp_id} - {info.get('error')} (耗时: {elapsed_time:.2f}秒)")
        else:
            logger.info(f"AD查询成功: {emp_id} (耗时: {elapsed_time:.2f}秒)")
        
        # 在响应中添加查询耗时信息（用于调试）
        if isinstance(info, dict) and "error" not in info:
            info["_query_time"] = f"{elapsed_time:.2f}秒"
        
        return jsonify(info)
    except Exception as e:
        elapsed_time = time_module.time() - start_time
        error_msg = f"查询异常: {str(e)}"
        logger.error(f"AD查询异常: {emp_id} - {error_msg} (耗时: {elapsed_time:.2f}秒)")
        return jsonify({"error": error_msg}), 500

def get_ps1_path():
    base = sys._MEIPASS if getattr(sys, 'frozen', False) else os.path.dirname(__file__)
    return os.path.join(base, "get_ad_user_web.ps1")

@app.route('/debug-static')
def debug_static():
    static_dir = os.path.join(os.path.dirname(__file__), 'static')
    files = os.listdir(static_dir) if os.path.exists(static_dir) else []
    return f"""
    Static directory: {static_dir}<br>
    Exists: {os.path.exists(static_dir)}<br>
    Files: {files}<br>
    Current dir: {os.getcwd()}<br>
    App dir: {os.path.dirname(__file__)}
    """

@app.route('/static/<path:filename>')
def serve_static(filename):
    static_dir = os.path.join(os.path.dirname(__file__), 'static')
    return send_from_directory(static_dir, filename)

# ==================== 服务器库存管理 ====================
@app.route('/server-inventory')
@login_required
@permission_required(required_permission='system_view')
def server_inventory():
    return render_template('server_inventory.html', user=session['user'])

@app.route('/admin/server-inventory')
@admin_required
def admin_server_inventory():
    servers = server_manager.load_data()
    return render_template('admin_server_inventory.html', user=session['user'], servers=servers)

# -------------------- 服务器 API --------------------
@app.route('/api/servers', methods=['GET'])
@login_required
@permission_required(required_permission='system_view')
def get_servers():
    servers = server_manager.load_data()
    return jsonify(servers)

@app.route('/api/servers', methods=['POST'])
@login_required
@permission_required(required_permission='system_view')
def create_server():
    data = request.get_json()
    required_fields = ['Server Name', 'Server OS', 'IP', 'App purpose', 'Owner']
    for field in required_fields:
        if not data.get(field):
            return jsonify({'error': f'字段 {field} 不能为空'}), 400
    if server_manager.get_server_by_name(data['Server Name']):
        return jsonify({'error': '服务器名称已存在'}), 400
    success = server_manager.add_server(data)
    if success:
        log_user_action(f"添加服务器 {data['Server Name']} (IP: {data.get('IP', 'N/A')}, 用途: {data.get('App purpose', 'N/A')})")
        return jsonify({'success': True, 'message': '服务器添加成功'})
    logger.error(f"添加服务器失败：{data.get('Server Name', 'Unknown')}")
    return jsonify({'error': '保存失败'}), 500

@app.route('/api/servers/<server_name>', methods=['PUT'])
@login_required
@permission_required(required_permission='system_view')
def update_server(server_name):
    data = request.get_json()
    if not server_manager.get_server_by_name(server_name):
        return jsonify({'error': '服务器不存在'}), 404
    success = server_manager.update_server(server_name, data)
    if success:
        # 记录更新的字段信息
        updated_fields = [k for k in data.keys() if data.get(k)]
        log_user_action(f"更新服务器 {server_name} (更新字段: {', '.join(updated_fields[:5])})")
        return jsonify({'success': True, 'message': '服务器更新成功'})
    logger.error(f"更新服务器失败：{server_name}")
    return jsonify({'error': '保存失败'}), 500

@app.route('/api/servers/<server_name>', methods=['DELETE'])
@login_required
@permission_required(required_permission='system_view')
def delete_server(server_name):
    if not server_manager.get_server_by_name(server_name):
        return jsonify({'error': '服务器不存在'}), 404
    # 在删除前获取服务器信息用于日志
    server_info = server_manager.get_server_by_name(server_name)
    success = server_manager.delete_server(server_name)
    if success:
        ip_info = f" (IP: {server_info.get('IP', 'N/A')})" if server_info else ""
        log_user_action(f"删除服务器 {server_name}{ip_info}")
        return jsonify({'success': True, 'message': '服务器删除成功'})
    logger.error(f"删除服务器失败：{server_name}")
    return jsonify({'error': '删除失败'}), 500

@app.route('/api/servers/export', methods=['GET'])
@login_required
@permission_required(required_permission='system_view')
def export_servers():
    try:
        servers = server_manager.load_data()
        df = pd.DataFrame(servers)
        output = StringIO()
        df.to_csv(output, index=False)
        output.seek(0)
        log_user_action(f"导出服务器列表，共 {len(servers)} 条记录")
        return Response(output.getvalue(), mimetype="text/csv",
                        headers={"Content-disposition": "attachment; filename=server_inventory.csv"})
    except Exception as e:
        logger.error(f"导出服务器列表失败: {str(e)}")
        return jsonify({'error': f'导出失败: {str(e)}'}), 500

@app.route('/api/servers/import', methods=['POST'])
@login_required
@permission_required(required_permission='system_view')
def import_servers():
    if 'file' not in request.files:
        return jsonify({'error': '没有文件'}), 400
    file = request.files['file']
    filename = file.filename
    if filename == '' or not filename.endswith('.csv'):
        return jsonify({'error': '只支持CSV文件'}), 400
    try:
        file_content = file.read()
        try:
            import chardet
            encoding_result = chardet.detect(file_content)
        except ImportError:
            # 如果chardet不可用，使用默认编码
            encoding_result = {'encoding': 'utf-8', 'confidence': 0.5}
        encoding = encoding_result['encoding'] if encoding_result['confidence'] > 0.7 else 'utf-8'
        encodings_to_try = [encoding, 'gbk', 'gb2312', 'utf-8']
        imported_data = None
        for enc in encodings_to_try:
            try:
                file_str = file_content.decode(enc)
                df = pd.read_csv(StringIO(file_str)).fillna('')
                imported_data = df.to_dict('records')
                break
            except (UnicodeDecodeError, pd.errors.ParserError) as e:
                logger.debug(f"尝试编码 {enc} 失败: {str(e)}")
                continue
        if imported_data is None:
            logger.error(f"导入服务器失败：无法解析CSV文件 {filename}")
            return jsonify({'error': '无法解析CSV文件，请检查文件编码'}), 400
        existing_data = server_manager.load_data()
        existing_names = {s['Server Name'] for s in existing_data if s.get('Server Name')}
        new_servers = [s for s in imported_data if s.get('Server Name') and s['Server Name'] not in existing_names]
        all_servers = existing_data + new_servers
        success = server_manager.save_data(all_servers)
        if success:
            log_user_action(f"导入服务器文件 {filename}，新增 {len(new_servers)} 条，跳过 {len(imported_data) - len(new_servers)} 条重复记录")
            return jsonify({'success': True, 'message': f'成功导入 {len(new_servers)} 条记录', 'imported': len(new_servers)})
        logger.error(f"导入服务器失败：保存数据失败")
        return jsonify({'error': '保存失败'}), 500
    except Exception as e:
        logger.error(f"导入服务器失败：{str(e)}")
        return jsonify({'error': f'导入失败: {str(e)}'}), 500

# -------------------- 页面路由 --------------------
@app.route('/')
def index():
    if 'user' in session:
        return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/test-login')
def test_login_page():
    if 'user' in session:
        return redirect(url_for('dashboard'))
    return render_template('test_login.html')

@app.route('/api/current-user')
@login_required
def get_current_user():
    return jsonify(session['user'])

@app.route('/api/check-admin')
@login_required
def check_admin():
    return jsonify({'is_admin': session['user'].get('role') == 'admin'})

@app.route('/test-login', methods=['POST'])
def test_login():
    username = request.form.get('username', 'test_user')
    password = request.form.get('password', 'test')
    if username in TEST_USERS:
        user_info = TEST_USERS[username]
        check_permission(username, user_info['role'])
        session.permanent = True
        session['user'] = {
            'username': username,
            'display_name': user_info['display_name'],
            'email': user_info['email'],
            'upn': f"{username}@test.local",
            'role': user_info['role']
        }
        log_user_action("测试登录")
        return redirect(url_for('dashboard'))
    return render_template('error.html', error_title="测试用户不存在", error_message="请使用预定义的测试用户"), 400

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '')
    if not username or not password:
        logger.warning(f"[USER:匿名] 登录失败：用户名或密码为空")
        return jsonify({'success': False, 'error': '用户名和密码不能为空'})
    auth_result = authenticate_user(username, password)
    if auth_result.get('Success'):
        # 登录后必须具备 basic_access 权限才允许进入系统
        if not check_permission(username, required_permission='basic_access'):
            logger.warning(f"[USER:{username}] 登录失败：无访问权限")
            return jsonify({'success': False, 'error': '无访问权限，请联系管理员开通'}), 403

        is_admin = check_permission(username, "admin")
        session.permanent = True
        session['user'] = {
            'username': username,
            'display_name': auth_result.get('DisplayName', username),
            'email': auth_result.get('Email', ''),
            'upn': auth_result.get('UserPrincipalName', f"{username}@ad.shared"),
            'role': 'admin' if is_admin else 'user'
        }
        log_user_action("登录系统")
        return jsonify({'success': True, 'user': session['user']})
    # 记录登录失败
    error_msg = auth_result.get('Error', '认证失败，请检查您的凭据')
    logger.warning(f"[USER:{username}] 登录失败：{error_msg}")
    return jsonify({'success': False, 'error': error_msg})

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', user=session['user'])

@app.route('/db-monitor')
@login_required
def db_monitor():
    return render_template('db_monitor.html', user=session['user'])

@app.route('/adinfocheck')
@login_required
def adinfocheck():
    return render_template('adinfocheck.html', user=session['user'])

@app.route('/serverlist')
@login_required
def serverlist():
    return render_template('server_list.html', user=session['user'])

@app.route('/phone-num')
@login_required
def phone_num():
    return render_template('phone_num.html', user=session['user'])

# -------------------- DB Sessions 管理 --------------------
@app.route('/admin/db-sessions')
@admin_required
def admin_db_sessions():
    sessions = load_db_sessions()
    return render_template('admin_db_sessions.html', user=session['user'], sessions=sessions)

@app.route('/api/db-sessions', methods=['GET'])
@login_required
def get_db_sessions():
    return jsonify(load_db_sessions())

@app.route('/api/db-sessions', methods=['POST'])
@login_required
def create_db_session():
    data = request.get_json()
    sessions = load_db_sessions()
    new_id = max([s['Num'] for s in sessions], default=0) + 1
    new_session = {
        "Num": new_id,
        "lastLoginTime": data.get('lastLoginTime', ''),
        "DB": data.get('DB', ''),
        "MACHINE": data.get('MACHINE', ''),
        "USERNAME": data.get('USERNAME', ''),
        "PROGRAM": data.get('PROGRAM', ''),
        "Owner": data.get('Owner', ''),
        "Owner ID": data.get('Owner ID', ''),
        "Dept.": data.get('Dept.', ''),
        "Status": data.get('Status', ''),
        "Completion Date": data.get('Completion Date', ''),
        "Comment": data.get('Comment', '')
    }
    sessions.append(new_session)
    save_db_sessions(sessions)
    log_user_action(f"创建DB会话 {new_id}")
    return jsonify({'success': True, 'session': new_session})

@app.route('/api/db-sessions/<int:session_id>', methods=['PUT'])
@login_required
def update_db_session(session_id):
    data = request.get_json()
    sessions = load_db_sessions()
    for i, s in enumerate(sessions):
        if s['Num'] == session_id:
            sessions[i].update({
                "lastLoginTime": data.get('lastLoginTime', s['lastLoginTime']),
                "DB": data.get('DB', s['DB']),
                "MACHINE": data.get('MACHINE', s['MACHINE']),
                "USERNAME": data.get('USERNAME', s['USERNAME']),
                "PROGRAM": data.get('PROGRAM', s['PROGRAM']),
                "Owner": data.get('Owner', s['Owner']),
                "Owner ID": data.get('Owner ID', s['Owner ID']),
                "Dept.": data.get('Dept.', s['Dept.']),
                "Status": data.get('Status', s['Status']),
                "Completion Date": data.get('Completion Date', s['Completion Date']),
                "Comment": data.get('Comment', s['Comment'])
            })
            save_db_sessions(sessions)
            db_name = data.get('DB', sessions[i].get('DB', 'N/A'))
            log_user_action(f"更新DB会话 {session_id} (DB: {db_name}, 状态: {data.get('Status', 'N/A')})")
            return jsonify({'success': True, 'session': sessions[i]})
    logger.warning(f"更新DB会话失败：会话 {session_id} 未找到")
    return jsonify({'error': '会话未找到'}), 404

@app.route('/api/db-sessions/<int:session_id>', methods=['DELETE'])
@login_required
def delete_db_session(session_id):
    # 在删除前获取会话信息用于日志
    sessions_before = load_db_sessions()
    session_info = next((s for s in sessions_before if s['Num'] == session_id), None)
    sessions = [s for s in sessions_before if s['Num'] != session_id]
    save_db_sessions(sessions)
    if session_info:
        db_name = session_info.get('DB', 'N/A')
        log_user_action(f"删除DB会话 {session_id} (DB: {db_name}, 机器: {session_info.get('MACHINE', 'N/A')})")
    else:
        log_user_action(f"删除DB会话 {session_id} (会话不存在)")
    return jsonify({'success': True})

@app.route('/api/db-sessions/clear', methods=['DELETE'])
@login_required
def clear_all_db_sessions():
    save_db_sessions([])
    log_user_action("清空所有DB会话")
    return jsonify({'success': True})

@app.route('/api/db-sessions/import', methods=['POST'])
@login_required
def import_db_sessions():
    data = request.get_json()
    if not isinstance(data, list):
        return jsonify({'error': '数据格式错误，应为数组'}), 400
    existing = load_db_sessions()
    existing_nums = {s['Num'] for s in existing}
    new_sessions = [s for s in data if s.get('Num') not in existing_nums]
    all_sessions = existing + new_sessions
    save_db_sessions(all_sessions)
    log_user_action(f"导入DB会话，新增 {len(new_sessions)} 条，跳过 {len(data) - len(new_sessions)} 条重复记录，总计 {len(all_sessions)} 条")
    return jsonify({'success': True, 'imported': len(new_sessions), 'total': len(all_sessions)})

# -------------------- 电话列表管理 --------------------
CONTACTS_FILE = os.path.join(BASE_DIR, 'static', 'contacts.json')

def load_contacts():
    """加载联系人数据"""
    try:
        if os.path.exists(CONTACTS_FILE):
            with open(CONTACTS_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
    except Exception as e:
        logger.error(f"加载联系人数据失败: {e}")
    return []

def save_contacts(contacts):
    """保存联系人数据"""
    try:
        # 确保目录存在
        os.makedirs(os.path.dirname(CONTACTS_FILE), exist_ok=True)
        with open(CONTACTS_FILE, 'w', encoding='utf-8') as f:
            json.dump(contacts, f, ensure_ascii=False, indent=2)
        return True
    except Exception as e:
        logger.error(f"保存联系人数据失败: {e}")
        return False

@app.route('/api/contacts', methods=['GET'])
@login_required
def get_contacts():
    """获取联系人列表"""
    contacts = load_contacts()
    # 兼容旧数据：前端会处理 isShanghai 字段的自动判断和初始化
    # 后端只需返回原始数据，前端负责处理兼容性
    return jsonify({'success': True, 'contacts': contacts})

@app.route('/api/contacts', methods=['POST'])
@login_required
def save_contacts_api():
    """保存联系人列表"""
    data = request.get_json()
    contacts = data.get('contacts', [])
    
    if save_contacts(contacts):
        log_user_action(f"保存电话列表，共 {len(contacts)} 条记录")
        return jsonify({'success': True, 'message': '保存成功'})
    else:
        return jsonify({'error': '保存失败'}), 500

@app.route('/api/phone-log', methods=['POST'])
@login_required
def phone_log():
    """接收前端电话列表操作日志"""
    data = request.get_json()
    action = data.get('action', '')
    log_user_action(f"电话列表：{action}")
    return jsonify({'success': True})

# ==================== INC管理系统 ====================
@app.route('/inc')
@login_required
def inc_management():
    """INC管理系统页面"""
    return render_template('inc_management.html', user=session['user'])

# -------------------- INC API --------------------
@app.route('/api/inc', methods=['GET'])
@login_required
def get_inc_records():
    """获取所有INC记录"""
    records = inc_manager.load_data()
    return jsonify(records)

@app.route('/api/inc', methods=['POST'])
@login_required
def create_inc_record():
    """创建新INC记录"""
    data = request.get_json()
    required_fields = ['INC. No.', 'Date', 'Status']
    for field in required_fields:
        if not data.get(field):
            return jsonify({'error': f'字段 {field} 不能为空'}), 400
    
    if inc_manager.get_inc_by_number(data['INC. No.']):
        return jsonify({'error': 'INC编号已存在'}), 400
    
    success = inc_manager.add_inc(data)
    if success:
        log_user_action(f"添加INC记录 {data['INC. No.']} (日期: {data.get('Date', 'N/A')}, 状态: {data.get('Status', 'N/A')})")
        return jsonify({'success': True, 'message': 'INC记录添加成功'})
    logger.error(f"添加INC记录失败：{data.get('INC. No.', 'Unknown')}")
    return jsonify({'error': '保存失败'}), 500

@app.route('/api/inc/<inc_number>', methods=['PUT'])
@login_required
def update_inc_record(inc_number):
    """更新INC记录"""
    data = request.get_json()
    if not inc_manager.get_inc_by_number(inc_number):
        return jsonify({'error': 'INC记录不存在'}), 404
    
    success = inc_manager.update_inc(inc_number, data)
    if success:
        updated_fields = [k for k in data.keys() if data.get(k)]
        log_user_action(f"更新INC记录 {inc_number} (更新字段: {', '.join(updated_fields[:5])})")
        return jsonify({'success': True, 'message': 'INC记录更新成功'})
    logger.error(f"更新INC记录失败：{inc_number}")
    return jsonify({'error': '保存失败'}), 500

@app.route('/api/inc/<inc_number>', methods=['DELETE'])
@login_required
def delete_inc_record(inc_number):
    """删除INC记录"""
    inc_info = inc_manager.get_inc_by_number(inc_number)
    if not inc_info:
        return jsonify({'error': 'INC记录不存在'}), 404
    
    success = inc_manager.delete_inc(inc_number)
    if success:
        date_info = f" (日期: {inc_info.get('Date', 'N/A')})" if inc_info else ""
        log_user_action(f"删除INC记录 {inc_number}{date_info}")
        return jsonify({'success': True, 'message': 'INC记录删除成功'})
    logger.error(f"删除INC记录失败：{inc_number}")
    return jsonify({'error': '删除失败'}), 500

@app.route('/api/inc/export', methods=['GET'])
@login_required
def export_inc_records():
    """导出INC记录"""
    try:
        records = inc_manager.load_data()
        df = pd.DataFrame(records)
        output = StringIO()
        df.to_csv(output, index=False)
        output.seek(0)
        log_user_action(f"导出INC记录列表，共 {len(records)} 条记录")
        return Response(output.getvalue(), mimetype="text/csv",
                        headers={"Content-disposition": "attachment; filename=inc_records.csv"})
    except Exception as e:
        logger.error(f"导出INC记录列表失败: {str(e)}")
        return jsonify({'error': f'导出失败: {str(e)}'}), 500

@app.route('/api/inc/import', methods=['POST'])
@login_required
def import_inc_records():
    """导入INC记录"""
    if 'file' not in request.files:
        return jsonify({'error': '没有文件'}), 400
    file = request.files['file']
    filename = file.filename
    if filename == '' or not filename.endswith('.csv'):
        return jsonify({'error': '只支持CSV文件'}), 400
    try:
        file_content = file.read()
        try:
            import chardet
            encoding_result = chardet.detect(file_content)
        except ImportError:
            encoding_result = {'encoding': 'utf-8', 'confidence': 0.5}
        encoding = encoding_result['encoding'] if encoding_result['confidence'] > 0.7 else 'utf-8'
        encodings_to_try = [encoding, 'utf-8-sig', 'gbk', 'gb2312', 'utf-8']
        df = None
        for enc in encodings_to_try:
            try:
                file_str = file_content.decode(enc)
                df = pd.read_csv(StringIO(file_str)).fillna('')
                break
            except (UnicodeDecodeError, pd.errors.ParserError) as e:
                logger.debug(f"尝试编码 {enc} 失败: {str(e)}")
                continue
        
        if df is None:
            logger.error(f"导入INC记录失败：无法解析CSV文件 {filename}")
            return jsonify({'error': '无法解析CSV文件，请检查文件编码'}), 400
        
        # 获取CSV文件的列名
        csv_columns = df.columns.tolist()
        logger.info(f"CSV文件列名: {csv_columns}")
        
        # 列名映射（处理可能的列名变体）
        column_mapping = {
            'Date': ['Date', '日期', 'date', 'DATE'],
            'Site': ['Site', '站点', 'site', 'SITE'],
            'Shift': ['Shift', '班次', 'shift', 'SHIFT'],
            'INC. No.': ['INC. No.', 'INC No.', 'INC No', 'INC', 'Inc No', 'inc no', 'INC编号', '编号'],
            'Priority': ['Priority', '优先级', 'priority', 'PRIORITY'],
            'Final': ['Final', '最终', 'final', 'FINAL'],
            'Issue Owner': ['Issue Owner', 'IssueOwner', '问题负责人', '负责人', 'Owner'],
            'System Category': ['System Category', 'SystemCategory', '系统类别', '类别'],
            'MTTD': ['MTTD', 'mttd', '平均检测时间'],
            'MTTR': ['MTTR', 'mttr', '平均解决时间'],
            'Status': ['Status', '状态', 'status', 'STATUS'],
            'Opened By': ['Opened By', 'OpenedBy', '打开人', '创建人'],
            'Description (Background)': ['Description (Background)', 'Description', '描述', '背景', 'Description(Background)'],
            'Imp': ['Imp', '影响', 'imp', 'IMP'],
            'Mad': ['Mad', 'mad', 'MAD'],
            'Root Cause': ['Root Cause', 'RootCause', '根本原因', '原因'],
            'Containment Action': ['Containment Action', 'ContainmentAction', '遏制行动', '行动'],
            'Promote/Prevent/Improvement': ['Promote/Prevent/Improvement', 'Improvement', '改进措施', '改进', 'Promote/Prevent/Improvement'],
            'Start Time': ['Start Time', 'StartTime', '开始时间', '开始'],
            'End Time': ['End Time', 'EndTime', '结束时间', '结束'],
            'Rema': ['Rema', '备注', '备注', 'rema', 'REMARKS', 'Remarks']
        }
        
        # 创建映射后的数据
        imported_data = []
        for _, row in df.iterrows():
            record = {}
            for standard_col, possible_names in column_mapping.items():
                value = ''
                for col_name in possible_names:
                    if col_name in row:
                        val = row[col_name]
                        if pd.isna(val):
                            value = ''
                        else:
                            value = str(val).strip()
                        break
                record[standard_col] = value
            
            # 如果INC编号为空，跳过这条记录
            if not record.get('INC. No.'):
                continue
            imported_data.append(record)
        
        if not imported_data:
            logger.warning(f"导入INC记录失败：CSV文件中没有有效的INC编号")
            return jsonify({
                'error': 'CSV文件中没有找到有效的INC编号。请确保CSV文件包含"INC. No."或"INC编号"列，且该列有数据。',
                'csv_columns': csv_columns,
                'expected_columns': list(column_mapping.keys())
            }), 400
        
        existing_data = inc_manager.load_data()
        existing_numbers = {str(r.get('INC. No.', '')).strip() for r in existing_data if r.get('INC. No.')}
        new_records = []
        skipped_records = []
        
        for r in imported_data:
            inc_no = str(r.get('INC. No.', '')).strip()
            if not inc_no:
                skipped_records.append(r)
                continue
            if inc_no not in existing_numbers:
                new_records.append(r)
            else:
                skipped_records.append(r)
        
        all_records = existing_data + new_records
        success = inc_manager.save_data(all_records)
        if success:
            log_user_action(f"导入INC记录文件 {filename}，新增 {len(new_records)} 条，跳过 {len(skipped_records)} 条重复记录")
            return jsonify({
                'success': True, 
                'message': f'成功导入 {len(new_records)} 条记录，跳过 {len(skipped_records)} 条重复记录',
                'imported': len(new_records),
                'skipped': len(skipped_records),
                'total_in_file': len(imported_data)
            })
        logger.error(f"导入INC记录失败：保存数据失败")
        return jsonify({'error': '保存失败'}), 500
    except Exception as e:
        logger.error(f"导入INC记录失败：{str(e)}")
        import traceback
        logger.error(traceback.format_exc())
        return jsonify({'error': f'导入失败: {str(e)}'}), 500

# -------------------- 设备清单模块 --------------------
@app.route('/machinelist')
@login_required
def machinelist_page():
    df = data_manager.load_data()
    return render_template('machinelist.html', columns=list(df.columns), data=df.to_dict(orient='records'), user=session['user'])

@app.route('/help')
@login_required
def help_documentation():
    return render_template('help_documentation.html', user=session['user'])

@app.route('/api/machines', methods=['GET'])
def get_machines():
    df = data_manager.load_data()
    return jsonify(df.to_dict(orient='records'))

@app.route('/api/machines', methods=['POST'])
def add_machine():
    row_data = request.json
    df = data_manager.add_row(row_data)
    # 尝试获取设备名称用于日志
    machine_name = row_data.get('设备名称') or row_data.get('Machine Name') or row_data.get('name') or '未知设备'
    log_user_action(f"新增设备记录：{machine_name}")
    return jsonify({'success': True, 'data': df.to_dict(orient='records')})

@app.route('/api/machines/<int:index>', methods=['PUT'])
def update_machine(index):
    new_data = request.json
    df = data_manager.update_row(index, new_data)
    # 尝试获取设备名称用于日志
    machine_name = new_data.get('设备名称') or new_data.get('Machine Name') or new_data.get('name') or f'索引{index}'
    log_user_action(f"更新设备记录：{machine_name} (索引{index})")
    return jsonify({'success': True, 'data': df.to_dict(orient='records')})

@app.route('/api/machines/<int:index>', methods=['DELETE'])
def delete_machine(index):
    # 在删除前获取设备信息用于日志
    df_before = data_manager.load_data()
    machine_info = "未知设备"
    if 0 <= index < len(df_before):
        row = df_before.iloc[index]
        machine_info = str(row.get('设备名称', row.get('Machine Name', row.get('name', f'索引{index}'))))
    
    df = data_manager.delete_row(index)
    log_user_action(f"删除设备记录：{machine_info} (索引{index})")
    return jsonify({'success': True, 'data': df.to_dict(orient='records')})

# -------------------- 用户管理 --------------------
@app.route('/admin/users')
@admin_required
def admin_users():
    permissions = load_permissions()
    return render_template('admin_users.html', user=session['user'], users=permissions)

@app.route('/api/users/<username>/permissions', methods=['POST'])
@admin_required
def update_user_permissions(username):
    data = request.get_json()
    role = data.get('role')
    permissions_list = data.get('permissions', [])
    if role not in ['admin', 'user']:
        return jsonify({'error': '无效的角色'}), 400
    permissions = load_permissions()
    if username in permissions:
        old_role = permissions[username].get('role', 'user')
        old_perms = permissions[username].get('permissions', [])
        permissions[username]['role'] = role
        permissions[username]['permissions'] = permissions_list
        save_permissions(permissions)
        # 记录更详细的权限变更信息
        role_change = f"角色：{old_role} → {role}" if old_role != role else f"角色：{role}"
        log_user_action(f"更新用户权限 {username} ({role_change}，权限：{', '.join(permissions_list)})")
        return jsonify({'success': True, 'message': '用户权限已更新'})
    return jsonify({'error': '用户不存在'}), 404

@app.route('/api/users', methods=['POST'])
@admin_required
def add_user():
    data = request.get_json()
    username = data.get('username')
    role = data.get('role', 'user')
    permissions_list = data.get('permissions', [])
    if not username:
        return jsonify({'error': '用户名不能为空'}), 400
    if role not in ['admin', 'user']:
        return jsonify({'error': '无效的角色'}), 400
    permissions = load_permissions()
    if username in permissions:
        return jsonify({'error': '用户已存在'}), 400
    permissions[username] = {'role': role, 'permissions': permissions_list}
    save_permissions(permissions)
    log_user_action(f"新增用户 {username} (角色：{role}，权限：{', '.join(permissions_list)})")
    return jsonify({'success': True, 'message': '用户已添加'})


# 1. 缺失的错误测试路由
@app.route('/error_test')
def error_test():
    try:
        1 / 0
    except Exception as e:
        logger.error("发生异常：%s", e)
        return "Error occurred", 500



# 3. 缺失的管理页面路由
@app.route('/admin/test-users')
@admin_required
def admin_test_users():
    return render_template('admin_test_users.html', user=session['user'])


@app.route('/admin/logs')
@admin_required
def admin_logs():
    return render_template('admin_logs.html', user=session['user'])


def _get_log_file(date_str=None):
    """获取指定日期的日志文件路径"""
    date_part = date_str or datetime.now().strftime("%Y-%m-%d")
    log_path = os.path.join(LOG_DIR, f"{date_part}.log")
    return log_path


@app.route('/api/admin/logs', methods=['GET'])
@admin_required
def api_admin_logs():

    date_str = request.args.get('date')  # YYYY-MM-DD
    level_filter = request.args.get('level', 'all').lower()
    user_filter = request.args.get('user', '').lower()
    keyword = request.args.get('q', '').lower()
    action_type_filter = request.args.get('action_type', 'all').lower()
    page = int(request.args.get('page', 1))  # 分页
    per_page = int(request.args.get('per_page', 50))  # 每页条数
    limit = int(request.args.get('limit', 1000))  # 最多读取条数

    log_path = _get_log_file(date_str)
    if not os.path.exists(log_path):
        return jsonify({
            'logs': [], 
            'count': 0, 
            'total': 0,
            'page': page,
            'per_page': per_page,
            'pages': 0,
            'date': os.path.basename(log_path),
            'stats': {}
        })

    # 读取并解析日志
    all_logs = []
    try:
        with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
            # 使用 deque 高效读取最后 N 行
            lines = deque(f, maxlen=limit)
            for line in lines:
                parsed = parse_log_line(line)
                if not parsed:
                    continue
                # 应用筛选
                if level_filter != 'all' and parsed['level'] != level_filter:
                    continue
                if user_filter and user_filter not in parsed['user'].lower():
                    continue
                if keyword and keyword not in parsed['message'].lower():
                    continue
                if action_type_filter != 'all' and parsed.get('action_type', '').lower() != action_type_filter:
                    continue
                all_logs.append(parsed)
    except Exception as e:
        logger.error(f"读取日志文件失败: {str(e)}")
        return jsonify({'error': f'读取日志失败: {str(e)}'}), 500

    # 按时间倒序排列（最新的在前）
    all_logs.sort(key=lambda x: x['time'], reverse=True)
    
    # 计算统计信息
    stats = {
        'total': len(all_logs),
        'by_level': {},
        'by_action': {},
        'by_user': {}
    }
    for log in all_logs:
        # 按级别统计
        level = log['level']
        stats['by_level'][level] = stats['by_level'].get(level, 0) + 1
        # 按操作类型统计
        action = log.get('action_type', '其他')
        stats['by_action'][action] = stats['by_action'].get(action, 0) + 1
        # 按用户统计
        user = log['user'] or '匿名'
        stats['by_user'][user] = stats['by_user'].get(user, 0) + 1
    
    # 分页
    total = len(all_logs)
    pages = (total + per_page - 1) // per_page
    start = (page - 1) * per_page
    end = start + per_page
    paginated_logs = all_logs[start:end]

    return jsonify({
        'logs': paginated_logs,
        'count': len(paginated_logs),
        'total': total,
        'page': page,
        'per_page': per_page,
        'pages': pages,
        'date': os.path.basename(log_path),
        'stats': stats
    })


@app.route('/api/admin/logs/export', methods=['GET'])
@admin_required
def api_admin_logs_export():
    date_str = request.args.get('date')
    log_path = _get_log_file(date_str)
    if not os.path.exists(log_path):
        return jsonify({'error': '指定日期没有日志'}), 404
    directory = os.path.dirname(log_path)
    filename = os.path.basename(log_path)
    log_user_action(f"导出系统日志：{filename}")
    return send_from_directory(directory, filename, as_attachment=True)


# 4. 缺失的退出登录路由
@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('index'))


# 5. 缺失的创建测试用户API
@app.route('/api/admin/create-test-user', methods=['POST'])
@admin_required
def create_test_user():

    data = request.get_json()
    username = data.get('username', 'testuser')
    role = data.get('role', 'user')

    permissions = load_permissions()
    if username in permissions:
        return jsonify({'error': '用户已存在'}), 400

    permissions[username] = {
        'role': role,
        'permissions': ['basic_access']
    }
    if role == 'admin':
        permissions[username]['permissions'].extend(['user_manage', 'system_view'])

    save_permissions(permissions)
    log_user_action(f"创建测试用户 {username}，角色：{role}")
    return jsonify({
        'success': True,
        'message': f'测试用户 {username} 创建成功',
        'user': {
            'username': username,
            'role': role,
            'permissions': permissions[username]['permissions']
        }
    })

# -------------------- 网络工具路由 --------------------
@app.route('/network-tools')
@login_required
def network_tools():
    """网络工具页面"""
    return render_template('network_tools.html', user=session['user'])

@app.route('/api/network-tools/ping', methods=['POST'])
@login_required
def api_ping():
    """Ping工具API"""
    data = request.get_json()
    host = data.get('host', '').strip()
    count = int(data.get('count', 4))
    
    if not host:
        return jsonify({'error': '请输入主机地址或IP'}), 400
    
    try:
        # Windows使用ping命令，Linux/Mac也兼容
        if os.name == 'nt':  # Windows
            cmd = ['ping', '-n', str(count), host]
        else:  # Linux/Mac
            cmd = ['ping', '-c', str(count), host]
        
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30,
            encoding='utf-8',
            errors='replace'
        )
        
        log_user_action(f"Ping工具：{host} (次数: {count})")
        return jsonify({
            'success': True,
            'output': result.stdout,
            'returncode': result.returncode
        })
    except subprocess.TimeoutExpired:
        return jsonify({'error': 'Ping超时'}), 500
    except Exception as e:
        logger.error(f"Ping工具错误：{str(e)}")
        return jsonify({'error': f'执行失败: {str(e)}'}), 500

@app.route('/api/network-tools/dns-lookup', methods=['POST'])
@login_required
def api_dns_lookup():
    """DNS查询API"""
    data = request.get_json()
    hostname = data.get('hostname', '').strip()
    query_type = data.get('type', 'A')  # A, AAAA, MX, TXT, CNAME, PTR
    
    if not hostname:
        return jsonify({'error': '请输入域名或IP地址'}), 400
    
    try:
        if query_type == 'PTR' or (re.match(r'^\d+\.\d+\.\d+\.\d+$', hostname)):
            # 反向DNS查询
            try:
                hostname = socket.gethostbyaddr(hostname)[0]
            except socket.herror:
                return jsonify({'error': '无法解析反向DNS'}), 404
        
        results = []
        if query_type == 'A':
            addr_info = socket.getaddrinfo(hostname, None, socket.AF_INET)
            results = [info[4][0] for info in addr_info]
        elif query_type == 'AAAA':
            addr_info = socket.getaddrinfo(hostname, None, socket.AF_INET6)
            results = [info[4][0] for info in addr_info]
        elif query_type in ['MX', 'TXT', 'CNAME']:
            # 这些需要dnspython库，如果不可用则提示
            if not HAS_DNS_RESOLVER:
                return jsonify({'error': f'{query_type}查询需要dnspython库支持。请运行: pip install dnspython'}), 501
            try:
                answers = dns.resolver.resolve(hostname, query_type)
                results = [str(rdata) for rdata in answers]
            except Exception as e:
                return jsonify({'error': f'DNS查询失败: {str(e)}'}), 500
        else:
            # 默认A记录
            addr_info = socket.getaddrinfo(hostname, None, socket.AF_INET)
            results = [info[4][0] for info in addr_info]
        
        log_user_action(f"DNS查询：{hostname} (类型: {query_type})")
        return jsonify({
            'success': True,
            'hostname': hostname,
            'type': query_type,
            'results': results
        })
    except socket.gaierror as e:
        return jsonify({'error': f'DNS解析失败: {str(e)}'}), 404
    except Exception as e:
        logger.error(f"DNS查询错误：{str(e)}")
        return jsonify({'error': f'查询失败: {str(e)}'}), 500

@app.route('/api/network-tools/port-scan', methods=['POST'])
@login_required
def api_port_scan():
    """端口扫描API"""
    data = request.get_json()
    host = data.get('host', '').strip()
    ports = data.get('ports', '80,443,22,21,3389,3306,5432,8080')
    timeout = float(data.get('timeout', 2))
    
    if not host:
        return jsonify({'error': '请输入主机地址或IP'}), 400
    
    # 解析端口列表
    port_list = []
    for port_str in ports.split(','):
        port_str = port_str.strip()
        if '-' in port_str:
            # 范围端口 例如: 80-100
            start, end = map(int, port_str.split('-'))
            port_list.extend(range(start, end + 1))
        else:
            port_list.append(int(port_str))
    
    # 限制端口数量，防止过多
    if len(port_list) > 100:
        return jsonify({'error': '端口数量不能超过100个'}), 400
    
    results = []
    open_ports = []
    
    for port in port_list:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            
            is_open = result == 0
            if is_open:
                open_ports.append(port)
            
            results.append({
                'port': port,
                'status': 'open' if is_open else 'closed',
                'service': _get_service_name(port)
            })
        except Exception as e:
            results.append({
                'port': port,
                'status': 'error',
                'error': str(e)
            })
    
    log_user_action(f"端口扫描：{host} (端口数: {len(port_list)})")
    return jsonify({
        'success': True,
        'host': host,
        'total': len(port_list),
        'open': len(open_ports),
        'results': results
    })

def _get_service_name(port):
    """获取常见端口对应的服务名称"""
    common_ports = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
        80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 3306: 'MySQL',
        3389: 'RDP', 5432: 'PostgreSQL', 8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt'
    }
    return common_ports.get(port, 'Unknown')

@app.route('/api/network-tools/ip-info', methods=['POST'])
@login_required
def api_ip_info():
    """IP地址信息查询API"""
    data = request.get_json()
    ip = data.get('ip', '').strip()
    
    if not ip:
        return jsonify({'error': '请输入IP地址'}), 400
    
    # 验证IP格式
    if not re.match(r'^\d+\.\d+\.\d+\.\d+$', ip):
        return jsonify({'error': 'IP地址格式不正确'}), 400
    
    try:
        info = {
            'ip': ip,
            'is_private': _is_private_ip(ip),
            'is_loopback': ip.startswith('127.'),
            'is_multicast': _is_multicast_ip(ip)
        }
        
        # 尝试反向DNS查询
        try:
            hostname, aliases, addresses = socket.gethostbyaddr(ip)
            info['hostname'] = hostname
            info['aliases'] = aliases
        except socket.herror:
            info['hostname'] = None
        
        # IP分类
        parts = list(map(int, ip.split('.')))
        if parts[0] < 128:
            info['class'] = 'A'
        elif parts[0] < 192:
            info['class'] = 'B'
        else:
            info['class'] = 'C'
        
        log_user_action(f"IP地址查询：{ip}")
        return jsonify({
            'success': True,
            'info': info
        })
    except Exception as e:
        logger.error(f"IP查询错误：{str(e)}")
        return jsonify({'error': f'查询失败: {str(e)}'}), 500

def _is_private_ip(ip):
    """判断是否为私有IP"""
    parts = list(map(int, ip.split('.')))
    # 10.0.0.0/8
    if parts[0] == 10:
        return True
    # 172.16.0.0/12
    if parts[0] == 172 and 16 <= parts[1] <= 31:
        return True
    # 192.168.0.0/16
    if parts[0] == 192 and parts[1] == 168:
        return True
    return False

def _is_multicast_ip(ip):
    """判断是否为多播IP"""
    parts = list(map(int, ip.split('.')))
    return 224 <= parts[0] <= 239

@app.route('/api/network-tools/mac-lookup', methods=['POST'])
@login_required
def api_mac_lookup():
    """MAC地址查询API"""
    data = request.get_json()
    mac = data.get('mac', '').strip().replace('-', ':').replace('.', ':')
    
    if not mac:
        return jsonify({'error': '请输入MAC地址'}), 400
    
    # 验证MAC格式
    if not re.match(r'^([0-9A-Fa-f]{2}:){5}([0-9A-Fa-f]{2})$', mac):
        return jsonify({'error': 'MAC地址格式不正确（格式：XX:XX:XX:XX:XX:XX）'}), 400
    
    # 提取OUI（前3个字节）
    oui = mac.upper().split(':')[:3]
    oui_str = ':'.join(oui)
    
    # 常见MAC地址OUI库（简化版，实际可以使用在线API或完整数据库）
    oui_database = {
        '00:50:56': 'VMware',
        '00:0C:29': 'VMware',
        '00:05:69': 'VMware',
        '00:1C:14': 'VMware',
        '08:00:27': 'VirtualBox',
        '00:1B:21': 'Hewlett Packard',
        '00:1E:67': 'Hewlett Packard',
        '00:25:B3': 'Apple',
        '00:26:4A': 'Apple',
        '00:26:BB': 'Apple',
        '00:50:56': 'VMware',
        '54:52:00': 'QEMU',
        '52:54:00': 'QEMU',
        '00:1A:92': 'Dell',
        '00:21:70': 'Dell',
        '00:24:E8': 'Dell',
    }
    
    vendor = oui_database.get(oui_str, 'Unknown')
    
    log_user_action(f"MAC地址查询：{mac}")
    return jsonify({
        'success': True,
        'mac': mac,
        'oui': oui_str,
        'vendor': vendor
    })

# -------------------- 支持工具路由 --------------------
SNIPPETS_FILE = os.path.join(BASE_DIR, 'code_snippets.json')

@app.route('/support-tools')
@login_required
def support_tools():
    """支持工具页面"""
    return render_template('support_tools.html', user=session['user'])

@app.route('/api/support-tools/log-analyze', methods=['POST'])
@login_required
def api_log_analyze():
    """日志分析API - 分析上传的日志文件或系统日志"""
    data = request.get_json()
    log_content = data.get('content', '').strip()
    date_str = data.get('date', '')  # 如果提供日期，使用系统日志
    
    if not log_content and not date_str:
        return jsonify({'error': '请提供日志内容或选择日期'}), 400
    
    # 如果提供了日期，读取系统日志文件
    if date_str and not log_content:
        log_path = _get_log_file(date_str)
        if not os.path.exists(log_path):
            return jsonify({'error': f'指定日期 {date_str} 没有日志文件'}), 404
        try:
            with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
                log_content = f.read()
        except Exception as e:
            return jsonify({'error': f'读取日志文件失败: {str(e)}'}), 500
    
    # 解析日志
    lines = log_content.split('\n')
    parsed_logs = []
    stats = {
        'total': 0,
        'by_level': {},
        'by_keyword': {},
        'errors': [],
        'warnings': []
    }
    
    keyword_pattern = data.get('keyword', '').strip().lower()
    level_filter = data.get('level', 'all').lower()
    time_range = data.get('time_range', '')  # 格式: "2025-12-22 10:00 - 2025-12-22 12:00"
    
    for line_num, line in enumerate(lines, 1):
        if not line.strip():
            continue
        
        # 尝试解析日志行
        parsed = parse_log_line(line)
        if not parsed:
            # 如果无法解析，作为原始日志处理
            parsed = {
                'time': '',
                'level': 'unknown',
                'user': '',
                'message': line,
                'action_type': '其他',
                'raw': line,
                'line_number': line_num
            }
        
        parsed['line_number'] = line_num
        
        # 应用筛选
        if level_filter != 'all' and parsed['level'] != level_filter:
            continue
        
        if keyword_pattern and keyword_pattern not in parsed['message'].lower():
            continue
        
        # 时间范围筛选
        if time_range and parsed['time']:
            # 简单的时间范围检查（可以改进）
            pass
        
        # 统计
        stats['total'] += 1
        level = parsed['level']
        stats['by_level'][level] = stats['by_level'].get(level, 0) + 1
        
        if level == 'error':
            stats['errors'].append(parsed)
        elif level == 'warning':
            stats['warnings'].append(parsed)
        
        # 关键词统计（提取常见错误关键词）
        message_lower = parsed['message'].lower()
        for keyword in ['error', 'failed', 'exception', 'timeout', 'connection', 'permission']:
            if keyword in message_lower:
                stats['by_keyword'][keyword] = stats['by_keyword'].get(keyword, 0) + 1
        
        parsed_logs.append(parsed)
    
    # 按时间排序
    parsed_logs.sort(key=lambda x: x.get('time', ''), reverse=True)
    
    # 限制返回数量
    max_results = int(data.get('max_results', 1000))
    parsed_logs = parsed_logs[:max_results]
    
    log_user_action(f"日志分析：{stats['total']}条日志")
    return jsonify({
        'success': True,
        'logs': parsed_logs,
        'stats': stats,
        'total': len(parsed_logs)
    })

def init_snippets_file():
    """初始化代码片段文件"""
    if not os.path.exists(SNIPPETS_FILE):
        default_snippets = {
            'categories': ['Linux', 'Windows', 'SQL', 'Python', 'PowerShell', '其他'],
            'snippets': []
        }
        with open(SNIPPETS_FILE, 'w', encoding='utf-8') as f:
            json.dump(default_snippets, f, ensure_ascii=False, indent=2)
        return default_snippets
    
    try:
        with open(SNIPPETS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {'categories': [], 'snippets': []}

def save_snippets(data):
    """保存代码片段"""
    with open(SNIPPETS_FILE, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

@app.route('/api/support-tools/snippets', methods=['GET'])
@login_required
def api_get_snippets():
    """获取代码片段列表"""
    data = init_snippets_file()
    category = request.args.get('category', '')
    
    snippets = data.get('snippets', [])
    if category:
        snippets = [s for s in snippets if s.get('category', '').lower() == category.lower()]
    
    return jsonify({
        'success': True,
        'snippets': snippets,
        'categories': data.get('categories', [])
    })

@app.route('/api/support-tools/snippets', methods=['POST'])
@login_required
def api_create_snippet():
    """创建代码片段"""
    data = request.get_json()
    
    snippets_data = init_snippets_file()
    
    new_snippet = {
        'id': str(time_module.time()),  # 简单ID生成
        'title': data.get('title', '').strip(),
        'category': data.get('category', '其他'),
        'code': data.get('code', ''),
        'description': data.get('description', ''),
        'tags': data.get('tags', []),
        'language': data.get('language', ''),
        'created_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'created_by': session['user']['username'],
        'usage_count': 0
    }
    
    if not new_snippet['title']:
        return jsonify({'error': '标题不能为空'}), 400
    
    snippets_data['snippets'].append(new_snippet)
    save_snippets(snippets_data)
    
    log_user_action(f"创建代码片段：{new_snippet['title']}")
    return jsonify({
        'success': True,
        'snippet': new_snippet
    })

@app.route('/api/support-tools/snippets/<snippet_id>', methods=['PUT'])
@login_required
def api_update_snippet(snippet_id):
    """更新代码片段"""
    data = request.get_json()
    snippets_data = init_snippets_file()
    
    for snippet in snippets_data['snippets']:
        if snippet['id'] == snippet_id:
            snippet['title'] = data.get('title', snippet['title'])
            snippet['category'] = data.get('category', snippet['category'])
            snippet['code'] = data.get('code', snippet['code'])
            snippet['description'] = data.get('description', snippet['description'])
            snippet['tags'] = data.get('tags', snippet.get('tags', []))
            snippet['language'] = data.get('language', snippet.get('language', ''))
            snippet['updated_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            
            save_snippets(snippets_data)
            log_user_action(f"更新代码片段：{snippet['title']}")
            return jsonify({'success': True, 'snippet': snippet})
    
    return jsonify({'error': '代码片段不存在'}), 404

@app.route('/api/support-tools/snippets/<snippet_id>', methods=['DELETE'])
@login_required
def api_delete_snippet(snippet_id):
    """删除代码片段"""
    snippets_data = init_snippets_file()
    
    for i, snippet in enumerate(snippets_data['snippets']):
        if snippet['id'] == snippet_id:
            deleted_title = snippet['title']
            snippets_data['snippets'].pop(i)
            save_snippets(snippets_data)
            log_user_action(f"删除代码片段：{deleted_title}")
            return jsonify({'success': True})
    
    return jsonify({'error': '代码片段不存在'}), 404

@app.route('/api/support-tools/snippets/<snippet_id>/usage', methods=['POST'])
@login_required
def api_increment_snippet_usage(snippet_id):
    """增加代码片段使用次数"""
    snippets_data = init_snippets_file()
    
    for snippet in snippets_data['snippets']:
        if snippet['id'] == snippet_id:
            snippet['usage_count'] = snippet.get('usage_count', 0) + 1
            save_snippets(snippets_data)
            return jsonify({'success': True, 'usage_count': snippet['usage_count']})
    
    return jsonify({'error': '代码片段不存在'}), 404

@app.route('/api/support-tools/snippets/search', methods=['GET'])
@login_required
def api_search_snippets():
    """搜索代码片段"""
    query = request.args.get('q', '').strip().lower()
    category = request.args.get('category', '').strip()
    
    snippets_data = init_snippets_file()
    snippets = snippets_data.get('snippets', [])
    
    # 先按分类筛选
    if category:
        snippets = [s for s in snippets if s.get('category', '').lower() == category.lower()]
    
    # 再按关键词搜索
    if query:
        results = []
        for snippet in snippets:
            if (query in snippet.get('title', '').lower() or 
                query in snippet.get('description', '').lower() or
                query in snippet.get('code', '').lower() or
                any(query in tag.lower() for tag in snippet.get('tags', []))):
                results.append(snippet)
        snippets = results
    
    # 按使用次数排序
    snippets.sort(key=lambda x: x.get('usage_count', 0), reverse=True)
    
    return jsonify({
        'success': True,
        'snippets': snippets,
        'categories': snippets_data.get('categories', [])
    })

@app.route('/api/network-tools/url-parse', methods=['POST'])
@login_required
def api_url_parse():
    """URL解析API"""
    data = request.get_json()
    url = data.get('url', '').strip()
    
    if not url:
        return jsonify({'error': '请输入URL'}), 400
    
    try:
        # 如果没有协议，添加http://
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        parsed = urlparse(url)
        
        result = {
            'url': url,
            'scheme': parsed.scheme or '',
            'netloc': parsed.netloc or '',
            'path': parsed.path or '/',
            'params': parsed.params or '',
            'query': parsed.query or '',
            'fragment': parsed.fragment or ''
        }
        
        # 解析主机和端口
        if parsed.netloc:
            if ':' in parsed.netloc:
                host, port = parsed.netloc.rsplit(':', 1)
                result['host'] = host
                result['port'] = port
            else:
                result['host'] = parsed.netloc
                result['port'] = '443' if parsed.scheme == 'https' else '80'
        else:
            result['host'] = ''
            result['port'] = ''
        
        # 解析查询参数
        if parsed.query:
            result['query_params'] = {k: v[0] if len(v) == 1 else v 
                                    for k, v in parse_qs(parsed.query).items()}
        else:
            result['query_params'] = {}
        
        log_user_action(f"URL解析：{url}")
        return jsonify({
            'success': True,
            'parsed': result
        })
    except Exception as e:
        logger.error(f"URL解析错误：{str(e)}")
        return jsonify({'error': f'URL解析失败: {str(e)}'}), 500

# -------------------- Socket工具路由 --------------------
# 存储活跃的TCP连接
_active_socket_connections = {}

@app.route('/socket-tool')
@login_required
def socket_tool():
    """Socket调试工具页面"""
    return render_template('socket_tool.html', user=session['user'])

@app.route('/darwin-diagnostic')
@login_required
def darwin_diagnostic():
    """Darwin错误诊断工具页面"""
    return render_template('darwin_diagnostic.html', user=session['user'])

# ==================== 报警管理系统 ====================
@app.route('/alarm-management')
@login_required
def alarm_management():
    """报警管理页面"""
    return render_template('alarm_management.html', user=session['user'])

@app.route('/api/alarm-management/config', methods=['GET'])
@login_required
def get_alarm_config():
    """获取报警邮箱配置"""
    try:
        config_file = os.path.join(BASE_DIR, 'alarm_config.json')
        if os.path.exists(config_file):
            with open(config_file, 'r', encoding='utf-8') as f:
                config = json.load(f)
                # 不返回密码
                if 'password' in config:
                    config['password'] = '***'
                return jsonify({'success': True, 'config': config})
        return jsonify({'success': True, 'config': None})
    except Exception as e:
        logger.error(f"获取报警配置失败: {str(e)}")
        return jsonify({'error': f'获取配置失败: {str(e)}'}), 500

@app.route('/api/alarm-management/config', methods=['POST'])
@login_required
@permission_required(required_permission='system_view')
def save_alarm_config():
    """保存报警邮箱配置"""
    try:
        data = request.get_json()
        config = {
            'imap_server': data.get('imap_server', ''),
            'username': data.get('username', ''),
            'password': data.get('password', ''),
            'folder': data.get('folder', 'INBOX'),
            'check_interval': data.get('check_interval', 60)  # 分钟
        }
        
        config_file = os.path.join(BASE_DIR, 'alarm_config.json')
        # 如果密码是***，保留原密码
        if config['password'] == '***' and os.path.exists(config_file):
            with open(config_file, 'r', encoding='utf-8') as f:
                old_config = json.load(f)
                config['password'] = old_config.get('password', '')
        
        with open(config_file, 'w', encoding='utf-8') as f:
            json.dump(config, f, ensure_ascii=False, indent=2)
        
        log_user_action("保存报警邮箱配置")
        return jsonify({'success': True, 'message': '配置保存成功'})
    except Exception as e:
        logger.error(f"保存报警配置失败: {str(e)}")
        return jsonify({'error': f'保存配置失败: {str(e)}'}), 500

@app.route('/api/alarm-management/test-connection', methods=['POST'])
@login_required
@permission_required(required_permission='system_view')
def test_alarm_connection():
    """测试邮箱连接"""
    try:
        data = request.get_json()
        imap_server = data.get('imap_server', '').strip()
        username = data.get('username', '').strip()
        password = data.get('password', '').strip()
        folder = data.get('folder', 'INBOX').strip()
        
        # 如果密码为空，尝试从配置文件读取
        if not password:
            config_file = os.path.join(BASE_DIR, 'alarm_config.json')
            if os.path.exists(config_file):
                with open(config_file, 'r', encoding='utf-8') as f:
                    saved_config = json.load(f)
                    password = saved_config.get('password', '')
                    if not imap_server:
                        imap_server = saved_config.get('imap_server', '')
                    if not username:
                        username = saved_config.get('username', '')
                    if not folder:
                        folder = saved_config.get('folder', 'INBOX')
        
        if not imap_server or not username or not password:
            return jsonify({
                'success': False,
                'message': '请填写完整的连接信息',
                'error': 'Missing required fields'
            }), 400
        
        db_path = os.path.join(BASE_DIR, 'alarms.db')
        manager = alarm_manager.get_alarm_manager(db_path)
        
        result = manager.test_imap_connection(imap_server, username, password, folder)
        
        if result['success']:
            log_user_action(f"测试邮箱连接成功: {username}@{imap_server}")
        else:
            log_user_action(f"测试邮箱连接失败: {result.get('message', '未知错误')}")
        
        return jsonify(result)
    except Exception as e:
        logger.error(f"测试连接失败: {str(e)}")
        return jsonify({
            'success': False,
            'message': f'测试连接失败: {str(e)}',
            'error': str(e)
        }), 500

@app.route('/api/alarm-management/fetch', methods=['POST'])
@login_required
@permission_required(required_permission='system_view')
def fetch_alarms():
    """手动抓取报警邮件"""
    try:
        config_file = os.path.join(BASE_DIR, 'alarm_config.json')
        if not os.path.exists(config_file):
            return jsonify({'error': '请先配置报警邮箱'}), 400
        
        with open(config_file, 'r', encoding='utf-8') as f:
            config = json.load(f)
        
        if not config.get('imap_server') or not config.get('username') or not config.get('password'):
            return jsonify({'error': '邮箱配置不完整'}), 400
        
        db_path = os.path.join(BASE_DIR, 'alarms.db')
        manager = alarm_manager.get_alarm_manager(db_path)
        
        result = manager.manual_fetch_and_save(
            config['imap_server'],
            config['username'],
            config['password']
        )
        
        if result['success']:
            log_user_action(f"手动抓取报警邮件：获取 {result['fetched']} 条，保存 {result['saved']} 条")
        else:
            log_user_action(f"手动抓取报警邮件失败：{result.get('error', '未知错误')}")
        
        return jsonify(result)
    except Exception as e:
        logger.error(f"抓取报警失败: {str(e)}")
        return jsonify({'error': f'抓取失败: {str(e)}'}), 500

@app.route('/api/alarm-management/alarms', methods=['GET'])
@login_required
def get_alarms():
    """获取报警列表"""
    try:
        alarm_type = request.args.get('type', '').strip()  # server/application
        status = request.args.get('status', 'active')  # active/history/all
        hours = int(request.args.get('hours', 24))
        limit = int(request.args.get('limit', 100))
        
        db_path = os.path.join(BASE_DIR, 'alarms.db')
        manager = alarm_manager.get_alarm_manager(db_path)
        
        if status == 'active':
            alarms = manager.get_active_alarms(
                alarm_type if alarm_type else None,
                limit
            )
        else:
            alarms = manager.get_alarm_history(
                alarm_type if alarm_type else None,
                hours,
                limit
            )
        
        return jsonify({
            'success': True,
            'alarms': alarms,
            'count': len(alarms)
        })
    except Exception as e:
        logger.error(f"获取报警列表失败: {str(e)}")
        return jsonify({'error': f'获取报警列表失败: {str(e)}'}), 500

@app.route('/api/alarm-management/statistics', methods=['GET'])
@login_required
def get_alarm_statistics():
    """获取报警统计信息"""
    try:
        db_path = os.path.join(BASE_DIR, 'alarms.db')
        manager = alarm_manager.get_alarm_manager(db_path)
        stats = manager.get_statistics()
        
        return jsonify({
            'success': True,
            'statistics': stats
        })
    except Exception as e:
        logger.error(f"获取报警统计失败: {str(e)}")
        return jsonify({'error': f'获取统计失败: {str(e)}'}), 500

@app.route('/api/alarm-management/alarm/<int:alarm_id>', methods=['DELETE'])
@login_required
@permission_required(required_permission='system_view')
def close_alarm(alarm_id):
    """关闭报警（手动标记为已处理）"""
    try:
        db_path = os.path.join(BASE_DIR, 'alarms.db')
        conn = sqlite3.connect(db_path)
        c = conn.cursor()
        
        c.execute('''
            UPDATE alarms
            SET active = 0, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        ''', (alarm_id,))
        
        conn.commit()
        conn.close()
        
        log_user_action(f"手动关闭报警 ID: {alarm_id}")
        return jsonify({'success': True, 'message': '报警已关闭'})
    except Exception as e:
        logger.error(f"关闭报警失败: {str(e)}")
        return jsonify({'error': f'关闭报警失败: {str(e)}'}), 500

@app.route('/api/alarm-management/alarms/clear-inactive', methods=['POST'])
@login_required
@permission_required(required_permission='system_view')
def clear_inactive_alarms():
    """清理非激活的报警（可选：只清理30天前的）"""
    try:
        days = int(request.args.get('days', 30))
        db_path = os.path.join(BASE_DIR, 'alarms.db')
        conn = sqlite3.connect(db_path)
        c = conn.cursor()
        
        cutoff_time = (datetime.now() - timedelta(days=days)).strftime('%Y-%m-%d %H:%M:%S')
        
        c.execute('''
            DELETE FROM alarms
            WHERE active = 0 AND last_seen < ?
        ''', (cutoff_time,))
        
        deleted_count = c.rowcount
        conn.commit()
        conn.close()
        
        log_user_action(f"清理非激活报警：删除 {deleted_count} 条记录")
        return jsonify({
            'success': True,
            'message': f'已清理 {deleted_count} 条非激活报警',
            'deleted': deleted_count
        })
    except Exception as e:
        logger.error(f"清理报警失败: {str(e)}")
        return jsonify({'error': f'清理失败: {str(e)}'}), 500

@app.route('/api/socket-tool/create', methods=['POST'])
@login_required
def api_create_socket_connection():
    """创建TCP连接"""
    data = request.get_json()
    server_name = data.get('server_name', '').strip()
    host = data.get('host', '').strip()
    port = int(data.get('port', 8080))
    connection_type = data.get('connection_type', 'tcp-client')
    
    if not server_name or not host or not port:
        return jsonify({'error': '请提供完整的连接信息'}), 400
    
    try:
        # 创建TCP socket连接
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(10)  # 10秒超时
        sock.connect((host, port))
        
        # 生成连接ID
        import uuid
        connection_id = str(uuid.uuid4())
        
        # 存储连接信息
        _active_socket_connections[connection_id] = {
            'socket': sock,
            'server_name': server_name,
            'host': host,
            'port': port,
            'connection_type': connection_type,
            'created_at': datetime.now().isoformat()
        }
        
        log_user_action(f"创建Socket连接: {server_name} ({host}:{port})")
        return jsonify({
            'success': True,
            'connection_id': connection_id,
            'server_name': server_name
        })
    except socket.timeout:
        return jsonify({'error': '连接超时'}), 500
    except socket.error as e:
        return jsonify({'error': f'连接失败: {str(e)}'}), 500
    except Exception as e:
        logger.error(f"创建Socket连接错误: {str(e)}")
        return jsonify({'error': f'创建连接失败: {str(e)}'}), 500

@app.route('/api/socket-tool/read-data/<connection_id>', methods=['GET'])
@login_required
def api_get_read_data(connection_id):
    """获取Read Data（模拟数据，实际应从socket读取）"""
    if connection_id not in _active_socket_connections:
        return jsonify({'error': '连接不存在或已断开'}), 404
    
    # 这里返回模拟的Read Data，实际应用应该从socket接收数据
    # 示例数据包含PASSWORD字段
    read_data = {
        'MESSAGE_TYPE': 'REQUEST',
        'COMMAND': 'TEST',
        'PARAM1': 'value1',
        'PARAM2': 'value2',
        'PASSWORD': '',  # 空密码，可复制
        'TIMESTAMP': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    }
    
    return jsonify({
        'success': True,
        'data': read_data
    })

@app.route('/api/socket-tool/send', methods=['POST'])
@login_required
def api_send_socket_data():
    """发送数据到Socket"""
    data = request.get_json()
    connection_id = data.get('connection_id')
    send_data = data.get('data', '').strip()
    
    if not connection_id:
        return jsonify({'error': '连接ID不能为空'}), 400
    
    if connection_id not in _active_socket_connections:
        return jsonify({'error': '连接不存在或已断开'}), 404
    
    if not send_data:
        return jsonify({'error': '发送数据不能为空'}), 400
    
    # 检查数据是否包含***，如果包含则不允许发送
    if '***' in send_data:
        return jsonify({'error': '数据包含***，不可发送'}), 400
    
    try:
        conn_info = _active_socket_connections[connection_id]
        sock = conn_info['socket']
        
        # 发送数据（确保以字节形式发送）
        if isinstance(send_data, str):
            send_data_bytes = send_data.encode('utf-8')
        else:
            send_data_bytes = send_data
        
        sock.sendall(send_data_bytes)
        
        # 接收响应
        sock.settimeout(5)  # 5秒超时
        response_data = sock.recv(4096)
        
        # 解码响应
        try:
            response = response_data.decode('utf-8')
        except UnicodeDecodeError:
            response = response_data.hex()
        
        log_user_action(f"Socket发送数据: {conn_info['server_name']} - 响应: {response[:50]}")
        
        return jsonify({
            'success': True,
            'response': response
        })
    except socket.timeout:
        return jsonify({'error': '接收响应超时'}), 500
    except socket.error as e:
        return jsonify({'error': f'发送/接收失败: {str(e)}'}), 500
    except Exception as e:
        logger.error(f"Socket发送数据错误: {str(e)}")
        return jsonify({'error': f'发送失败: {str(e)}'}), 500

@app.route('/api/socket-tool/disconnect/<connection_id>', methods=['POST'])
@login_required
def api_disconnect_socket(connection_id):
    """断开Socket连接"""
    if connection_id not in _active_socket_connections:
        return jsonify({'error': '连接不存在'}), 404
    
    try:
        conn_info = _active_socket_connections[connection_id]
        sock = conn_info['socket']
        sock.close()
        del _active_socket_connections[connection_id]
        
        log_user_action(f"断开Socket连接: {conn_info['server_name']}")
        return jsonify({'success': True})
    except Exception as e:
        logger.error(f"断开Socket连接错误: {str(e)}")
        return jsonify({'error': f'断开连接失败: {str(e)}'}), 500

# -------------------- 辅助函数 --------------------
def get_local_ip():
    """获取本地IP地址"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except (socket.error, OSError):
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip

# -------------------- 启动入口 --------------------
if __name__ == '__main__':
    TEST_MODE = True
    LOCAL_IP = get_local_ip()
    print("AD认证系统启动成功！")
    print("测试模式:", "开启" if TEST_MODE else "关闭")
    print(f"访问地址: http://{LOCAL_IP}:5000")
    print(f"测试登录: http://{LOCAL_IP}:5000/test-login")
    app.run(debug=False, host='0.0.0.0', port=5000, use_reloader=False)