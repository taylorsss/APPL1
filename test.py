import pandas as pd
from flask import Flask, request, jsonify, render_template, session, redirect, url_for, send_from_directory
import subprocess
import os
import sys
import json
from datetime import timedelta
import data_manager
from data_manager import server_manager
import socket
from log_config import setup_logger
import logging

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

app = Flask(__name__, static_folder='static')  # 添加static_folder参数

app.secret_key = os.urandom(24)
app.permanent_session_lifetime = timedelta(hours=2)

# 权限数据文件路径
PERMISSIONS_FILE = 'user_permissions.json'

# 测试模式配置
TEST_MODE = True  # 设置为False可禁用测试模式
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


# 初始化权限文件
def init_permissions_file():
    if not os.path.exists(PERMISSIONS_FILE):
        default_permissions = {}
        with open(PERMISSIONS_FILE, 'w', encoding='utf-8') as f:
            json.dump(default_permissions, f, ensure_ascii=False, indent=2)


# 加载权限数据
def load_permissions():
    try:
        with open(PERMISSIONS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


# 保存权限数据
def save_permissions(permissions):
    with open(PERMISSIONS_FILE, 'w', encoding='utf-8') as f:
        json.dump(permissions, f, ensure_ascii=False, indent=2)


# 检查用户权限
def check_permission(username, required_role=None, required_permission=None):
    permissions = load_permissions()

    if username not in permissions:
        # 如果是测试用户，使用测试用户的默认角色和权限
        if TEST_MODE and username in TEST_USERS:
            permissions[username] = {
                "role": TEST_USERS[username]['role'],
                "permissions": TEST_USERS[username]['permissions']
            }
            save_permissions(permissions)
        elif len(permissions) == 0:
            permissions[username] = {
                "role": "admin",
                "permissions": ["user_manage", "system_view"]
            }
            save_permissions(permissions)
        else:
            permissions[username] = {
                "role": "user",
                "permissions": ["basic_access"]
            }
            save_permissions(permissions)

    user_data = permissions[username]

    if required_role and user_data.get("role") != required_role:
        return False

    if required_permission and required_permission not in user_data.get("permissions", []):
        return False
    return True


# AD 认证函数
def reliable_ad_authenticate(username, password, domain="ad.shared"):
    try:
        ps_command = f'''
        try {{
            $de = New-Object System.DirectoryServices.DirectoryEntry("LDAP://{domain}", "{username}", "{password}")
            if ($de.Name -eq $null) {{ 
                Write-Output "FAILED: DirectoryEntry 认证失败" 
            }} else {{
                try {{
                    $searcher = New-Object System.DirectoryServices.DirectorySearcher($de)
                    $searcher.Filter = "(sAMAccountName={username})"
                    $result = $searcher.FindOne()

                    $displayName = $result.Properties["displayName"][0]
                    $email = $result.Properties["mail"][0]
                    $upn = $result.Properties["userPrincipalName"][0]

                    Write-Output "SUCCESS|$displayName|$email|$upn"
                }} catch {{
                    Write-Output "SUCCESS|{username}|{username}@{domain}|{username}@{domain}"
                }}
            }}
        }} catch {{
            Write-Output "FAILED: $($_.Exception.Message)"
        }}
        '''

        result = subprocess.run([
            "powershell", "-ExecutionPolicy", "Bypass", "-Command", ps_command
        ], capture_output=True, text=True, timeout=15)

        if "SUCCESS" in result.stdout:
            parts = result.stdout.strip().split("|")
            if len(parts) >= 4:
                return {
                    "Success": True,
                    "DisplayName": parts[1],
                    "Email": parts[2],
                    "UserPrincipalName": parts[3]
                }
            else:
                return {
                    "Success": True,
                    "DisplayName": username,
                    "Email": f"{username}@{domain}",
                    "UserPrincipalName": f"{username}@{domain}"
                }
        else:
            error_msg = result.stdout.replace("FAILED: ", "").strip()
            return {"Success": False, "Error": error_msg}

    except subprocess.TimeoutExpired:
        return {"Success": False, "Error": "认证超时"}
    except Exception as e:
        return {"Success": False, "Error": f"系统错误: {str(e)}"}


logger = setup_logger('flask_app')


@app.route('/error_test')
def error_test():
    try:
        1 / 0
    except Exception as e:
        logger.error("发生异常：%s", e)
        return "Error occurred", 500


# 把 werkzeug 的日志也接到你的文件日志里
werkzeug_logger = logging.getLogger('werkzeug')
werkzeug_logger.setLevel(logging.INFO)

# 绑定同样的 handler（只绑定一次）
for handler in logger.handlers:
    werkzeug_logger.addHandler(handler)


def log_user_action(action_desc):
    """
    记录用户操作
    action_desc: 字符串，描述用户做了什么
    """
    user = session.get('user', {}).get('username', '匿名')
    logger.info(f"[USER:{user}] {action_desc}")


# ==================== DB Sessions 数据管理 ====================
DB_SESSIONS_FILE = 'db_sessions.json'


def init_db_sessions_file():
    """初始化 DB Sessions 数据文件"""
    if not os.path.exists(DB_SESSIONS_FILE):
        default_sessions = [
            {
                "Num": 1,
                "lastLoginTime": "2025-02-12 00:00:00",
                "DB": "eapprd",
                "MACHINE": "WDAP-H29XEZRVRZ",
                "USERNAME": "E3SUITE",
                "PROGRAM": "DBeaver",
                "Owner": "Qiang Wang(RMS team)",
                "Owner ID": "7352349",
                "Dept.": "IT",
                "Status": "Completed",
                "Completion Date": "2025-02-14 00:00:00",
                "Comment": "BinBin已添加白名单"
            },
            {
                "Num": 2,
                "lastLoginTime": "2025-02-13 00:00:00",
                "DB": "eapprd",
                "MACHINE": "WDAP-IIF72WFLXZ",
                "USERNAME": "E3SUITE",
                "PROGRAM": "SQL Developer",
                "Owner": "Junhao Liu(RMS team)",
                "Owner ID": "7353660",
                "Dept.": "IT",
                "Status": "Completed",
                "Completion Date": "2025-02-14 00:00:00",
                "Comment": "BinBin已添加白名单"
            }
        ]
        with open(DB_SESSIONS_FILE, 'w', encoding='utf-8') as f:
            json.dump(default_sessions, f, ensure_ascii=False, indent=2)


def load_db_sessions():
    """加载 DB Sessions 数据"""
    try:
        with open(DB_SESSIONS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return []


def save_db_sessions(sessions):
    """保存 DB Sessions 数据"""
    with open(DB_SESSIONS_FILE, 'w', encoding='utf-8') as f:
        json.dump(sessions, f, ensure_ascii=False, indent=2)


# 初始化数据文件
init_permissions_file()
init_db_sessions_file()


def authenticate_user(username, password):
    """
    统一的用户认证函数
    支持AD认证和测试用户
    """
    # 检查是否为测试用户
    if TEST_MODE and username in TEST_USERS:
        print(f"使用测试用户: {username}")
        return {
            "Success": True,
            "DisplayName": TEST_USERS[username]['display_name'],
            "Email": TEST_USERS[username]['email'],
            "UserPrincipalName": f"{username}@test.local"
        }

    # 否则使用AD认证
    return reliable_ad_authenticate(username, password)


from ad_query import query_user


@app.route("/get_user", methods=["GET"])
def get_user():
    emp_id = request.args.get("EmployeeID")
    if not emp_id:
        return jsonify({"error": "Missing EmployeeID"}), 400
    info = query_user(emp_id)
    return jsonify(info)


# 获取 ps1 文件真实路径
def get_ps1_path():
    if getattr(sys, 'frozen', False):
        # PyInstaller 打包后的临时路径
        base_path = sys._MEIPASS
    else:
        # 直接运行脚本的路径
        base_path = os.path.dirname(__file__)
    return os.path.join(base_path, "get_ad_user_web.ps1")


@app.route('/debug-static')
def debug_static():
    """调试静态文件"""
    static_dir = os.path.join(os.path.dirname(__file__), 'static')
    files = []
    if os.path.exists(static_dir):
        files = os.listdir(static_dir)

    return f"""
    Static directory: {static_dir}<br>
    Exists: {os.path.exists(static_dir)}<br>
    Files: {files}<br>
    Current dir: {os.getcwd()}<br>
    App dir: {os.path.dirname(__file__)}
    """


@app.route('/static/<path:filename>')
def serve_static(filename):
    """服务静态文件"""
    static_dir = os.path.join(os.path.dirname(__file__), 'static')
    print(f"静态文件请求: {filename}")
    print(f"静态文件夹: {static_dir}")
    print(f"文件存在: {os.path.exists(os.path.join(static_dir, filename))}")

    return send_from_directory(static_dir, filename)


# ==================== 服务器库存管理路由 ====================

@app.route('/server-inventory')
def server_inventory():
    """服务器库存管理页面"""
    if 'user' not in session:
        return redirect(url_for('index'))

    if not check_permission(session['user']['username'], required_permission='system_view'):
        return render_template('error.html',
                               error_title="权限不足",
                               error_message="您没有访问服务器库存管理的权限"), 403

    user = session['user']
    return render_template('server_inventory.html', user=user)


@app.route('/admin/server-inventory')
def admin_server_inventory():
    """服务器库存管理页面（管理员）"""
    if 'user' not in session or session['user'].get('role') != 'admin':
        return render_template('error.html',
                               error_title="权限不足",
                               error_message="您没有访问此页面的权限"), 403

    user = session['user']
    servers = server_manager.load_data()
    return render_template('admin_server_inventory.html',
                           user=user,
                           servers=servers)


# ==================== 服务器库存管理 API ====================

@app.route('/api/servers', methods=['GET'])
def get_servers():
    """获取所有服务器数据"""
    if 'user' not in session:
        return jsonify({'error': '未登录'}), 401

    if not check_permission(session['user']['username'], required_permission='system_view'):
        return jsonify({'error': '权限不足'}), 403

    servers = server_manager.load_data()
    return jsonify(servers)


@app.route('/api/servers', methods=['POST'])
def create_server():
    """创建新服务器"""
    if 'user' not in session:
        return jsonify({'error': '未登录'}), 401

    if not check_permission(session['user']['username'], required_permission='system_view'):
        return jsonify({'error': '权限不足'}), 403

    data = request.get_json()

    # 验证必要字段
    required_fields = ['Server Name', 'Server OS', 'IP', 'App purpose', 'Owner']
    for field in required_fields:
        if not data.get(field):
            return jsonify({'error': f'字段 {field} 不能为空'}), 400

    # 检查服务器名称是否已存在
    existing_server = server_manager.get_server_by_name(data['Server Name'])
    if existing_server:
        return jsonify({'error': '服务器名称已存在'}), 400

    success = server_manager.add_server(data)
    if success:
        log_user_action(f"添加服务器 {'Server Name'}")  # <-- 记录日志
        return jsonify({'success': True, 'message': '服务器添加成功'})
    else:
        return jsonify({'error': '保存失败'}), 500


@app.route('/api/servers/<server_name>', methods=['PUT'])
def update_server(server_name):
    """更新服务器信息"""
    if 'user' not in session:
        return jsonify({'error': '未登录'}), 401

    if not check_permission(session['user']['username'], required_permission='system_view'):
        return jsonify({'error': '权限不足'}), 403

    data = request.get_json()

    # 检查服务器是否存在
    existing_server = server_manager.get_server_by_name(server_name)
    if not existing_server:
        return jsonify({'error': '服务器不存在'}), 404

    success = server_manager.update_server(server_name, data)
    if success:
        return jsonify({'success': True, 'message': '服务器更新成功'})
    else:
        return jsonify({'error': '保存失败'}), 500


@app.route('/api/servers/<server_name>', methods=['DELETE'])
def delete_server(server_name):
    """删除服务器"""
    if 'user' not in session:
        return jsonify({'error': '未登录'}), 401

    if not check_permission(session['user']['username'], required_permission='system_view'):
        return jsonify({'error': '权限不足'}), 403

    # 检查服务器是否存在
    existing_server = server_manager.get_server_by_name(server_name)
    if not existing_server:
        return jsonify({'error': '服务器不存在'}), 404

    success = server_manager.delete_server(server_name)
    if success:
        log_user_action(f"删除服务器 {server_name}")
        return jsonify({'success': True, 'message': '服务器删除成功'})
    else:
        return jsonify({'error': '删除失败'}), 500


@app.route('/api/servers/export', methods=['GET'])
def export_servers():
    """导出服务器数据为CSV"""
    if 'user' not in session:
        return jsonify({'error': '未登录'}), 401

    if not check_permission(session['user']['username'], required_permission='system_view'):
        return jsonify({'error': '权限不足'}), 403

    try:
        servers = server_manager.load_data()
        df = pd.DataFrame(servers)

        # 创建响应
        from io import StringIO
        output = StringIO()
        df.to_csv(output, index=False)
        output.seek(0)

        from flask import Response
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-disposition": "attachment; filename=server_inventory.csv"}
        )
    except Exception as e:
        return jsonify({'error': f'导出失败: {str(e)}'}), 500


@app.route('/api/servers/import', methods=['POST'])
def import_servers():
    """导入服务器数据"""
    if 'user' not in session:
        return jsonify({'error': '未登录'}), 401

    if not check_permission(session['user']['username'], required_permission='system_view'):
        return jsonify({'error': '权限不足'}), 403

    if 'file' not in request.files:
        return jsonify({'error': '没有文件'}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': '没有选择文件'}), 400

    if not file.filename.endswith('.csv'):
        return jsonify({'error': '只支持CSV文件'}), 400

    try:
        # 读取文件内容进行编码检测
        file_content = file.read()

        # 检测编码
        import chardet
        encoding_result = chardet.detect(file_content)
        encoding = encoding_result['encoding']
        confidence = encoding_result['confidence']

        print(f"检测到上传文件编码: {encoding} (置信度: {confidence})")

        # 如果置信度低，尝试其他编码
        if confidence < 0.7:
            encodings_to_try = ['gbk', 'gb2312', 'gb18030', 'big5', 'latin1', 'cp1252', 'utf-8']
        else:
            encodings_to_try = [encoding, 'utf-8']

        imported_data = None
        used_encoding = None

        for enc in encodings_to_try:
            try:
                # 将文件内容转换为字符串
                file_content_str = file_content.decode(enc)
                # 使用StringIO创建类文件对象
                from io import StringIO
                file_like_object = StringIO(file_content_str)

                # 读取CSV
                df = pd.read_csv(file_like_object)
                df = df.fillna('')
                imported_data = df.to_dict('records')
                used_encoding = enc
                print(f"成功使用 {enc} 编码导入数据")
                break
            except (UnicodeDecodeError, Exception) as e:
                print(f"使用 {enc} 编码失败: {e}")
                continue

        if imported_data is None:
            return jsonify({'error': '无法解析CSV文件，请检查文件编码'}), 400

        # 获取现有数据
        existing_data = server_manager.load_data()
        existing_names = {server['Server Name'] for server in existing_data if server.get('Server Name')}

        # 过滤重复数据
        new_servers = []
        for server in imported_data:
            server_name = server.get('Server Name')
            if server_name and server_name not in existing_names:
                new_servers.append(server)

        # 合并数据
        all_servers = existing_data + new_servers

        # 保存数据
        success = server_manager.save_data(all_servers)

        if success:
            return jsonify({
                'success': True,
                'message': f'成功导入 {len(new_servers)} 条记录 (使用编码: {used_encoding})',
                'imported': len(new_servers),
                'total': len(all_servers),
                'encoding': used_encoding
            })
        else:
            return jsonify({'error': '保存失败'}), 500

    except Exception as e:
        print(f"导入过程中发生错误: {e}")
        return jsonify({'error': f'导入失败: {str(e)}'}), 500


# ==================== 路由定义 ====================

@app.route('/')
def index():
    if 'user' in session:
        return redirect(url_for('dashboard'))
    return render_template('login.html')


@app.route('/test-login')
def test_login_page():
    """测试登录页面"""
    if 'user' in session:
        return redirect(url_for('dashboard'))
    return render_template('test_login.html')


@app.route('/api/current-user')
def get_current_user():
    """获取当前用户信息"""
    print(f"当前用户API - Session: {dict(session)}")

    if 'user' not in session:
        print("当前用户API: 未登录")
        return jsonify({'error': '未登录'}), 401

    user = session['user']
    print(f"当前用户API: 返回用户 {user['username']}")
    return jsonify(user)


@app.route('/api/check-admin')
def check_admin():
    """检查用户是否为管理员"""
    if 'user' not in session:
        return jsonify({'is_admin': False}), 401

    is_admin = session['user'].get('role') == 'admin'
    return jsonify({'is_admin': is_admin})


@app.route('/test-login', methods=['POST'])
def test_login():
    """测试登录处理"""
    username = request.form.get('username', 'test_user')
    password = request.form.get('password', 'test')

    # 直接使用测试用户信息
    if username in TEST_USERS:
        user_info = TEST_USERS[username]

        # 确保用户存在于权限系统
        check_permission(username, user_info['role'])

        session.permanent = True
        session['user'] = {
            'username': username,
            'display_name': user_info['display_name'],
            'email': user_info['email'],
            'upn': f"{username}@test.local",
            'role': user_info['role']
        }

        return redirect(url_for('dashboard'))
    else:
        return render_template('error.html',
                               error_title="测试用户不存在",
                               error_message="请使用预定义的测试用户"), 400


@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '')

    if not username or not password:
        return jsonify({'success': False, 'error': '用户名和密码不能为空'})

    # 使用统一的认证函数
    auth_result = authenticate_user(username, password)

    if auth_result.get('Success'):
        # 检查用户权限（如果是测试用户，确保在权限系统中存在）
        is_admin = check_permission(username, "admin")

        session.permanent = True
        session['user'] = {
            'username': username,
            'display_name': auth_result.get('DisplayName', username),
            'email': auth_result.get('Email', ''),
            'upn': auth_result.get('UserPrincipalName', f"{username}@ad.shared"),
            'role': 'admin' if is_admin else 'user'
        }
        log_user_action("登录系统")  # <-- 登录日志
        return jsonify({
            'success': True,
            'user': session['user'],
            'message': f'欢迎回来，{auth_result.get("DisplayName", username)}！'
        })
    else:
        return jsonify({
            'success': False,
            'error': auth_result.get('Error', '认证失败，请检查您的凭据')
        })


@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('index'))

    user = session['user']
    return render_template('dashboard.html', user=user)


@app.route('/db-monitor')
def db_monitor():
    """DB Session Monitor 页面"""
    if 'user' not in session:
        return redirect(url_for('index'))

    user = session['user']
    return render_template('db_monitor.html', user=user)


@app.route('/adinfocheck')
def adinfocheck():
    """DB Session Monitor 页面"""
    if 'user' not in session:
        return redirect(url_for('index'))

    user = session['user']
    return render_template('adinfocheck.html', user=user)


@app.route('/serverlist')
def serverlist():
    """DB Session Monitor 页面"""
    if 'user' not in session:
        return redirect(url_for('serverlist'))

    user = session['user']
    return render_template('server_list.html', user=user)


@app.route('/phone-num')
def phone_num():
    """DB Session Monitor 页面"""
    if 'user' not in session:
        return redirect(url_for('index'))

    user = session['user']
    return render_template('phone_num.html', user=user)


@app.route('/admin/db-sessions')
def admin_db_sessions():
    """DB Sessions 管理页面"""
    if 'user' not in session or session['user'].get('role') != 'admin':
        return render_template('error.html',
                               error_title="权限不足",
                               error_message="您没有访问此页面的权限"), 403

    sessions = load_db_sessions()
    return render_template('admin_db_sessions.html',
                           user=session['user'],
                           sessions=sessions)


@app.route('/admin/users')
def admin_users():
    if 'user' not in session:
        return redirect(url_for('index'))

    if session['user'].get('role') != 'admin':
        return render_template('error.html',
                               error_title="权限不足",
                               error_message="您没有访问此页面的权限"), 403

    permissions = load_permissions()
    return render_template('admin_users.html', user=session['user'], users=permissions)


@app.route('/admin/test-users')
def admin_test_users():
    """测试用户管理页面"""
    if 'user' not in session or session['user'].get('role') != 'admin':
        return redirect(url_for('index'))

    return render_template('admin_test_users.html', user=session['user'])


@app.route('/admin/logs')
def admin_logs():
    if 'user' not in session:
        return redirect(url_for('index'))

    if session['user'].get('role') != 'admin':
        return render_template('error.html',
                               error_title="权限不足",
                               error_message="您没有访问此页面的权限"), 403

    return render_template('admin_logs.html', user=session['user'])


@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('index'))


# ==================== API 路由 ====================

@app.route('/api/db-sessions', methods=['GET'])
def get_db_sessions():
    """获取所有 DB Sessions"""
    if 'user' not in session:
        return jsonify({'error': '未登录'}), 401
    sessions = load_db_sessions()
    return jsonify(sessions)


@app.route('/api/db-sessions', methods=['POST'])
def create_db_session():
    """创建新的 DB Session"""
    if 'user' not in session:
        return jsonify({'error': '未登录'}), 401

    data = request.get_json()
    sessions = load_db_sessions()

    # 生成新的会话ID
    existing_ids = [s['Num'] for s in sessions] if sessions else [0]
    new_id = max(existing_ids) + 1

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

    return jsonify({'success': True, 'session': new_session})


@app.route('/api/db-sessions/<int:session_id>', methods=['PUT'])
def update_db_session(session_id):
    """更新 DB Session"""
    if 'user' not in session:
        return jsonify({'error': '未登录'}), 401

    data = request.get_json()
    sessions = load_db_sessions()

    for i, db_session in enumerate(sessions):
        if db_session['Num'] == session_id:
            sessions[i].update({
                "lastLoginTime": data.get('lastLoginTime', db_session['lastLoginTime']),
                "DB": data.get('DB', db_session['DB']),
                "MACHINE": data.get('MACHINE', db_session['MACHINE']),
                "USERNAME": data.get('USERNAME', db_session['USERNAME']),
                "PROGRAM": data.get('PROGRAM', db_session['PROGRAM']),
                "Owner": data.get('Owner', db_session['Owner']),
                "Owner ID": data.get('Owner ID', db_session['Owner ID']),
                "Dept.": data.get('Dept.', db_session['Dept.']),
                "Status": data.get('Status', db_session['Status']),
                "Completion Date": data.get('Completion Date', db_session['Completion Date']),
                "Comment": data.get('Comment', db_session['Comment'])
            })
            save_db_sessions(sessions)
            return jsonify({'success': True, 'session': sessions[i]})

    return jsonify({'error': '会话未找到'}), 404


@app.route('/api/db-sessions/<int:session_id>', methods=['DELETE'])
def delete_db_session(session_id):
    """删除 DB Session"""
    if 'user' not in session:
        return jsonify({'error': '未登录'}), 401

    sessions = load_db_sessions()
    sessions = [s for s in sessions if s['Num'] != session_id]
    save_db_sessions(sessions)

    return jsonify({'success': True})


@app.route('/api/db-sessions/clear', methods=['DELETE'])
def clear_all_db_sessions():
    """清空所有 DB Sessions"""
    if 'user' not in session:
        return jsonify({'error': '未登录'}), 401

    save_db_sessions([])
    return jsonify({'success': True})


@app.route('/api/db-sessions/import', methods=['POST'])
def import_db_sessions():
    """导入 DB Sessions 数据"""
    if 'user' not in session:
        return jsonify({'error': '未登录'}), 401

    data = request.get_json()
    if not isinstance(data, list):
        return jsonify({'error': '数据格式错误，应为数组'}), 400

    existing_sessions = load_db_sessions()
    existing_nums = {s['Num'] for s in existing_sessions}

    # 过滤掉重复的会话（基于 Num）
    new_sessions = [s for s in data if s.get('Num') not in existing_nums]

    # 合并数据
    all_sessions = existing_sessions + new_sessions
    save_db_sessions(all_sessions)

    return jsonify({
        'success': True,
        'imported': len(new_sessions),
        'total': len(all_sessions)
    })


# ===================== 设备清单模块 =====================

@app.route('/machinelist')
def machinelist_page():
    df = data_manager.load_data()
    columns = list(df.columns)
    data = df.to_dict(orient='records')
    return render_template('machinelist.html', columns=columns, data=data)


@app.route('/api/machines', methods=['GET'])
def get_machines():
    df = data_manager.load_data()
    return jsonify(df.to_dict(orient='records'))


@app.route('/api/machines', methods=['POST'])
def add_machine():
    row_data = request.json
    df = data_manager.add_row(row_data)
    return jsonify({'success': True, 'data': df.to_dict(orient='records')})


@app.route('/api/machines/<int:index>', methods=['PUT'])
def update_machine(index):
    new_data = request.json
    df = data_manager.update_row(index, new_data)
    return jsonify({'success': True, 'data': df.to_dict(orient='records')})


@app.route('/api/machines/<int:index>', methods=['DELETE'])
def delete_machine(index):
    df = data_manager.delete_row(index)
    return jsonify({'success': True, 'data': df.to_dict(orient='records')})


@app.route('/api/users/<username>/permissions', methods=['POST'])
def update_user_permissions(username):
    if 'user' not in session or session['user'].get('role') != 'admin':
        return jsonify({'error': '权限不足'}), 403

    data = request.get_json()
    role = data.get('role')
    permissions_list = data.get('permissions', [])

    if role not in ['admin', 'user']:
        return jsonify({'error': '无效的角色'}), 400

    permissions = load_permissions()
    if username in permissions:
        permissions[username]['role'] = role
        permissions[username]['permissions'] = permissions_list
        save_permissions(permissions)

        return jsonify({'success': True, 'message': '用户权限已更新'})
    else:
        return jsonify({'error': '用户不存在'}), 404


@app.route('/api/users', methods=['POST'])
def add_user():
    if 'user' not in session or session['user'].get('role') != 'admin':
        return jsonify({'error': '权限不足'}), 403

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

    permissions[username] = {
        'role': role,
        'permissions': permissions_list
    }
    save_permissions(permissions)

    return jsonify({'success': True, 'message': '用户已添加'})


@app.route('/api/admin/create-test-user', methods=['POST'])
def create_test_user():
    """创建测试用户（仅管理员）"""
    if 'user' not in session or session['user'].get('role') != 'admin':
        return jsonify({'error': '权限不足'}), 403

    data = request.get_json()
    username = data.get('username', 'testuser')
    role = data.get('role', 'user')

    # 添加到权限系统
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

    return jsonify({
        'success': True,
        'message': f'测试用户 {username} 创建成功',
        'user': {
            'username': username,
            'role': role,
            'permissions': permissions[username]['permissions']
        }
    })


def get_local_ip():
    """获取局域网 IP"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    except:
        ip = "127.0.0.1"
    finally:
        s.close()
    return ip


if __name__ == '__main__':
    # 测试模式
    TEST_MODE = True
    LOCAL_IP = get_local_ip()

    print("AD认证系统启动成功！")
    print("测试模式:", "开启" if TEST_MODE else "关闭")
    print(f"访问地址: http://{LOCAL_IP}:5000")
    print(f"测试登录: http://{LOCAL_IP}:5000/test-login")

    # Windows / 打包稳定运行
    # debug=False 避免 PyInstaller 打包报错 WinError 10038
    # use_reloader=False 避免重复启动
    app.run(debug=False, host='0.0.0.0', port=5000, use_reloader=False)