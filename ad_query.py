import json
import subprocess
import os
from datetime import datetime

# 域控制器列表（与 PowerShell 脚本保持一致）
DOMAIN_CONTROLLERS = ["csj-ap-dca62", "csj-ap-dca61", "csj-ap-dca60"]

def filetime_to_datetime(filetime):
    """
    将 Windows FileTime (100-nanosecond intervals since January 1, 1601 UTC)
    转换为 Python datetime 对象
    """
    if not filetime or filetime == 0:
        return None
    # Windows FileTime 起始时间：1601-01-01 00:00:00 UTC
    # Unix 时间戳起始时间：1970-01-01 00:00:00 UTC
    # 差值：11644473600 秒
    # FileTime 单位：100 纳秒 = 1e-7 秒
    try:
        timestamp = (int(filetime) / 1e7) - 11644473600
        return datetime.fromtimestamp(timestamp)
    except (ValueError, OSError):
        return None

def query_user_via_powershell(emp_id):
    """
    使用 PowerShell 脚本查询 AD 用户信息（推荐方式）
    """
    try:
        # 优先使用 API 版本的脚本
        ps_script_path = os.path.join(os.path.dirname(__file__), "get_ad_user_api.ps1")
        
        # 如果 API 版本不存在，尝试使用 web 版本（但需要修改）
        if not os.path.exists(ps_script_path):
            ps_script_path = os.path.join(os.path.dirname(__file__), "get_ad_user_web.ps1")
            if not os.path.exists(ps_script_path):
                return {"error": "PowerShell script not found"}
        
        # 执行 PowerShell 脚本
        # 优化：增加超时时间到45秒，并添加更好的错误处理
        run_kwargs = {
            "args": ["powershell", "-ExecutionPolicy", "Bypass", "-File", ps_script_path, "-EmployeeID", emp_id],
            "capture_output": True,
            "text": True,
            "timeout": 45,  # 增加超时时间以适应服务器环境
            "encoding": 'utf-8',
            "errors": 'replace'
        }
        
        # Windows下隐藏PowerShell窗口（如果支持）
        if os.name == 'nt' and hasattr(subprocess, 'CREATE_NO_WINDOW'):
            run_kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        
        result = subprocess.run(**run_kwargs)
        
        # 检查返回码
        if result.returncode != 0:
            error_msg = result.stderr.strip() or result.stdout.strip()
            return {"error": f"PowerShell execution failed (code {result.returncode}): {error_msg}"}
        
        # 清理输出（移除可能的警告信息）
        output = result.stdout.strip()
        
        # 尝试找到 JSON 部分（可能在警告信息之后）
        json_start = output.find('{')
        json_end = output.rfind('}') + 1
        if json_start >= 0 and json_end > json_start:
            output = output[json_start:json_end]
        
        # 解析 JSON 输出
        try:
            parsed = json.loads(output)
            # 检查是否有错误字段
            if "error" in parsed:
                return parsed
            return parsed
        except json.JSONDecodeError as e:
            # 如果解析失败，返回原始输出用于调试
            error_msg = output or result.stderr.strip()
            return {"error": f"Failed to parse PowerShell output: {str(e)}. Output: {error_msg[:200]}"}
            
    except subprocess.TimeoutExpired:
        return {"error": "查询超时（45秒），AD服务器响应较慢，请稍后重试"}
    except FileNotFoundError:
        return {"error": "PowerShell not found. Please ensure PowerShell is installed and in PATH."}
    except Exception as e:
        return {"error": f"System error: {str(e)}"}

def query_user(emp_id):
    """
    查询 AD 用户信息
    优先使用 PowerShell 脚本（更可靠），如果失败则尝试 LDAP
    """
    # 优先使用 PowerShell 脚本
    result = query_user_via_powershell(emp_id)
    
    # 如果 PowerShell 查询成功，直接返回
    if "error" not in result:
        return result
    
    # 如果 PowerShell 失败，尝试使用 LDAP（备用方案）
    try:
        from ldap3 import Server, Connection, ALL, NTLM, SUBTREE
        
        # 尝试从环境变量或配置读取，如果没有则使用默认值
        DOMAIN_CONTROLLER = os.getenv("AD_DOMAIN_CONTROLLER", "csj-ap-dca62")
        DOMAIN = os.getenv("AD_DOMAIN", "ad.shared")
        BASE_DN = os.getenv("AD_BASE_DN", "DC=ad,DC=shared")
        
        # 注意：LDAP 连接可能需要认证，这里使用匿名绑定（如果允许）
        # 如果需要认证，请配置 USERNAME 和 PASSWORD
        server = Server(DOMAIN_CONTROLLER, get_info=ALL)
        
        # 尝试匿名连接，如果失败则返回错误
        try:
            conn = Connection(server, auto_bind=True)
        except:
            # 如果匿名连接失败，返回 PowerShell 的错误信息
            return result
        
        conn.search(
            search_base=BASE_DN,
            search_filter=f"(&(sAMAccountName={emp_id}))",
            attributes=[
                "displayName", "mail", "manager", "userAccountControl",
                "pwdLastSet", "lastLogon", "accountExpires",
                "extensionAttribute3", "extensionAttribute4", "extensionAttribute10",
                "info", "lockoutTime"
            ],
            search_scope=SUBTREE
        )
        
        if not conn.entries:
            return {"error": "User not found"}
        
        user = conn.entries[0]
        
        # Manager 信息
        manager_info = {"ID": "N/A", "Name": "Not assigned"}
        if hasattr(user, 'manager') and user.manager.value:
            try:
                conn.search(
                    BASE_DN,
                    f"(distinguishedName={user.manager.value})",
                    attributes=["displayName", "sAMAccountName"]
                )
                if conn.entries:
                    m = conn.entries[0]
                    manager_info = {
                        "ID": m.sAMAccountName.value if hasattr(m, 'sAMAccountName') else "Unknown",
                        "Name": m.displayName.value if hasattr(m, 'displayName') else "Unknown"
                    }
                else:
                    manager_info = {"ID": "Unknown", "Name": "Manager not found"}
            except:
                manager_info = {"ID": "Unknown", "Name": "Manager not found"}
        
        # 密码信息
        pwd_last_set_val = getattr(user, 'pwdLastSet', None)
        if pwd_last_set_val and pwd_last_set_val.value and int(pwd_last_set_val.value) != 0:
            pwd_date = filetime_to_datetime(int(pwd_last_set_val.value))
            if pwd_date:
                days = (datetime.now() - pwd_date).days
                pwd_expired = "Yes" if days > 185 else "No"
                pwd_last_set = pwd_date.strftime("%Y-%m-%d %H:%M:%S")
            else:
                pwd_last_set = "Invalid Date"
                days = "N/A"
                pwd_expired = "No"
        else:
            pwd_last_set = "Never Changed"
            days = "N/A"
            pwd_expired = "No"
        
        # LastLogon - 尝试从多个域控制器查询（类似 PowerShell 脚本）
        last_logon = None
        for dc in DOMAIN_CONTROLLERS:
            try:
                dc_server = Server(dc, get_info=ALL)
                dc_conn = Connection(dc_server, auto_bind=True)
                dc_conn.search(
                    search_base=BASE_DN,
                    search_filter=f"(&(sAMAccountName={emp_id}))",
                    attributes=["lastLogon"],
                    search_scope=SUBTREE
                )
                if dc_conn.entries and hasattr(dc_conn.entries[0], 'lastLogon'):
                    logon_val = dc_conn.entries[0].lastLogon.value
                    if logon_val and int(logon_val) != 0:
                        logon_time = filetime_to_datetime(int(logon_val))
                        if logon_time and (last_logon is None or logon_time > last_logon):
                            last_logon = logon_time
                dc_conn.unbind()
            except:
                continue
        
        last_logon_str = last_logon.strftime("%Y-%m-%d %H:%M:%S") if last_logon else "Never Logged In"
        
        # AccountExpireTime
        account_expires_val = getattr(user, 'accountExpires', None)
        if account_expires_val and account_expires_val.value:
            expires_val = int(account_expires_val.value)
            if expires_val != 0 and expires_val != 9223372036854775807:
                expire_time = filetime_to_datetime(expires_val)
                account_expire_time = expire_time.strftime("%Y-%m-%d %H:%M:%S") if expire_time else "Invalid Date"
            else:
                account_expire_time = "Never"
        else:
            account_expire_time = "Never"
        
        # Locked 状态
        lockout_time_val = getattr(user, 'lockoutTime', None)
        locked_state = "Locked" if (lockout_time_val and lockout_time_val.value and int(lockout_time_val.value) != 0) else "Unlocked"
        
        # Enabled 状态
        uac_val = getattr(user, 'userAccountControl', None)
        enabled_status = "Enabled"
        if uac_val and uac_val.value:
            # userAccountControl 的位 2 (0x0002) 表示 ACCOUNTDISABLE
            if int(uac_val.value) & 2:
                enabled_status = "Disabled"
        
        # 获取扩展属性
        def get_attr_value(attr_name):
            attr = getattr(user, attr_name, None)
            return attr.value if attr and hasattr(attr, 'value') else None
        
        # 结果
        result = {
            "UserID": emp_id,
            "Name": get_attr_value('displayName') or "",
            "Mail": get_attr_value('mail') or "",
            "M365License": get_attr_value('extensionAttribute3') or "",
            "DLorIDL": get_attr_value('extensionAttribute4') or "",
            "DLPPolicy": get_attr_value('extensionAttribute10') or "",
            "LockedState": locked_state,
            "EnabledStatus": enabled_status,
            "ManagerID": manager_info["ID"],
            "ManagerName": manager_info["Name"],
            "LastPwdChange": pwd_last_set,
            "DaysSincePwdChange": days,
            "PasswordExpired": pwd_expired,
            "AccountExpireTime": account_expire_time,
            "LastLogon": last_logon_str,
            "CostCenter": get_attr_value('info') or ""
        }
        
        conn.unbind()
        return result
        
    except ImportError:
        # 如果没有安装 ldap3，返回 PowerShell 的错误
        return result
    except Exception as e:
        # LDAP 查询失败，返回 PowerShell 的错误或新的错误
        return {"error": f"LDAP query failed: {str(e)}"}
