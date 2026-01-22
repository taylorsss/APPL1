"""
报警管理模块
支持从Outlook邮箱抓取CheckMK报警邮件，解析并存储到数据库
"""
import sqlite3
import imaplib
import email
from email.header import decode_header
from email.utils import parsedate_to_datetime
from datetime import datetime, timedelta
import re
import logging
import os
from typing import List, Dict, Optional
from bs4 import BeautifulSoup
import json
import socket

logger = logging.getLogger(__name__)


class AlarmManager:
    """报警管理器"""
    
    def __init__(self, db_path: str = "alarms.db"):
        """
        初始化报警管理器
        
        Args:
            db_path: 数据库文件路径
        """
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """初始化数据库表结构"""
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        
        # 报警表
        c.execute('''
            CREATE TABLE IF NOT EXISTS alarms (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host TEXT NOT NULL,
                service TEXT NOT NULL,
                state TEXT NOT NULL,
                event TEXT,
                summary TEXT,
                address TEXT,
                alarm_time TEXT NOT NULL,
                first_seen TEXT,
                last_seen TEXT NOT NULL,
                active INTEGER DEFAULT 1,
                alarm_type TEXT DEFAULT 'server',
                severity TEXT,
                raw_subject TEXT,
                message_id TEXT UNIQUE,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # 创建索引
        c.execute('''
            CREATE INDEX IF NOT EXISTS idx_host_service ON alarms(host, service)
        ''')
        c.execute('''
            CREATE INDEX IF NOT EXISTS idx_active ON alarms(active)
        ''')
        c.execute('''
            CREATE INDEX IF NOT EXISTS idx_alarm_time ON alarms(alarm_time DESC)
        ''')
        c.execute('''
            CREATE INDEX IF NOT EXISTS idx_alarm_type ON alarms(alarm_type)
        ''')
        
        conn.commit()
        conn.close()
    
    def parse_checkmk_email(self, msg) -> Optional[Dict]:
        """
        解析CheckMK报警邮件
        
        Args:
            msg: email.message.Message对象
            
        Returns:
            解析后的报警数据字典，如果无法解析返回None
        """
        try:
            # 获取主题
            subject, encoding = decode_header(msg["Subject"])[0]
            if isinstance(subject, bytes):
                subject = subject.decode(encoding or "utf-8")
            
            # 判断是否是CheckMK邮件
            if not self.is_checkmk_email(subject, msg):
                return None
            
            # 获取HTML正文
            html_body = self.get_html_body(msg)
            if not html_body:
                return None
            
            # 解析HTML表格
            data = self.parse_checkmk_html(html_body)
            
            if not data.get('host'):
                return None
            
            # 确定报警类型（根据service判断）
            alarm_type = self.determine_alarm_type(data.get('service', ''), data.get('summary', ''))
            
            # 确定严重程度
            severity = data.get('state', 'UNKNOWN')
            
            # 获取时间
            date_str = msg.get("Date")
            if date_str:
                try:
                    dt = parsedate_to_datetime(date_str)
                    alarm_time = dt.strftime('%Y-%m-%d %H:%M:%S')
                except:
                    alarm_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            else:
                alarm_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            
            # 获取Message-ID
            message_id = msg.get("Message-ID", "")
            
            return {
                'host': data.get('host', ''),
                'service': data.get('service', 'HOST'),
                'state': data.get('state', 'UNKNOWN'),
                'event': data.get('event', ''),
                'summary': data.get('summary', ''),
                'address': data.get('address', ''),
                'alarm_time': alarm_time,
                'alarm_type': alarm_type,
                'severity': severity,
                'raw_subject': subject,
                'message_id': message_id
            }
        except Exception as e:
            logger.error(f"解析CheckMK邮件失败: {str(e)}")
            return None
    
    def is_checkmk_email(self, subject: str, msg) -> bool:
        """
        判断是否是CheckMK报警邮件
        
        Args:
            subject: 邮件主题
            msg: 邮件对象
            
        Returns:
            是否是CheckMK邮件
        """
        # 检查主题关键词
        checkmk_keywords = ['Check_MK', 'CheckMK', 'Server', 'Service', 'Host']
        subject_upper = subject.upper()
        
        for keyword in checkmk_keywords:
            if keyword.upper() in subject_upper:
                # 进一步检查是否包含状态关键词
                if any(state in subject_upper for state in ['OK', 'WARN', 'CRITICAL', 'DOWN', 'UP']):
                    return True
        
        # 检查发件人
        from_addr = msg.get("From", "").upper()
        if "CHECKMK" in from_addr or "MONITOR" in from_addr:
            return True
        
        return False
    
    def get_html_body(self, msg) -> Optional[str]:
        """
        从邮件中提取HTML正文
        
        Args:
            msg: email.message.Message对象
            
        Returns:
            HTML正文字符串
        """
        try:
            if msg.is_multipart():
                for part in msg.walk():
                    content_type = part.get_content_type()
                    if content_type == "text/html":
                        payload = part.get_payload(decode=True)
                        if payload:
                            try:
                                return payload.decode("utf-8", errors="ignore")
                            except:
                                return payload.decode("gbk", errors="ignore")
            else:
                if msg.get_content_type() == "text/html":
                    payload = msg.get_payload(decode=True)
                    if payload:
                        try:
                            return payload.decode("utf-8", errors="ignore")
                        except:
                            return payload.decode("gbk", errors="ignore")
        except Exception as e:
            logger.error(f"提取HTML正文失败: {str(e)}")
        return None
    
    def parse_checkmk_html(self, html: str) -> Dict:
        """
        解析CheckMK HTML邮件表格
        
        Args:
            html: HTML内容
            
        Returns:
            解析后的数据字典
        """
        data = {}
        try:
            soup = BeautifulSoup(html, "html.parser")
            
            # 查找所有表格行
            for row in soup.find_all("tr"):
                cols = row.find_all(["td", "th"])
                if len(cols) >= 2:
                    key = cols[0].get_text(strip=True)
                    val = cols[1].get_text(strip=True)
                    if key and val:
                        data[key] = val
            
            # 从主题或内容中提取状态
            state = "UNKNOWN"
            event = data.get("Event", "")
            
            if event:
                if "CRITICAL" in event.upper() or "CRIT" in event.upper():
                    state = "CRITICAL"
                elif "WARNING" in event.upper() or "WARN" in event.upper():
                    state = "WARNING"
                elif "OK" in event.upper():
                    state = "OK"
                elif "DOWN" in event.upper():
                    state = "DOWN"
                elif "UP" in event.upper():
                    state = "UP"
            
            # 如果没有找到Event，尝试从其他字段判断
            if state == "UNKNOWN":
                summary = data.get("Summary", "").upper()
                if any(word in summary for word in ["CRITICAL", "CRIT", "CRITICAL"]):
                    state = "CRITICAL"
                elif any(word in summary for word in ["WARNING", "WARN"]):
                    state = "WARNING"
            
            return {
                "host": data.get("Host", ""),
                "service": data.get("Service", "HOST"),
                "state": state,
                "event": event,
                "summary": data.get("Summary", ""),
                "address": data.get("Address", ""),
            }
        except Exception as e:
            logger.error(f"解析HTML失败: {str(e)}")
            return {}
    
    def determine_alarm_type(self, service: str, summary: str) -> str:
        """
        确定报警类型
        
        Args:
            service: 服务名称
            summary: 摘要信息
            
        Returns:
            报警类型: 'server' 或 'application'
        """
        service_lower = service.lower()
        summary_lower = summary.lower()
        
        # 程序/应用相关关键词
        app_keywords = [
            'service', 'process', 'application', 'program', 'script',
            'database', 'db', 'oracle', 'mysql', 'sql server',
            'web', 'http', 'tomcat', 'iis', 'apache',
            'job', 'task', 'scheduler'
        ]
        
        # 服务器/硬件相关关键词
        server_keywords = [
            'filesystem', 'disk', 'cpu', 'memory', 'network',
            'host', 'server', 'load', 'uptime',
            'ping', 'connection', 'interface'
        ]
        
        combined = service_lower + " " + summary_lower
        
        # 检查是否包含应用关键词
        for keyword in app_keywords:
            if keyword in combined:
                return "application"
        
        # 检查是否包含服务器关键词
        for keyword in server_keywords:
            if keyword in combined:
                return "server"
        
        # 默认返回server
        return "server"
    
    def fetch_emails_from_imap(self, imap_server: str, username: str, password: str, 
                               folder: str = "INBOX", max_emails: int = 100) -> List[Dict]:
        """
        从IMAP邮箱抓取新邮件
        
        Args:
            imap_server: IMAP服务器地址
            username: 邮箱用户名
            password: 邮箱密码
            folder: 邮箱文件夹，默认INBOX
            max_emails: 最多抓取的邮件数量
            
        Returns:
            解析后的报警列表
        """
        alarms = []
        mail = None
        try:
            # 连接IMAP服务器
            # 对于Office365，默认端口是993
            if imap_server == 'outlook.office365.com' or 'office365' in imap_server.lower():
                mail = imaplib.IMAP4_SSL(imap_server, 993, timeout=15)
            else:
                mail = imaplib.IMAP4_SSL(imap_server, timeout=15)
            
            # 尝试登录
            try:
                mail.login(username, password)
            except imaplib.IMAP4.error as login_error:
                error_str = str(login_error)
                if 'AUTHENTICATE' in error_str.upper() or 'LOGIN' in error_str.upper():
                    raise imaplib.IMAP4.error(
                        "认证失败：请检查用户名和密码。"
                        "Outlook邮箱可能需要使用应用密码（App Password）而不是普通密码。"
                    )
                raise
            
            mail.select(folder)
            
            # 搜索未读邮件（CheckMK相关）
            # 也可以搜索最近的邮件: '(SUBJECT "Check" OR SUBJECT "Server" OR SUBJECT "Service")'
            status, messages = mail.search(None, '(UNSEEN)')
            
            if status != "OK":
                logger.warning("搜索邮件失败")
                return alarms
            
            email_ids = messages[0].split()
            processed_count = 0
            
            # 处理邮件（从新到旧）
            for email_id in reversed(email_ids):
                if processed_count >= max_emails:
                    break
                
                try:
                    status, msg_data = mail.fetch(email_id, "(RFC822)")
                    if status != "OK":
                        continue
                    
                    msg = email.message_from_bytes(msg_data[0][1])
                    alarm = self.parse_checkmk_email(msg)
                    
                    if alarm:
                        alarms.append(alarm)
                        processed_count += 1
                except Exception as e:
                    logger.error(f"处理邮件 {email_id} 失败: {str(e)}")
                    continue
            
            logger.info(f"成功解析 {len(alarms)} 条报警")
            return alarms
            
        except Exception as e:
            logger.error(f"从IMAP抓取邮件失败: {str(e)}")
            return alarms
        finally:
            if mail:
                try:
                    mail.close()
                    mail.logout()
                except:
                    pass
    
    def save_alarm(self, alarm: Dict) -> bool:
        """
        保存报警到数据库
        
        Args:
            alarm: 报警数据字典
            
        Returns:
            是否保存成功
        """
        try:
            conn = sqlite3.connect(self.db_path)
            c = conn.cursor()
            
            # 检查是否已存在（通过message_id或host+service+alarm_time）
            message_id = alarm.get('message_id', '')
            
            # 查找相同host和service的报警
            c.execute('''
                SELECT id, state, active, last_seen FROM alarms
                WHERE host = ? AND service = ?
                ORDER BY last_seen DESC LIMIT 1
            ''', (alarm['host'], alarm['service']))
            
            existing = c.fetchone()
            current_state = alarm['state']
            current_time = alarm['alarm_time']
            
            if existing:
                alarm_id, old_state, old_active, old_last_seen = existing
                
                # 状态变更逻辑
                if current_state in ['OK', 'UP']:
                    # 恢复告警
                    if old_active == 1:
                        c.execute('''
                            UPDATE alarms
                            SET active = 0, last_seen = ?, updated_at = CURRENT_TIMESTAMP
                            WHERE id = ?
                        ''', (current_time, alarm_id))
                        conn.commit()
                        logger.info(f"报警已恢复: {alarm['host']} - {alarm['service']}")
                else:
                    # 新告警或告警升级
                    if old_state != current_state or old_active == 0:
                        # 状态变化，更新记录
                        first_seen = old_last_seen if old_active == 0 else None
                        if not first_seen:
                            c.execute('SELECT first_seen FROM alarms WHERE id = ?', (alarm_id,))
                            first_seen_result = c.fetchone()
                            first_seen = first_seen_result[0] if first_seen_result else current_time
                        
                        c.execute('''
                            UPDATE alarms
                            SET state = ?, event = ?, summary = ?, address = ?,
                                alarm_time = ?, last_seen = ?, active = 1,
                                alarm_type = ?, severity = ?, raw_subject = ?,
                                updated_at = CURRENT_TIMESTAMP
                            WHERE id = ?
                        ''', (
                            current_state, alarm.get('event'), alarm.get('summary'),
                            alarm.get('address'), current_time, current_time,
                            alarm.get('alarm_type', 'server'), alarm.get('severity'),
                            alarm.get('raw_subject'), alarm_id
                        ))
                        conn.commit()
                        logger.info(f"报警已更新: {alarm['host']} - {alarm['service']} ({old_state} -> {current_state})")
                    else:
                        # 相同状态，只更新last_seen
                        c.execute('''
                            UPDATE alarms
                            SET last_seen = ?, updated_at = CURRENT_TIMESTAMP
                            WHERE id = ?
                        ''', (current_time, alarm_id))
                        conn.commit()
            else:
                # 新报警
                first_seen = current_time
                active = 1 if current_state not in ['OK', 'UP'] else 0
                
                c.execute('''
                    INSERT INTO alarms 
                    (host, service, state, event, summary, address, alarm_time,
                     first_seen, last_seen, active, alarm_type, severity, raw_subject, message_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    alarm['host'], alarm['service'], current_state,
                    alarm.get('event'), alarm.get('summary'), alarm.get('address'),
                    current_time, first_seen, current_time, active,
                    alarm.get('alarm_type', 'server'), alarm.get('severity'),
                    alarm.get('raw_subject'), message_id
                ))
                conn.commit()
                logger.info(f"新报警已保存: {alarm['host']} - {alarm['service']} ({current_state})")
            
            conn.close()
            return True
            
        except Exception as e:
            logger.error(f"保存报警失败: {str(e)}")
            return False
    
    def get_active_alarms(self, alarm_type: str = None, limit: int = 100) -> List[Dict]:
        """
        获取当前激活的报警
        
        Args:
            alarm_type: 报警类型筛选（server/application）
            limit: 返回数量限制
            
        Returns:
            报警列表
        """
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        
        if alarm_type:
            c.execute('''
                SELECT * FROM alarms
                WHERE active = 1 AND alarm_type = ?
                ORDER BY last_seen DESC
                LIMIT ?
            ''', (alarm_type, limit))
        else:
            c.execute('''
                SELECT * FROM alarms
                WHERE active = 1
                ORDER BY last_seen DESC
                LIMIT ?
            ''', (limit,))
        
        rows = c.fetchall()
        conn.close()
        
        return [dict(row) for row in rows]
    
    def get_alarm_history(self, alarm_type: str = None, hours: int = 24, limit: int = 500) -> List[Dict]:
        """
        获取报警历史
        
        Args:
            alarm_type: 报警类型筛选
            hours: 查询最近多少小时
            limit: 返回数量限制
            
        Returns:
            报警列表
        """
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        c = conn.cursor()
        
        cutoff_time = (datetime.now() - timedelta(hours=hours)).strftime('%Y-%m-%d %H:%M:%S')
        
        if alarm_type:
            c.execute('''
                SELECT * FROM alarms
                WHERE alarm_time >= ? AND alarm_type = ?
                ORDER BY alarm_time DESC
                LIMIT ?
            ''', (cutoff_time, alarm_type, limit))
        else:
            c.execute('''
                SELECT * FROM alarms
                WHERE alarm_time >= ?
                ORDER BY alarm_time DESC
                LIMIT ?
            ''', (cutoff_time, limit))
        
        rows = c.fetchall()
        conn.close()
        
        return [dict(row) for row in rows]
    
    def get_statistics(self) -> Dict:
        """
        获取报警统计信息
        
        Returns:
            统计信息字典
        """
        conn = sqlite3.connect(self.db_path)
        c = conn.cursor()
        
        stats = {}
        
        # 总报警数
        c.execute('SELECT COUNT(*) FROM alarms WHERE active = 1')
        stats['active_count'] = c.fetchone()[0]
        
        # 按类型统计
        c.execute('''
            SELECT alarm_type, COUNT(*) FROM alarms
            WHERE active = 1
            GROUP BY alarm_type
        ''')
        stats['by_type'] = dict(c.fetchall())
        
        # 按严重程度统计
        c.execute('''
            SELECT severity, COUNT(*) FROM alarms
            WHERE active = 1
            GROUP BY severity
        ''')
        stats['by_severity'] = dict(c.fetchall())
        
        # 最近24小时新增
        cutoff_time = (datetime.now() - timedelta(hours=24)).strftime('%Y-%m-%d %H:%M:%S')
        c.execute('SELECT COUNT(*) FROM alarms WHERE first_seen >= ?', (cutoff_time,))
        stats['new_in_24h'] = c.fetchone()[0]
        
        conn.close()
        return stats
    
    def test_imap_connection(self, imap_server: str, username: str, password: str, folder: str = "INBOX") -> Dict:
        """
        测试IMAP邮箱连接
        
        Args:
            imap_server: IMAP服务器地址
            username: 邮箱用户名
            password: 邮箱密码
            folder: 邮箱文件夹，默认INBOX
            
        Returns:
            测试结果字典
        """
        mail = None
        try:
            # 连接IMAP服务器
            # 对于Office365，默认端口是993
            if imap_server == 'outlook.office365.com' or 'office365' in imap_server.lower():
                mail = imaplib.IMAP4_SSL(imap_server, 993, timeout=15)
            else:
                mail = imaplib.IMAP4_SSL(imap_server, timeout=15)
            
            # 尝试登录
            try:
                mail.login(username, password)
            except imaplib.IMAP4.error as login_error:
                error_str = str(login_error)
                # 提供更友好的错误提示
                if 'AUTHENTICATE' in error_str.upper() or 'LOGIN' in error_str.upper():
                    raise imaplib.IMAP4.error(
                        "认证失败：请检查用户名和密码。"
                        "Outlook邮箱可能需要使用应用密码（App Password）而不是普通密码。"
                        "请在Microsoft账户设置中启用两步验证并创建应用密码。"
                    )
                raise
            
            # 尝试选择文件夹
            status, messages = mail.select(folder)
            
            if status == "OK":
                # 获取邮箱统计信息
                status, response = mail.status(folder, "(MESSAGES UNSEEN)")
                message_count = 0
                unseen_count = 0
                
                if status == "OK" and response:
                    # 解析响应，格式类似: [b'(MESSAGES 123 UNSEEN 5)']
                    status_str = response[0].decode('utf-8')
                    # 提取MESSAGES数量
                    messages_match = re.search(r'MESSAGES\s+(\d+)', status_str)
                    unseen_match = re.search(r'UNSEEN\s+(\d+)', status_str)
                    
                    if messages_match:
                        message_count = int(messages_match.group(1))
                    if unseen_match:
                        unseen_count = int(unseen_match.group(1))
                
                return {
                    'success': True,
                    'message': '连接成功',
                    'folder': folder,
                    'message_count': message_count,
                    'unseen_count': unseen_count
                }
            else:
                return {
                    'success': False,
                    'message': f'无法访问文件夹: {folder}',
                    'error': f'状态: {status}'
                }
                
        except imaplib.IMAP4.error as e:
            error_msg = str(e)
            if isinstance(e, bytes):
                try:
                    error_msg = e.decode('utf-8')
                except:
                    error_msg = str(e)
            if 'AUTHENTICATIONFAILED' in error_msg.upper() or 'authentication failed' in error_msg.lower():
                return {
                    'success': False,
                    'message': '认证失败：用户名或密码错误',
                    'error': error_msg
                }
            else:
                return {
                    'success': False,
                    'message': 'IMAP连接失败',
                    'error': error_msg
                }
        except socket.timeout:
            return {
                'success': False,
                'message': '连接超时：请检查服务器地址和网络连接',
                'error': 'Connection timeout'
            }
        except socket.gaierror as e:
            return {
                'success': False,
                'message': f'DNS解析失败：无法解析服务器地址',
                'error': str(e)
            }
        except Exception as e:
            error_msg = str(e)
            return {
                'success': False,
                'message': f'连接失败: {error_msg}',
                'error': error_msg
            }
        finally:
            if mail:
                try:
                    mail.close()
                    mail.logout()
                except:
                    pass
    
    def manual_fetch_and_save(self, imap_server: str, username: str, password: str) -> Dict:
        """
        手动抓取并保存邮件报警（用于API调用）
        
        Args:
            imap_server: IMAP服务器地址
            username: 邮箱用户名
            password: 邮箱密码
            
        Returns:
            操作结果字典
        """
        try:
            alarms = self.fetch_emails_from_imap(imap_server, username, password)
            saved_count = 0
            error_count = 0
            
            for alarm in alarms:
                if self.save_alarm(alarm):
                    saved_count += 1
                else:
                    error_count += 1
            
            return {
                'success': True,
                'fetched': len(alarms),
                'saved': saved_count,
                'errors': error_count
            }
        except Exception as e:
            logger.error(f"手动抓取失败: {str(e)}")
            return {
                'success': False,
                'error': str(e)
            }


# 全局报警管理器实例
_alarm_manager = None


def get_alarm_manager(db_path: str = "alarms.db") -> AlarmManager:
    """
    获取报警管理器实例（单例模式）
    
    Args:
        db_path: 数据库文件路径
        
    Returns:
        AlarmManager实例
    """
    global _alarm_manager
    if _alarm_manager is None:
        _alarm_manager = AlarmManager(db_path)
    return _alarm_manager

