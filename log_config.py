import logging
import os
import sys
from logging.handlers import TimedRotatingFileHandler
from datetime import datetime
import time

class DailyRotatingFileHandler(logging.FileHandler):
    """自定义的每日日志文件处理器，确保文件名日期正确"""
    
    def __init__(self, log_dir, *args, **kwargs):
        self.log_dir = log_dir
        # 确保日志目录存在
        if not os.path.exists(log_dir):
            os.makedirs(log_dir, exist_ok=True)
        
        # 使用当前日期创建日志文件名
        self.current_date = datetime.now().strftime('%Y-%m-%d')
        log_filename = os.path.join(log_dir, f"{self.current_date}.log")
        
        # 调用父类初始化
        super().__init__(log_filename, encoding='utf-8', *args, **kwargs)
    
    def emit(self, record):
        """
        重写emit方法，在写入日志前检查日期是否变化
        """
        # 检查当前日期
        today = datetime.now().strftime('%Y-%m-%d')
        
        # 如果日期变化了，切换到新的文件
        if today != self.current_date:
            self.current_date = today
            # 关闭旧文件
            if self.stream:
                self.stream.close()
                self.stream = None
            
            # 打开新文件
            new_filename = os.path.join(self.log_dir, f"{today}.log")
            self.baseFilename = new_filename
            self.stream = self._open()
        
        # 调用父类的emit方法写入日志
        super().emit(record)

def setup_logger(name='app', log_dir=None):
    """
    创建一个带日期自动切分的日志记录器
    优化版本：改进日志格式，包含更多信息，修复日期不匹配问题
    支持打包后的环境（PyInstaller等）
    :param name: 日志器名称
    :param log_dir: 日志存储目录
    :return: logger 实例
    """
    if log_dir is None:
        # 检测是否在打包环境中运行
        if getattr(sys, 'frozen', False):
            # 打包后：使用可执行文件所在目录
            base_dir = os.path.dirname(sys.executable)
        else:
            # 开发环境：使用当前文件所在目录
            base_dir = os.path.abspath(os.path.dirname(__file__))
        log_dir = os.path.join(base_dir, 'logs')

    # 确保日志目录存在
    if not os.path.exists(log_dir):
        try:
            os.makedirs(log_dir, exist_ok=True)
        except Exception as e:
            # 如果创建失败，尝试使用当前工作目录
            log_dir = os.path.join(os.getcwd(), 'logs')
            os.makedirs(log_dir, exist_ok=True)

    # 创建日志器
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    
    # 避免重复添加 handler
    if logger.handlers:
        return logger

    # 控制台输出（简化格式）
    # 在打包环境中，确保控制台输出能正常显示
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    console_formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s",
        "%Y-%m-%d %H:%M:%S"
    )
    console_handler.setFormatter(console_formatter)

    # 文件输出（使用自定义的每日轮转处理器，确保日期正确）
    file_handler = DailyRotatingFileHandler(log_dir)
    
    # 改进的日志格式：包含时间、级别、模块名、消息
    file_formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
        "%Y-%m-%d %H:%M:%S"
    )
    file_handler.setFormatter(file_formatter)

    logger.addHandler(console_handler)
    logger.addHandler(file_handler)

    return logger
