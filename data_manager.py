import pandas as pd
import os
import json
import chardet
import threading
import uuid
import os


class ServerInventoryManager:
    def __init__(self, csv_file='Server Inventory(VM Inventory).csv'):
        self.csv_file = csv_file
        # 根据实际检测到的列名更新映射
        self.column_mapping = {
            'Server Name': 'Server Name',
            'Server OS': 'Server OS',
            'IP': 'IP',
            'd/p/q(t)': 'd/p/q(t)',
            'Category': 'Category',
            'App purpose': 'App purpose',
            'Owner': 'Owner ',  # 注意这里有空格
            'Backup Owner': 'Backup Owner ',  # 注意这里有空格
            'Control method': 'Control method',
            'Tier': 'Tier',
        }

    def detect_encoding(self):
        """检测文件编码"""
        try:
            with open(self.csv_file, 'rb') as f:
                raw_data = f.read()
                result = chardet.detect(raw_data)
                encoding = result['encoding']
                confidence = result['confidence']
                print(f"检测到文件编码: {encoding} (置信度: {confidence})")
                return encoding
        except Exception as e:
            print(f"编码检测失败: {e}")
            return 'utf-8'

    def auto_detect_columns(self, df):
        """自动检测列名映射"""
        actual_columns = df.columns.tolist()
        print(f"实际列名: {actual_columns}")

        # 创建精确的映射，处理空格问题
        exact_mappings = {
            'Server Name': 'Server Name',
            'Server OS': 'Server OS',
            'IP': 'IP',
            'd/p/q(t)': 'd/p/q(t)',
            'Category': 'Category',
            'App purpose': 'App purpose',
            'Owner': 'Owner ',
            'Backup Owner': 'Backup Owner ',
            'Control method': 'Control method',
            'Tier': 'Tier',
            'Alert Group': 'Alert Group',
            'check_mk adjust': 'check_mk adjust',
            'Request Date': 'Request Date',
            'Go Live Date': 'Go Live Date',
            'ROI justification': 'ROI justification',
            'HOD approval': ' HOD approval',
            'ROI years': 'ROI years',
            'ROI Amount$': 'ROI Amount$'
        }

        detected_mapping = {}
        for standard_name, exact_name in exact_mappings.items():
            if exact_name in actual_columns:
                detected_mapping[standard_name] = exact_name
                print(f"映射: '{exact_name}' -> '{standard_name}'")
            else:
                # 如果没有找到精确匹配，尝试模糊匹配
                found = False
                for actual_col in actual_columns:
                    if actual_col.strip() == standard_name:
                        detected_mapping[standard_name] = actual_col
                        print(f"模糊映射: '{actual_col}' -> '{standard_name}'")
                        found = True
                        break
                if not found:
                    detected_mapping[standard_name] = ''
                    print(f"警告: 未找到列 '{standard_name}' 的匹配")

        return detected_mapping

    def normalize_data(self, df, column_mapping):
        """标准化数据列名"""
        normalized_data = []

        for _, row in df.iterrows():
            server = {}
            for standard_name, actual_name in column_mapping.items():
                if actual_name and actual_name in row:
                    value = row[actual_name]
                    # 处理NaN值
                    if pd.isna(value):
                        server[standard_name] = ''
                    else:
                        server[standard_name] = str(value).strip()
                else:
                    server[standard_name] = ''
            normalized_data.append(server)

        return normalized_data

    def load_data(self):
        """加载服务器库存数据"""
        if os.path.exists(self.csv_file):
            try:
                # 尝试检测文件编码
                encoding = self.detect_encoding()

                # 尝试用检测到的编码读取
                try:
                    df = pd.read_csv(self.csv_file, encoding=encoding)
                except UnicodeDecodeError:
                    # 如果检测的编码失败，尝试其他常见编码
                    encodings = ['gbk', 'gb2312', 'gb18030', 'big5', 'latin1', 'cp1252']
                    for enc in encodings:
                        try:
                            print(f"尝试使用 {enc} 编码读取文件...")
                            df = pd.read_csv(self.csv_file, encoding=enc)
                            print(f"成功使用 {enc} 编码读取文件")
                            break
                        except UnicodeDecodeError:
                            continue
                    else:
                        # 所有编码都失败，使用错误处理
                        print("所有编码尝试失败，使用错误处理模式")
                        df = pd.read_csv(self.csv_file, encoding='utf-8', errors='replace')

                print("原始数据列名:", df.columns.tolist())
                print("前2行数据示例:")
                print(df.head(2))

                # 自动检测列名映射
                detected_mapping = self.auto_detect_columns(df)
                self.column_mapping = detected_mapping

                # 标准化数据
                normalized_data = self.normalize_data(df, detected_mapping)

                # 调试：显示第一条记录的所有者和备份所有者
                if normalized_data:
                    print("第一条记录的所有者:", repr(normalized_data[0].get('Owner', 'NOT FOUND')))
                    print("第一条记录的备份所有者:", repr(normalized_data[0].get('Backup Owner', 'NOT FOUND')))

                print(f"成功加载 {len(normalized_data)} 条服务器记录")
                return normalized_data
            except Exception as e:
                print(f"读取服务器库存CSV文件错误: {e}")
                import traceback
                traceback.print_exc()
                return self._create_sample_data()
        else:
            print(f"服务器库存CSV文件不存在: {self.csv_file}")
            return self._create_sample_data()

    def save_data(self, data):
        """保存服务器库存数据"""
        try:
            # 使用检测到的列名映射来保存数据
            df = pd.DataFrame(data)

            # 如果有列名映射，重新排列列
            if hasattr(self, 'column_mapping') and self.column_mapping:
                # 确保所有标准列都存在
                for col in self.column_mapping.keys():
                    if col not in df.columns:
                        df[col] = ''

                # 重新排列列顺序
                df = df[list(self.column_mapping.keys())]

            df.to_csv(self.csv_file, index=False, encoding='utf-8-sig')
            return True
        except Exception as e:
            print(f"保存服务器库存CSV文件错误: {e}")
            return False

    def _create_sample_data(self):
        """创建示例数据"""
        sample_data = [
            {
                "Server Name": "csj-ap-adpki01",
                "Server OS": "Microsoft Windows Server 2022 Standard",
                "IP": "10.71.68.118",
                "d/p/q(t)": "p",
                "Category": "",
                "App purpose": "New PKI server",
                "Owner": "James Lu",
                "Backup Owner": "Backup Admin",
                "Control method": "Bastion",
                "Tier": "Tier 1",
                "Alert Group": "james.lu@sdsscn.com",
                "check_mk adjust": "OK",
            }
        ]
        self.save_data(sample_data)
        return sample_data

    def get_server_by_name(self, server_name):
        """根据服务器名称获取服务器"""
        data = self.load_data()
        for server in data:
            if server['Server Name'] == server_name:
                return server
        return None

    def add_server(self, server_data):
        """添加新服务器"""
        data = self.load_data()
        data.append(server_data)
        return self.save_data(data)

    def update_server(self, server_name, server_data):
        """更新服务器信息"""
        data = self.load_data()
        for i, server in enumerate(data):
            if server['Server Name'] == server_name:
                data[i] = server_data
                return self.save_data(data)
        return False

    def delete_server(self, server_name):
        """删除服务器"""
        data = self.load_data()
        data = [server for server in data if server['Server Name'] != server_name]
        return self.save_data(data)


# 创建全局实例
server_manager = ServerInventoryManager()


lock = threading.Lock()
EXCEL_PATH = 'machinelist.csv'
def load_data():
    """自动识别并读取 Excel/ODS/CSV 文件"""
    try:
        ext = os.path.splitext(EXCEL_PATH)[1].lower()
        if ext in ['.xlsx', '.xls']:
            df = pd.read_excel(EXCEL_PATH, engine='openpyxl')
        elif ext == '.ods':
            df = pd.read_excel(EXCEL_PATH, engine='odf')
        elif ext == '.csv':
            df = pd.read_csv(EXCEL_PATH, encoding='utf-8-sig')
        else:
            raise ValueError(f"未知文件类型: {ext}")
        return df
    except Exception as e:
        print(f"❌ 读取数据失败: {e}")
        return pd.DataFrame()

def save_data(df):
    """保存数据回 Excel"""
    ext = os.path.splitext(EXCEL_PATH)[1].lower()
    if ext in ['.xlsx', '.xls']:
        df.to_excel(EXCEL_PATH, index=False, engine='openpyxl')
    elif ext == '.ods':
        df.to_excel(EXCEL_PATH, index=False, engine='odf')
    elif ext == '.csv':
        df.to_csv(EXCEL_PATH, index=False, encoding='utf-8-sig')

def add_row(row_data):
    df = load_data()
    df = pd.concat([df, pd.DataFrame([row_data])], ignore_index=True)
    save_data(df)
    return df

def update_row(index, new_data):
    df = load_data()
    if 0 <= index < len(df):
        for k, v in new_data.items():
            df.at[index, k] = v
        save_data(df)
    return df

def delete_row(index):
    df = load_data()
    if 0 <= index < len(df):
        df = df.drop(index).reset_index(drop=True)
        save_data(df)
    return df


# ==================== INC管理系统 ====================
class INCManager:
    """INC（事件/事故）管理系统数据管理器"""
    
    def __init__(self, csv_file='inc_records.csv'):
        self.csv_file = csv_file
        # 定义标准列名
        self.standard_columns = [
            'Date', 'Site', 'Shift', 'INC. No.', 'Priority', 'Final',
            'Issue Owner', 'System Category', 'MTTD', 'MTTR', 'Status',
            'Opened By', 'Description (Background)', 'Imp', 'Mad',
            'Root Cause', 'Containment Action', 'Promote/Prevent/Improvement',
            'Start Time', 'End Time', 'Rema'
        ]
    
    def detect_encoding(self):
        """检测文件编码"""
        if not os.path.exists(self.csv_file):
            return 'utf-8'
        try:
            with open(self.csv_file, 'rb') as f:
                raw_data = f.read()
                result = chardet.detect(raw_data)
                encoding = result['encoding'] if result['confidence'] > 0.7 else 'utf-8'
                return encoding
        except Exception:
            return 'utf-8'
    
    def load_data(self):
        """加载INC数据"""
        if os.path.exists(self.csv_file):
            try:
                encoding = self.detect_encoding()
                encodings_to_try = [encoding, 'utf-8-sig', 'gbk', 'gb2312', 'utf-8']
                
                for enc in encodings_to_try:
                    try:
                        df = pd.read_csv(self.csv_file, encoding=enc)
                        # 转换为字典列表
                        data = df.to_dict('records')
                        # 处理NaN值
                        for record in data:
                            for key, value in record.items():
                                if pd.isna(value):
                                    record[key] = ''
                                else:
                                    record[key] = str(value).strip()
                        return data
                    except (UnicodeDecodeError, pd.errors.ParserError):
                        continue
                
                # 如果所有编码都失败，返回空列表
                return []
            except Exception as e:
                print(f"读取INC CSV文件错误: {e}")
                return []
        else:
            # 文件不存在，返回空列表
            return []
    
    def save_data(self, data):
        """保存INC数据"""
        try:
            if not data:
                # 如果数据为空，创建空的DataFrame
                df = pd.DataFrame(columns=self.standard_columns)
            else:
                df = pd.DataFrame(data)
                # 确保所有标准列都存在
                for col in self.standard_columns:
                    if col not in df.columns:
                        df[col] = ''
                # 按标准顺序排列列
                df = df[self.standard_columns]
            
            df.to_csv(self.csv_file, index=False, encoding='utf-8-sig')
            return True
        except Exception as e:
            print(f"保存INC CSV文件错误: {e}")
            return False
    
    def get_inc_by_number(self, inc_number):
        """根据INC编号获取记录"""
        data = self.load_data()
        for inc in data:
            if inc.get('INC. No.') == inc_number:
                return inc
        return None
    
    def add_inc(self, inc_data):
        """添加新INC记录"""
        data = self.load_data()
        data.append(inc_data)
        return self.save_data(data)
    
    def update_inc(self, inc_number, inc_data):
        """更新INC记录"""
        data = self.load_data()
        for i, inc in enumerate(data):
            if inc.get('INC. No.') == inc_number:
                data[i] = inc_data
                return self.save_data(data)
        return False
    
    def delete_inc(self, inc_number):
        """删除INC记录"""
        data = self.load_data()
        data = [inc for inc in data if inc.get('INC. No.') != inc_number]
        return self.save_data(data)


# 创建全局实例
inc_manager = INCManager()