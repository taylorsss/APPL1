# OPs Portal 打包说明

本文档说明如何将 OPs Portal 打包为独立的可执行文件。

## 前置要求

1. **Python 3.7+** - 必须安装 Python
2. **PyInstaller** - 打包工具，会自动安装
3. **依赖包** - 从 `requirements.txt` 安装

## 打包方式

### 方式一：使用 build.bat（推荐）

这是最完整的打包脚本，包含所有必要的步骤：

```batch
build.bat
```

**功能：**
- ✅ 检查 Python 环境
- ✅ 自动安装 PyInstaller（如未安装）
- ✅ 清理旧的构建文件
- ✅ 安装依赖包
- ✅ 完整打包配置
- ✅ 复制所有必要文件到 dist 目录

### 方式二：使用 build_with_spec.bat

使用预定义的 `build.spec` 文件进行打包：

```batch
build_with_spec.bat
```

**优势：**
- 使用 `build.spec` 文件，配置更清晰
- 可以手动编辑 `build.spec` 自定义打包选项

### 方式三：使用 build_quick.bat（快速测试）

简化版打包脚本，用于快速测试：

```batch
build_quick.bat
```

**注意：**
- 不清理旧文件
- 不复制额外的 CSV/JSON 文件
- 仅用于开发测试

## 打包后的文件结构

```
dist/
├── APP_Team_Portal.exe    # 主程序（单文件）
├── templates/              # HTML 模板
├── static/                 # 静态资源（CSS/JS/图片）
├── *.ps1                   # PowerShell 脚本
├── *.csv                   # 数据文件
└── *.json                  # 配置文件
```

## 重要文件

打包时会自动包含以下文件：

- **模板文件**: `templates/` 目录下的所有 HTML 文件
- **静态资源**: `static/` 目录下的所有文件（CSS、JS、字体等）
- **PowerShell 脚本**: 
  - `get_ad_user_api.ps1`
  - `get_ad_user_web.ps1`
  - `fix-log-user.ps1`
- **配置文件**: 
  - `code_snippets.json`
  - `*.csv`（数据文件）
  - `*.json`（配置文件）

## 打包选项说明

### PyInstaller 参数

- `--onefile`: 打包为单个可执行文件
- `--console`: 显示控制台窗口（便于调试）
- `--name`: 指定可执行文件名
- `--add-data`: 添加数据文件/目录
- `--hidden-import`: 指定隐藏导入的模块

### 隐藏导入模块

以下模块会自动包含在打包文件中：

- `pandas` - 数据处理
- `flask` - Web 框架
- `jinja2` - 模板引擎
- `ldap3` - AD 认证
- `chardet` - 编码检测
- `openpyxl` / `xlrd` - Excel 文件处理
- `dns.resolver` - DNS 查询（可选）
- `data_manager` - 数据管理模块
- `log_config` - 日志配置
- `ad_query` - AD 查询模块

## 常见问题

### 1. 打包文件过大

PyInstaller 打包的单个文件通常较大（100MB+），这是正常的，因为包含了 Python 解释器和所有依赖。

**优化建议：**
- 使用 `--exclude-module` 排除不需要的模块
- 使用 `--clean` 清理缓存
- 考虑使用 `--onedir` 模式（多文件，但体积稍小）

### 2. 运行时缺少文件

如果运行时提示缺少文件，检查：
- `templates/` 和 `static/` 是否已正确复制
- `.ps1` 脚本是否在 dist 目录
- 数据文件（CSV/JSON）是否已复制

### 3. 权限问题

如果遇到权限错误：
- 以管理员身份运行打包脚本
- 检查防火墙/杀毒软件设置

### 4. 依赖问题

如果运行时提示缺少模块：
- 在 `build.bat` 的 `--hidden-import` 中添加模块名
- 检查 `requirements.txt` 是否包含所有依赖

## 手动打包（命令行）

如果需要手动控制打包过程：

```batch
pyinstaller --onefile --console ^
    --name="APP_Team_Portal" ^
    --add-data="templates;templates" ^
    --add-data="static;static" ^
    --add-data="*.ps1;." ^
    --add-data="code_snippets.json;." ^
    --hidden-import=pandas ^
    --hidden-import=flask ^
    app.py
```

## 验证打包结果

打包完成后，验证步骤：

1. **检查文件存在**：确认 `dist\APP_Team_Portal.exe` 存在
2. **检查文件大小**：通常应在 100-200MB 之间
3. **运行测试**：在测试环境运行，确认所有功能正常
4. **检查日志**：运行后检查 `logs/` 目录是否正常生成日志

## 部署

打包完成后，将 `dist` 目录中的文件部署到目标服务器：

1. 复制整个 `dist` 目录到服务器
2. 确保服务器有运行权限
3. 首次运行会自动创建必要的目录和文件（如 `logs/`）

## 注意事项

- ⚠️ 打包时确保当前目录包含所有必要文件
- ⚠️ 首次打包可能需要较长时间（5-10分钟）
- ⚠️ 打包后的文件路径可能不同，代码中已使用 `BASE_DIR` 处理
- ⚠️ 建议在干净的环境中测试打包后的程序
