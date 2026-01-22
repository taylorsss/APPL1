# fix-log-user.ps1  —— 无需管理员
$ErrorActionPreference = "Stop"

Write-Host "=== 无管理员权限版 ===" -ForegroundColor Yellow

# 1. 备份
Write-Host "正在备份 app.py -> app.py.bak" -ForegroundColor Green
Copy-Item -Path "app.py" -Destination "app.py.bak" -Force

# 2. 替换表
$replacements = @{
    'get_servers'                   = 'get_servers_with_log'
    'create_server'                 = 'create_server_with_log'
    'update_server'                 = 'update_server_with_log'
    'delete_server'                 = 'delete_server_with_log'
    'export_servers'                = 'export_servers_with_log'
    'import_servers'                = 'import_servers_with_log'
    'get_db_sessions'               = 'get_db_sessions_with_log'
    'create_db_session'             = 'create_db_session_with_log'
    'update_db_session'             = 'update_db_session_with_log'
    'delete_db_session'             = 'delete_db_session_with_log'
    'clear_all_db_sessions'         = 'clear_all_db_sessions_with_log'
    'import_db_sessions'            = 'import_db_sessions_with_log'
    'get_machines'                  = 'get_machines_with_log'
    'add_machine'                   = 'add_machine_with_log'
    'update_machine'                = 'update_machine_with_log'
    'delete_machine'                = 'delete_machine_with_log'
    'update_user_permissions'       = 'update_user_permissions_with_log'
    'add_user'                      = 'add_user_with_log'
    'create_test_user'              = 'create_test_user_with_log'
    'logout'                        = 'logout_with_log'
}

# 3. 逐条替换（整词）
$content = Get-Content "app.py" -Raw
foreach ($kv in $replacements.GetEnumerator()) {
    # \b 保证整词匹配
    $content = $content -replace "\b$($kv.Key)\b", $kv.Value
}
Set-Content -Path "app.py" -Value $content -NoNewline -Encoding UTF8

Write-Host "替换完成！请手动重启 Flask：" -ForegroundColor Green
Write-Host "  1. 回到刚才的终端" -ForegroundColor White
Write-Host "  2. Ctrl-C 停止服务" -ForegroundColor White
Write-Host "  3. 再运行：python app.py" -ForegroundColor White
Write-Host "  4. 操作页面后查看日志：logs\$(Get-Date -Format 'yyyy-MM-dd').log" -ForegroundColor White