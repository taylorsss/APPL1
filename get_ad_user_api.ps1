# ==== 用于 Web API 调用的 AD 用户查询脚本 ====
# 接受 EmployeeID 参数，返回 JSON 格式结果

param(
    [Parameter(Mandatory=$true)]
    [string]$EmployeeID
)

# ==== 导入 Active Directory 模块 ====
try {
    Import-Module ActiveDirectory -ErrorAction Stop
} catch {
    Write-Output (@{ error = "Failed to import ActiveDirectory module: $($_.Exception.Message)" } | ConvertTo-Json -Compress)
    exit 1
}

# ==== 设置域控制器列表 ====
$DomainControllers = @("csj-ap-dca62", "csj-ap-dca61", "csj-ap-dca60")

try {
    # ==== 获取用户基本信息 ====
    $user = Get-ADUser -Identity $EmployeeID -Properties DisplayName, Mail, userPrincipalName, Manager, LockedOut, Enabled, pwdLastSet, lastLogon, accountExpires, extensionAttribute3, extensionAttribute4, extensionAttribute10, info -ErrorAction Stop
} catch {
    Write-Output (@{ error = "User not found: $($_.Exception.Message)" } | ConvertTo-Json -Compress)
    exit 1
}

# ==== 获取 Manager 信息 ====
$managerInfo = if ($user.Manager) {
    try {
        $m = Get-ADUser -Identity $user.Manager -Properties DisplayName, SamAccountName -ErrorAction Stop
        @{ID = $m.SamAccountName; Name = $m.DisplayName}
    } catch {
        @{ID = "Unknown"; Name = "Manager not found"}
    }
} else {
    @{ID = "N/A"; Name = "Not assigned"}
}

# ==== 密码信息 ====
if ($user.pwdLastSet -ne 0) {
    $pwdDate = [datetime]::FromFileTime($user.pwdLastSet)
    $days = (New-TimeSpan -Start $pwdDate -End (Get-Date)).Days
    $pwdExpired = if ($days -gt 185) {"Yes"} else {"No"}
    $pwdLastSet = $pwdDate.ToString("yyyy-MM-dd HH:mm:ss")
} else {
    $pwdLastSet = "Never Changed"
    $days = "N/A"
    $pwdExpired = "No"
}

# ==== 获取 LastLogon（从多个域控制器查询，取最新） ====
$lastLogon = $null
foreach ($dc in $DomainControllers) {
    try {
        $info = Get-ADUser -Identity $EmployeeID -Server $dc -Properties lastLogon -ErrorAction Stop
        if ($info.lastLogon -ne 0) {
            $time = [datetime]::FromFileTime($info.lastLogon)
            if ($lastLogon -eq $null -or $time -gt $lastLogon) {
                $lastLogon = $time
            }
        }
    } catch {
        # 静默失败，继续尝试下一个 DC
        continue
    }
}
$lastLogonStr = if ($lastLogon) { $lastLogon.ToString("yyyy-MM-dd HH:mm:ss") } else { "Never Logged In" }

# ==== 账号过期时间 ====
$accountExpireTime = if ($user.accountExpires -and $user.accountExpires -ne 9223372036854775807) {
    [datetime]::FromFileTime($user.accountExpires).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
} else {
    "Never"
}

# ==== 构建结果对象 ====
$result = @{
    UserID = $EmployeeID
    Name = $user.DisplayName
    Mail = if ($user.Mail) { $user.Mail } else { "" }
    UPN = if ($user.userPrincipalName) { $user.userPrincipalName } else { "" }
    M365License = if ($user.extensionAttribute3) { $user.extensionAttribute3 } else { "" }
    DLorIDL = if ($user.extensionAttribute4) { $user.extensionAttribute4 } else { "" }
    DLPPolicy = if ($user.extensionAttribute10) { $user.extensionAttribute10 } else { "" }
    LockedState = if ($user.LockedOut) { "Locked" } else { "Unlocked" }
    EnabledStatus = if ($user.Enabled) { "Enabled" } else { "Disabled" }
    ManagerID = $managerInfo.ID
    ManagerName = $managerInfo.Name
    LastPwdChange = $pwdLastSet
    DaysSincePwdChange = $days
    PasswordExpired = $pwdExpired
    AccountExpireTime = $accountExpireTime
    LastLogon = $lastLogonStr
    CostCenter = if ($user.info) { $user.info } else { "" }
}

# ==== 输出 JSON（使用 -Compress 确保单行输出，避免换行问题） ====
Write-Output ($result | ConvertTo-Json -Compress -Depth 10)

