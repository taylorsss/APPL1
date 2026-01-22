# ==== 导入 Active Directory 模块 ====
Import-Module ActiveDirectory

# ==== 设置域控制器列表(添加所有DC用于比对查询最新的LastLogon) ====
$DomainControllers = @("csj-ap-dca62", "csj-ap-dca61", "csj-ap-dca60")

# ==== 输入员工工号，循环查询信息 ====
while ($true) {
    # 输入用户ID
    $employeeNumber = Read-Host "请输入员工编号(User ID)，输入 exit 或 0 退出"
    if ($employeeNumber -in @('exit','0')) { break }

    try {
        # 获取用户信息
        $user = Get-ADUser -Identity $employeeNumber -Properties DisplayName, userPrincipalName, Manager, LockedOut, Enabled, pwdLastSet, lastLogon, accountExpires, extensionAttribute3, extensionAttribute4, extensionAttribute10, info -ErrorAction Stop
    } catch {
        Write-Warning "未找到员工编号为 $employeeNumber 的用户：$($_.Exception.Message)"
        continue
    }

    # ==== 获取 Manager工号及姓名 ====
    if ($user.Manager) {
        try {
            $manager = Get-ADUser -Identity $user.Manager -Properties DisplayName, SamAccountName -ErrorAction Stop
            $managerName = $manager.DisplayName
            $managerID   = $manager.SamAccountName
        } catch {
            $managerName = "Manager not found"
            $managerID   = "Unknown"
        }
    } else {
        $managerName = "Not assigned"
        $managerID   = "N/A"
    }

    # ==== 密码修改时间与天数 ====
    if ($user.pwdLastSet -ne 0) {
        $LastPwdChange = [datetime]::FromFileTime($user.pwdLastSet)
        $DaysSincePwdChange = (New-TimeSpan -Start $LastPwdChange -End (Get-Date)).Days
        $LastPwdChangeFormatted = $LastPwdChange.ToString("yyyy-MM-dd HH:mm:ss")
    } else {
        $LastPwdChangeFormatted = "Never Changed"
        $DaysSincePwdChange = "N/A"
    }

    # 密码是否过期（>185天）
    if ($DaysSincePwdChange -ne "N/A" -and $DaysSincePwdChange -gt 185) {
        $PasswordExpired = "Yes"
    } else {
        $PasswordExpired = "No"
    }

    # ==== 账号过期时间转换 ====
    if ($user.accountExpires -and $user.accountExpires -ne 9223372036854775807) {
        $AccountExpiresFormatted = [datetime]::FromFileTime($user.accountExpires).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
    } else {
        $AccountExpiresFormatted = "Never"
    }

    # ==== 获取 LastLogon(取各DC中最新时间) ====
    $LatestLastLogon = $null
    foreach ($DC in $DomainControllers) {
        try {
            $UserInfo = Get-ADUser -Identity $employeeNumber -Server $DC -Properties lastLogon -ErrorAction Stop
            if ($UserInfo.lastLogon -ne 0) {
                $LogonTime = [datetime]::FromFileTime($UserInfo.lastLogon)
                if ($LatestLastLogon -eq $null -or $LogonTime -gt $LatestLastLogon) {
                    $LatestLastLogon = $LogonTime
                }
            }
        } catch {
            Write-Warning "无法从 $DC 获取 lastLogon：$($_.Exception.Message)"
            continue
        }
    }

    if ($LatestLastLogon) {
        $LastLogonFormatted = $LatestLastLogon.ToString("yyyy-MM-dd HH:mm:ss")
    } else {
        $LastLogonFormatted = "Never Logged In"
    }

    # ==== 账号激活状态 ====
    $EnabledStatus = if ($user.Enabled) { "Enabled" } else { "Disabled" }

    # ==== 锁定状态 ====
    $LockedState = if ($user.LockedOut) { "Locked" } else { "Unlocked" }

    # ==== 输出结果 ====
    Write-Host "`n=============================="
    Write-Host ("{0,-30}: {1}" -f "User ID", $employeeNumber)
    Write-Host ("{0,-30}: {1}" -f "Name", $user.DisplayName)
    Write-Host ("{0,-30}: {1}" -f "UPN", $user.userPrincipalName)
    Write-Host ("{0,-30}: {1}" -f "M365 License", $user.extensionAttribute3)
    Write-Host ("{0,-30}: {1}" -f "DL or IDL", $user.extensionAttribute4)
    Write-Host ("{0,-30}: {1}" -f "DLP Policy", $user.extensionAttribute10)
    Write-Host ("{0,-30}: {1}" -f "Locked State", $LockedState)
    Write-Host ("{0,-30}: {1}" -f "Enabled Status", $EnabledStatus)
    Write-Host ("{0,-30}: {1}" -f "Manager ID", $managerID)
    Write-Host ("{0,-30}: {1}" -f "Manager Name", $managerName)
    Write-Host ("{0,-30}: {1}" -f "Last Password Change", $LastPwdChangeFormatted)
    if ($DaysSincePwdChange -ne "N/A") {
        Write-Host ("{0,-30}: {1}" -f "Day Since Password Change", "$DaysSincePwdChange days")
    } else {
        Write-Host ("{0,-30}: {1}" -f "Day Since Password Change", "N/A")
    }
    Write-Host ("{0,-30}: {1}" -f "Password Expired (>185 days)", $PasswordExpired)
    Write-Host ("{0,-30}: {1}" -f "Account Expire Time", $AccountExpiresFormatted)
    Write-Host ("{0,-30}: {1}" -f "Last Logon", $LastLogonFormatted)
    Write-Host ("{0,-30}: {1}" -f "Cost Center", $user.info)
    Write-Host "==============================`n"
}
