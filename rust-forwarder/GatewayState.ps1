# Convert capture evidence into a UI state; proxy settings alone are never proof of capture.
function Get-GatewayUiState {
    param($Report,[bool]$ReceiptExists,[DateTime]$ObservedAt,[DateTime]$Now=(Get-Date),[string]$Pending,[DateTime]$PendingSince=[DateTime]::MinValue,[Nullable[int]]$LauncherExitCode,[string]$LauncherError)
    $fresh=$Report -and ($Now-$ObservedAt).TotalSeconds -le 4 -and ($Now-$ObservedAt).TotalSeconds -ge -2
    $latestOperation=$ObservedAt -ge $PendingSince
    if($Pending -eq 'stop'){
        if(-not $ReceiptExists){return [pscustomobject]@{State='stopped';Failure='';ClearPending=$true}}
        if(($Now-$PendingSince).TotalSeconds -ge 30){return [pscustomobject]@{State='unknown';Failure='停止清理尚未完成。保留会话记录，请查看日志后重试停止。';ClearPending=$true}}
        return [pscustomobject]@{State='stopping';Failure='';ClearPending=$false}
    }
    if($fresh -and $ReceiptExists -and $Report.running -and ($Pending -ne 'start' -or $latestOperation)){return [pscustomobject]@{State='running';Failure='';ClearPending=$true}}
    if($Pending -eq 'start'){
        if($null -ne $LauncherExitCode -and $LauncherExitCode -ne 0){
            $detail=if($LauncherError){$LauncherError}else{'启动程序返回错误，可能未确认管理员权限或上游不可用。'}
            return [pscustomobject]@{State='failed';Failure=$detail;ClearPending=$true}
        }
        if($Report -and -not $Report.running -and $Report.error -and $latestOperation){return [pscustomobject]@{State='failed';Failure=[string]$Report.error;ClearPending=$true}}
        if($null -ne $LauncherExitCode -and -not $ReceiptExists){return [pscustomobject]@{State='failed';Failure='启动程序已退出，但手机接管没有运行。请检查事件日志。';ClearPending=$true}}
        if(($Now-$PendingSince).TotalSeconds -ge 60){return [pscustomobject]@{State='failed';Failure='启动尚未确认。请检查管理员提示、上游地址和诊断结果。';ClearPending=$true}}
        return [pscustomobject]@{State='starting';Failure='';ClearPending=$false}
    }
    if($ReceiptExists){return [pscustomobject]@{State='unknown';Failure='接管会话存在，但后台状态未更新。请先停止并检查日志。';ClearPending=$false}}
    return [pscustomobject]@{State='stopped';Failure='';ClearPending=$false}
}
