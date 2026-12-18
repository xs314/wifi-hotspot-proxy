# Transaction sequencing is separated from Windows calls so failure recovery can be tested without cycling hardware.
function Invoke-WifiChange {
    param([scriptblock]$Validate,[scriptblock]$ReadState,[scriptblock]$PauseCapture,[scriptblock]$TurnOff,[scriptblock]$Configure,[scriptblock]$TurnOn,[scriptblock]$ResumeCapture)
    $null=& $Validate
    $before=& $ReadState
    $paused=$false;$turnedOff=$false;$applied=$false;$restored=$false;$resumeAttempted=$false
    try{
        if($before.Capture){$null=& $PauseCapture $before.Capture;$paused=$true}
        if($before.HotspotOn){$turnedOff=$true;$null=& $TurnOff}
        $null=& $Configure;$applied=$true
        if($before.HotspotOn){$null=& $TurnOn;$turnedOff=$false;$restored=$true}
        if($paused -and $restored){$resumeAttempted=$true;$null=& $ResumeCapture $before.Capture}
        [pscustomobject]@{Configured=$true;HotspotWasOn=[bool]$before.HotspotOn;HotspotRestored=$restored;CaptureResumeRequested=($paused -and $restored)}
    }catch{
        $failure=$_.Exception.Message
        if($turnedOff){try{$null=& $TurnOn;$restored=$true}catch{$restored=$false}}
        if($paused -and $restored -and -not $resumeAttempted){try{$null=& $ResumeCapture $before.Capture}catch{}}
        throw ('Wi-Fi update failed. ConfigurationApplied='+$applied+'; HotspotRestored='+$restored+'. '+$failure)
    }
}
