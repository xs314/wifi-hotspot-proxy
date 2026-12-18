function Measure-HotspotTraffic($Previous,$Current){
    if(-not $Current){return '热点流量：暂不可读取'}
    $total='累计上传 '+[Math]::Round([double]$Current.ReceivedBytes/1MB,2)+' MiB / 下载 '+[Math]::Round([double]$Current.SentBytes/1MB,2)+' MiB'
    if(-not $Previous -or $Previous.InterfaceGuid -ne $Current.InterfaceGuid){return '热点网卡：'+$total+'（等待速率采样）'}
    $seconds=([DateTimeOffset]::Parse($Current.SampledAt)-[DateTimeOffset]::Parse($Previous.SampledAt)).TotalSeconds
    if($seconds -le 0 -or $Current.ReceivedBytes -lt $Previous.ReceivedBytes -or $Current.SentBytes -lt $Previous.SentBytes){return '热点网卡：'+$total+'（计数器重置）'}
    $up=[Math]::Round((([double]$Current.ReceivedBytes-[double]$Previous.ReceivedBytes)/$seconds/1024),1)
    $down=[Math]::Round((([double]$Current.SentBytes-[double]$Previous.SentBytes)/$seconds/1024),1)
    return '热点 ↑ '+$up+' KiB/s  ↓ '+$down+' KiB/s · '+$total
}
