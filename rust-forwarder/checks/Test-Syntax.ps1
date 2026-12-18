$ErrorActionPreference='Stop'
$source=Split-Path -Parent $PSScriptRoot
$root=Split-Path -Parent $source
$files=@(Get-ChildItem -LiteralPath @($source,$PSScriptRoot,$root,(Join-Path $root 'transparent')) -Filter '*.ps1' -File)
foreach($file in $files){$tokens=$null;$errors=$null;[Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)|Out-Null;if($errors){throw ($file.Name+': '+$errors[0].Message)}}
[pscustomobject]@{Scripts=$files.Count;Syntax='passed';NetworkChanged=$false}|ConvertTo-Json
