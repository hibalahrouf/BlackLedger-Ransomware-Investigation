# Rejoue les etapes dans cette console et capture la fenetre (PrintWindow : uniquement cette fenetre, pas le bureau).
$Base='D:\BlackLedger\Analysis\Memory\KeyRecovery'; Set-Location 'D:\BlackLedger'
Add-Type -AssemblyName System.Drawing
Add-Type @'
using System;using System.Runtime.InteropServices;
public class W{[StructLayout(LayoutKind.Sequential)]public struct R{public int L,T,Rt,B;}
[DllImport("kernel32.dll")]public static extern IntPtr GetConsoleWindow();
[DllImport("user32.dll")]public static extern bool GetWindowRect(IntPtr h,out R r);
[DllImport("user32.dll")]public static extern bool PrintWindow(IntPtr h,IntPtr d,uint f);
[DllImport("user32.dll")]public static extern bool SetProcessDPIAware();}
'@
[void][W]::SetProcessDPIAware()
$Host.UI.RawUI.WindowTitle='BLACK LEDGER - Recherche de cle en memoire'
cmd /c 'mode con: cols=150 lines=46'
function Save-Shot($n){ $u=(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'); Write-Host "`n[CAPTURE $n]  $u UTC   machine=$env:COMPUTERNAME" -ForegroundColor Yellow
 Start-Sleep -Milliseconds 700; $r=New-Object W+R; $h=[W]::GetConsoleWindow(); [void][W]::GetWindowRect($h,[ref]$r)
 $bmp=New-Object Drawing.Bitmap ($r.Rt-$r.L),($r.B-$r.T); $g=[Drawing.Graphics]::FromImage($bmp); $d=$g.GetHdc(); [void][W]::PrintWindow($h,$d,2); $g.ReleaseHdc($d); $bmp.Save("$Base\captures\$n.png"); $g.Dispose(); $bmp.Dispose() }
function Start-Step($t,$c){ Clear-Host; Write-Host "=== $t ===" -ForegroundColor Cyan; Write-Host "PS> $c`n" -ForegroundColor Green; Invoke-Expression $c }
$s='Analysis\Memory\KeyRecovery'
Start-Step 'ETAPE 1 - Processus a.exe relies au malware' "python -I -B $s\scripts\01_processus.py $s\logs\pslist.txt"; Save-Shot '01_processus'
Start-Step 'ETAPE 2 - Extraction memoire (journal de la passe executee)' "Get-Content $s\logs\02_extraction.txt"; Save-Shot '02_extraction'
Start-Step 'ETAPE 3 - Chaines relevees sans filtre (journal de la passe executee)' "Get-Content $s\logs\03_chaines.txt"; Save-Shot '03_chaines'
Start-Step 'ETAPE 4 - Test de toutes les candidates (execution en direct)' "python -I -B $s\scripts\04_test_cles.py"; Save-Shot '04_test_cles'
Start-Step 'ETAPE 5 - Validation sur les 30 fichiers (execution en direct)' "python -I -B $s\scripts\06_validation_30.py"; Save-Shot '05_validation_30'
Start-Step 'ETAPE 6 - Localisation par PID (execution en direct)' "python -I -B $s\scripts\05_localisation.py"; Save-Shot '06_localisation'
Start-Step 'CONTROLE - Memoire avant / apres incident (execution en direct)' "python -I -B $s\scripts\07_controle.py"; Save-Shot '07_controle_avant_apres'
Start-Step 'INTEGRITE - Image memoire apres analyse (execution en direct)' "Get-Content Analysis\Memory\RAM_SHA256.csv; (Get-FileHash Analysis\Memory\WS07_RAM_01.mem).Hash"; Save-Shot '08_integrite'
'ok' | Out-File "$Base\captures\.fini"
