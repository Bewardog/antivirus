// Script droppers and loaders (v0.4): PowerShell, JScript/VBScript (Windows Script Host),
// batch files and shortcut (.lnk) files. These don't start with "MZ", so the PE rules never
// saw them before.
// Tested for false positives against ~600 legitimate PowerShell/batch scripts (Scoop, dotnet-install,
// Chocolatey, PowerShellGet, vcpkg) and ~7,000 legitimate npm JavaScript files.
// Legit installers DO use "iwr | iex", so download+execute alone is never enough.

rule PS_Download_Execute_Hidden
{
    meta:
        description = "Contains PowerShell that downloads and runs code while hiding or obfuscating it"
        family = "dropper"
        group = "dropper:powershell"
        confidence = "medium"
    strings:
        $x1 = /\b(iex|Invoke-Expression)\b/ nocase ascii wide
        $dl1 = "DownloadString" nocase ascii wide
        $dl2 = "DownloadData" nocase ascii wide
        $dl3 = /\b(Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b/ nocase ascii wide
        $dl4 = "Net.WebClient" nocase ascii wide
        $h1 = /-w(indowstyle)?\s+h(idden)?\b/ nocase ascii wide
        $h2 = /-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{40,}/ nocase ascii wide
        $h3 = /FromBase64String\s*\(\s*['"][A-Za-z0-9+\/=]{200,}/ nocase ascii wide
        $h4 = /\[char\]\s*\d+\s*\+\s*\[char\]\s*\d+\s*\+\s*\[char\]/ nocase ascii wide
    condition:
        filesize < 5MB and uint16(0) != 0x5A4D and
        $x1 and 1 of ($dl*) and 1 of ($h*)
}

rule PS_AMSI_Or_Defender_Tamper
{
    meta:
        description = "Contains PowerShell that would disable AMSI or Microsoft Defender protections"
        family = "defense-evasion"
        group = "defense-evasion:amsi-defender"
        confidence = "medium"
    strings:
        $a1 = "AmsiUtils" nocase ascii wide
        $a2 = "amsiInitFailed" nocase ascii wide
        $a3 = "AmsiScanBuffer" nocase ascii wide
        $d1 = /Set-MpPreference\s+[^\r\n]{0,80}-Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning)\s+\$?true/ nocase ascii wide
        $d2 = /Add-MpPreference\s+[^\r\n]{0,40}-ExclusionPath\s+[^\r\n]{0,40}(\$env:|C:\\Users|AppData|Temp)/ nocase ascii wide
    condition:
        filesize < 5MB and uint16(0) != 0x5A4D and
        (($a1 and $a2) or ($a1 and $a3) or 1 of ($d*))
}

rule WSH_Downloader
{
    meta:
        description = "Contains JScript/VBScript that would download a file and run it via Windows Script Host"
        family = "dropper"
        group = "dropper:wsh"
        confidence = "medium"
    strings:
        $s1 = "WScript.Shell" nocase ascii wide
        $s2 = "Shell.Application" nocase ascii wide
        $n1 = "MSXML2.XMLHTTP" nocase ascii wide
        $n2 = "MSXML2.ServerXMLHTTP" nocase ascii wide
        $n3 = "WinHttp.WinHttpRequest" nocase ascii wide
        $w1 = "ADODB.Stream" nocase ascii wide
        $w2 = "SaveToFile" nocase ascii wide
        $r1 = /\.(Run|ShellExecute|Exec)\s*\(/ nocase ascii wide
    condition:
        filesize < 2MB and uint16(0) != 0x5A4D and
        1 of ($s*) and 1 of ($n*) and 1 of ($w*) and $r1
}

rule Batch_LOLBin_Download_Execute
{
    meta:
        description = "Contains commands that use built-in Windows tools to fetch and run a payload"
        family = "dropper"
        group = "dropper:lolbin"
        confidence = "low"
    strings:
        $d1 = /certutil(\.exe)?\s+(-|\/)urlcache\s+(-|\/)split\s+(-|\/)f/ nocase ascii wide
        $d2 = /bitsadmin(\.exe)?\s+\/transfer/ nocase ascii wide
        $d3 = /curl(\.exe)?\s+[^\r\n]{0,60}https?:\/\/[^\r\n]{0,200}\s+-o\s+[^\r\n]{0,40}%(temp|appdata|public)%/ nocase ascii wide
        $e1 = /start\s+(""\s+)?(\/b\s+|\/min\s+)?"?%(temp|appdata|public)%/ nocase ascii wide
        $e2 = /mshta(\.exe)?\s+(https?:|vbscript:|javascript:)/ nocase ascii wide
        $e3 = /rundll32(\.exe)?\s+[^\r\n]{0,40}%(temp|appdata|public)%/ nocase ascii wide
    condition:
        filesize < 2MB and uint16(0) != 0x5A4D and 1 of ($d*) and 1 of ($e*)
}

rule LNK_Launches_Script_From_Web
{
    meta:
        description = "Shortcut file whose command line starts PowerShell/mshta/cmd with a web address"
        family = "dropper"
        group = "dropper:lnk"
        confidence = "medium"
    strings:
        $p1 = "powershell" nocase ascii wide
        $p2 = "mshta" nocase ascii wide
        $p3 = "cmd.exe" nocase ascii wide
        $u = /https?:\/\/[a-z0-9.\-]{3,}/ nocase ascii wide
    condition:
        filesize < 1MB and uint32(0) == 0x0000004C and uint32(4) == 0x00021401 and
        1 of ($p*) and $u
}
