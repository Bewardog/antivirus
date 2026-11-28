// Core rules. confidence = high only for rules that should never fire on benign files.

rule EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test file"
        family = "test"
        confidence = "high"
    strings:
        $e = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $e at 0
}

rule Infostealer_Browser_And_Exfil
{
    meta:
        description = "Reads browser credential stores, decrypts with DPAPI, and has a webhook/bot exfil channel"
        family = "infostealer"
        confidence = "medium"
    strings:
        $b1 = "Login Data" ascii wide
        $b2 = "Local State" ascii wide
        $b3 = "logins.json" ascii wide
        $b4 = "key4.db" ascii wide
        $d1 = "CryptUnprotectData" ascii
        $x1 = "api.telegram.org/bot" ascii wide nocase
        $x2 = /discord(app)?\.com\/api\/webhooks/ ascii wide nocase
    condition:
        filesize < 100MB and uint16(0) == 0x5A4D and 2 of ($b*) and $d1 and 1 of ($x*)
}

rule Infostealer_Wallet_Sweep
{
    meta:
        description = "Enumerates several crypto wallet locations"
        family = "infostealer"
        confidence = "low"
    strings:
        $w1 = "wallet.dat" ascii wide nocase
        $w2 = "Exodus" ascii wide
        $w3 = "Electrum" ascii wide
        $w4 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide   // MetaMask extension ID
        $w5 = "Atomic\\Local Storage" ascii wide
    condition:
        filesize < 100MB and uint16(0) == 0x5A4D and 3 of them
}

rule Ransomware_Shadow_Copy_Wipe
{
    meta:
        description = "Deletes volume shadow copies and disables recovery"
        family = "ransomware"
        confidence = "medium"
    strings:
        $v1 = /vssadmin(\.exe)?\s+delete\s+shadows/ ascii wide nocase
        $v2 = /wmic(\.exe)?\s+shadowcopy\s+delete/ ascii wide nocase
        $r1 = /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/ ascii wide nocase
        $v3 = /wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)/ ascii wide nocase
        $v4 = /Win32_ShadowCopy[^\r\n]{0,80}(Delete|Remove-(Wmi|Cim)Instance)/ ascii wide nocase
        $v5 = /(Get-WmiObject|Get-CimInstance)\s+Win32_ShadowCopy[^\r\n]{0,40}\|\s*Remove-(Wmi|Cim)/ ascii wide nocase
    condition:
        filesize < 100MB and 2 of them and (uint16(0) == 0x5A4D or $v4 or $v5)
}

rule Process_Hollowing_Imports
{
    meta:
        description = "Import combination used for process hollowing/injection (also used by some debuggers)"
        family = "injector"
        confidence = "low"
    strings:
        $a = "NtUnmapViewOfSection" ascii
        $b = "WriteProcessMemory" ascii
        $c = "SetThreadContext" ascii
        $d = "ResumeThread" ascii
    condition:
        filesize < 100MB and uint16(0) == 0x5A4D and all of them
}
