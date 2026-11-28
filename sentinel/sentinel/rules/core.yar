// Core rules. confidence = high only for rules that should never fire on benign files.

rule EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test file (harmless)"
        family = "test"
        group = "test:eicar"
        confidence = "high"
    strings:
        $e = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $e at 0
}

rule Infostealer_Browser_And_Exfil
{
    meta:
        description = "Contains references to browser credential stores, DPAPI decryption and a webhook/bot upload address (static indicators, not observed behaviour)"
        family = "infostealer"
        group = "infostealer"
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
        description = "Contains references to several crypto-wallet locations"
        family = "infostealer"
        group = "infostealer"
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
        description = "Contains two or more different commands that delete backups / disable recovery"
        family = "ransomware"
        confidence = "medium"
        group = "ransomware:recovery-tamper"
    strings:
        // One string per distinct operation, so a single command can't satisfy "2 of them" (issue #14).
        $vss = /vssadmin(\.exe)?\s+delete\s+shadows/ ascii wide nocase
        $wmic = /wmic(\.exe)?\s+shadowcopy\s+delete/ ascii wide nocase
        $wba = /wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)/ ascii wide nocase
        $bcd = /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/ ascii wide nocase
        $ps = /Win32_ShadowCopy[^\r\n]{0,80}(Delete\(|Remove-(Wmi|Cim)(Instance|Object))/ ascii wide nocase
    condition:
        filesize < 100MB and 2 of them and (uint16(0) == 0x5A4D or $ps)
}

rule Process_Hollowing_Imports
{
    meta:
        description = "Contains the API names used for process hollowing/injection (also used by debuggers and anti-cheat)"
        family = "injector"
        group = "injector:hollowing"
        confidence = "low"
    strings:
        $a = "NtUnmapViewOfSection" ascii
        $b = "WriteProcessMemory" ascii
        $c = "SetThreadContext" ascii
        $d = "ResumeThread" ascii
    condition:
        filesize < 100MB and uint16(0) == 0x5A4D and all of them
}
