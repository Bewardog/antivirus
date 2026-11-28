// Modern info-stealer indicators (v0.4).
// Every rule combines several indicators. Legitimate Chromium/Electron binaries contain
// "remote-debugging-port", "Local State", "User Data" and "headless", and Chrome itself writes
// "app_bound_encrypted_key", so none of those can be a detection on its own.
// Size caps keep browsers/Electron apps (100+ MB) out and keep scans fast.

rule Stealer_AppBound_Encryption_Bypass
{
    meta:
        description = "Contains Chrome App-Bound Encryption bypass indicators (v20 key / elevation service / remote debugging) for several browsers"
        family = "infostealer"
        group = "infostealer"
        confidence = "medium"
    strings:
        $k1 = "app_bound_encrypted_key" ascii wide
        $k2 = "GoogleChromeElevationService" ascii wide
        $k3 = "IElevator" ascii wide
        $k4 = "v20_master_key" ascii wide nocase
        $d1 = "--remote-debugging-port" ascii wide
        $d2 = "Network.getAllCookies" ascii wide
        $d3 = "Storage.getCookies" ascii wide
        $p1 = "Google\\Chrome\\User Data" ascii wide nocase
        $p2 = "Microsoft\\Edge\\User Data" ascii wide nocase
        $p3 = "BraveSoftware\\Brave-Browser\\User Data" ascii wide nocase
        $p4 = "Opera Software\\Opera" ascii wide nocase
        $p5 = "Yandex\\YandexBrowser\\User Data" ascii wide nocase
        $p6 = "Vivaldi\\User Data" ascii wide nocase
    condition:
        filesize < 50MB and
        1 of ($k*) and 1 of ($d*) and 3 of ($p*)
}

rule Stealer_Multi_Browser_Credential_Sweep
{
    meta:
        description = "Contains references to credential stores of 4+ different browsers (browser-migration tools can too)"
        family = "infostealer"
        group = "infostealer"
        confidence = "low"
    strings:
        $p1 = "Google\\Chrome\\User Data" ascii wide nocase
        $p2 = "Microsoft\\Edge\\User Data" ascii wide nocase
        $p3 = "BraveSoftware\\Brave-Browser\\User Data" ascii wide nocase
        $p4 = "Opera Software\\Opera" ascii wide nocase
        $p5 = "Yandex\\YandexBrowser\\User Data" ascii wide nocase
        $p6 = "Vivaldi\\User Data" ascii wide nocase
        $p7 = "Mozilla\\Firefox\\Profiles" ascii wide nocase
        $c1 = "Login Data" ascii wide
        $c2 = "logins.json" ascii wide
        $c3 = "Network\\Cookies" ascii wide
    condition:
        filesize < 30MB and 4 of ($p*) and 1 of ($c*)
}

rule Stealer_Session_Token_Targets
{
    meta:
        description = "Contains references to Discord/Telegram/Steam session data together with browser credential stores"
        family = "infostealer"
        group = "infostealer"
        confidence = "low"
    strings:
        $t1 = "discord\\Local Storage\\leveldb" ascii wide nocase
        $t2 = "Telegram Desktop\\tdata" ascii wide nocase
        $t3 = "Steam\\config\\loginusers.vdf" ascii wide nocase
        $b1 = "Login Data" ascii wide
        $b2 = "Local State" ascii wide
    condition:
        filesize < 30MB and 2 of ($t*) and all of ($b*)
}
