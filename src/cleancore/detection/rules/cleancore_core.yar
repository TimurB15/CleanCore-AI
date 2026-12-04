/*
    CleanCore AI - built-in YARA-X rules
    Copyright (c) CleanCore AI contributors. Licensed under the MIT License.

    These rules are ORIGINAL work written for CleanCore; no third-party rule sets are included.

    Metadata contract (read by cleancore.detection.yara_engine):
      severity   : info | low | medium | high | critical
      kind       : detection (evidence of malicious content) | indicator (suspicious, NOT proof) | info
      category   : a cleancore ThreatCategory value (test_signature, downloader, dropper, macro, script, ...)
      confidence : 0.0 - 1.0
      description: human readable explanation
      action     : recommended action shown to the user

    Only rules with kind = "detection" can make a file MALICIOUS. Patterns that legitimate software
    also uses are deliberately marked as "indicator".
*/

/* ------------------------------------------------------------------------------------------------
   Test signatures (inert data used to exercise the detection -> recovery pipeline)
   ------------------------------------------------------------------------------------------------ */

rule CleanCore_Synthetic_Test_Marker
{
    meta:
        description = "CleanCore synthetic test marker (inert test data, comparable to the EICAR test file)"
        severity = "high"
        kind = "detection"
        category = "test_signature"
        confidence = 1.0
        action = "This is CleanCore's harmless test marker. Remove the marked content to test recovery."
    strings:
        $marker = "CLEANCORE-SYNTHETIC-MALWARE-TEST-MARKER-7F3A" ascii wide
    condition:
        $marker
}

rule CleanCore_EICAR_Test_File
{
    meta:
        description = "EICAR anti-malware test file (harmless industry-standard test string)"
        severity = "high"
        kind = "detection"
        category = "test_signature"
        confidence = 1.0
        action = "The EICAR test file is harmless; it only exists to test anti-malware software."
    strings:
        // The 68-byte EICAR string, written in hex on purpose so this rule file itself is never
        // mistaken for the test file by other scanners. Anchored at offset 0 as the EICAR spec requires.
        $eicar = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24
                   45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53
                   54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        $eicar at 0 and filesize < 256
}

/* ------------------------------------------------------------------------------------------------
   PowerShell
   ------------------------------------------------------------------------------------------------ */

rule CleanCore_PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell download cradle: remote content is downloaded and executed in memory (IEX + download)"
        severity = "medium"
        kind = "detection"
        category = "downloader"
        confidence = 0.75
        action = "Do not run this script. Review the downloaded URL; legitimate installers rarely need in-memory execution."
    strings:
        $iex1 = /\biex\b/ nocase ascii wide
        $iex2 = "Invoke-Expression" nocase ascii wide
        $dl1 = "DownloadString" nocase ascii wide
        $dl2 = "DownloadData" nocase ascii wide
        $dl3 = "Net.WebClient" nocase ascii wide
        $dl4 = "Invoke-WebRequest" nocase ascii wide
        $dl5 = "Invoke-RestMethod" nocase ascii wide
        $dl6 = "DownloadFile" nocase ascii wide
    condition:
        filesize < 20MB and any of ($iex*) and any of ($dl*)
}

rule CleanCore_PowerShell_Encoded_Command
{
    meta:
        description = "PowerShell launched with a long Base64 -EncodedCommand (common obfuscation, also used by some admin tools)"
        severity = "medium"
        kind = "indicator"
        category = "obfuscation"
        confidence = 0.6
        action = "Decode the Base64 command and review it before running."
    strings:
        $ps = "powershell" nocase ascii wide
        $enc = /\s-(e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+[A-Za-z0-9+\/]{60,}={0,2}/ nocase ascii wide
    condition:
        $ps and $enc
}

rule CleanCore_PowerShell_Encoded_Download_Cradle
{
    meta:
        description = "Encoded PowerShell command combined with download/execute primitives"
        severity = "high"
        kind = "detection"
        category = "downloader"
        confidence = 0.8
        action = "Do not run. Quarantine the file; the encoded command downloads and executes remote code."
    strings:
        $ps = "powershell" nocase ascii wide
        $enc = /\s-(e|ec|en|enc|encodedcommand)\s+[A-Za-z0-9+\/]{60,}={0,2}/ nocase ascii wide
        $hidden = /-w(indowstyle)?\s+h(idden)?\b/ nocase ascii wide
        $bypass = /-(ep|executionpolicy)\s+bypass/ nocase ascii wide
        $dl1 = "DownloadString" nocase ascii wide
        $dl2 = "Net.WebClient" nocase ascii wide
        $dl3 = "Invoke-WebRequest" nocase ascii wide
        $dl4 = "DownloadFile" nocase ascii wide
    condition:
        $ps and $enc and ($hidden or $bypass) and any of ($dl*)
}

/* ------------------------------------------------------------------------------------------------
   Office VBA macros (applied to extracted macro source and to raw documents)
   ------------------------------------------------------------------------------------------------ */

rule CleanCore_VBA_AutoExec_Shell
{
    meta:
        description = "VBA macro that runs automatically when the document opens and launches a program"
        severity = "medium"
        kind = "indicator"
        category = "macro"
        confidence = 0.6
        action = "Open the document with macros disabled; remove the macro if it is not expected."
    strings:
        $a1 = "AutoOpen" nocase ascii wide
        $a2 = "Auto_Open" nocase ascii wide
        $a3 = "Document_Open" nocase ascii wide
        $a4 = "Workbook_Open" nocase ascii wide
        $a5 = "AutoExec" nocase ascii wide
        $a6 = "Document_Close" nocase ascii wide
        $s1 = /\bShell[\s(]/ nocase ascii wide
        $s2 = "WScript.Shell" nocase ascii wide
        $s3 = "ShellExecute" nocase ascii wide
        $s4 = "Win32_Process" nocase ascii wide
        $s5 = /\.Run\s*\(/ nocase ascii wide
    condition:
        any of ($a*) and any of ($s*)
}

rule CleanCore_VBA_AutoExec_Downloader
{
    meta:
        description = "Auto-executing VBA macro that downloads content and launches a program (macro downloader)"
        severity = "high"
        kind = "detection"
        category = "macro"
        confidence = 0.8
        action = "Remove the VBA project; the document content itself can usually be kept."
    strings:
        $a1 = "AutoOpen" nocase ascii wide
        $a2 = "Auto_Open" nocase ascii wide
        $a3 = "Document_Open" nocase ascii wide
        $a4 = "Workbook_Open" nocase ascii wide
        $a5 = "AutoExec" nocase ascii wide
        $d1 = "URLDownloadToFile" nocase ascii wide
        $d2 = "MSXML2.XMLHTTP" nocase ascii wide
        $d3 = "Microsoft.XMLHTTP" nocase ascii wide
        $d4 = "WinHttp.WinHttpRequest" nocase ascii wide
        $d5 = "MSXML2.ServerXMLHTTP" nocase ascii wide
        $x1 = /\bShell[\s(]/ nocase ascii wide
        $x2 = "WScript.Shell" nocase ascii wide
        $x3 = "ShellExecute" nocase ascii wide
        $x4 = "Win32_Process" nocase ascii wide
        $x5 = "ADODB.Stream" nocase ascii wide
    condition:
        any of ($a*) and any of ($d*) and any of ($x*)
}

/* ------------------------------------------------------------------------------------------------
   Windows Script Host droppers (VBS / JScript / WSF / HTA)
   ------------------------------------------------------------------------------------------------ */

rule CleanCore_WSH_Script_Dropper
{
    meta:
        description = "Script downloads a file over HTTP, writes it to disk and executes it (WSH dropper pattern)"
        severity = "high"
        kind = "detection"
        category = "dropper"
        confidence = 0.8
        action = "Do not run this script. Quarantine it."
    strings:
        $obj1 = "CreateObject" nocase ascii wide
        $obj2 = "ActiveXObject" nocase ascii wide
        $obj3 = "GetObject" nocase ascii wide
        $http1 = "MSXML2.XMLHTTP" nocase ascii wide
        $http2 = "Microsoft.XMLHTTP" nocase ascii wide
        $http3 = "WinHttp.WinHttpRequest" nocase ascii wide
        $http4 = "MSXML2.ServerXMLHTTP" nocase ascii wide
        $save1 = "ADODB.Stream" nocase ascii wide
        $save2 = "SaveToFile" nocase ascii wide
        $run1 = "WScript.Shell" nocase ascii wide
        $run2 = "Shell.Application" nocase ascii wide
        $run3 = "ShellExecute" nocase ascii wide
        $run4 = /\.(Run|Exec)\s*\(/ nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 10MB
        and any of ($obj*) and any of ($http*) and all of ($save*) and 2 of ($run*)
}

rule CleanCore_WSH_Script_Downloader_Weak
{
    meta:
        description = "Script combines an HTTP request object with program execution (possible downloader)"
        severity = "low"
        kind = "indicator"
        category = "script"
        confidence = 0.5
        action = "Review the script before running it."
    strings:
        $obj1 = "CreateObject" nocase ascii wide
        $obj2 = "ActiveXObject" nocase ascii wide
        $http1 = "MSXML2.XMLHTTP" nocase ascii wide
        $http2 = "Microsoft.XMLHTTP" nocase ascii wide
        $http3 = "WinHttp.WinHttpRequest" nocase ascii wide
        $run1 = "WScript.Shell" nocase ascii wide
        $run2 = "Shell.Application" nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 10MB
        and any of ($obj*) and any of ($http*) and any of ($run*)
}

/* ------------------------------------------------------------------------------------------------
   Living-off-the-land binaries abused from scripts
   ------------------------------------------------------------------------------------------------ */

rule CleanCore_LOLBin_Script_Execution_Strong
{
    meta:
        description = "Script abuses a signed Windows binary to run remote or inline script code (regsvr32 scrobj / rundll32 javascript / mshta inline script)"
        severity = "high"
        kind = "detection"
        category = "script"
        confidence = 0.8
        action = "Do not run. These command lines are a well-known application-control bypass."
    strings:
        // regsvr32 /s /n /u /i:http://... scrobj.dll ("Squiblydoo")
        $regsvr = /regsvr32(\.exe)?["']?\s+[^\r\n]{0,80}\/i:\s*["']?https?:\/\// nocase ascii wide
        // rundll32 javascript:"\..\mshtml,RunHTMLApplication"
        $rundll_js = /rundll32(\.exe)?["']?\s+[^\r\n]{0,20}javascript:/ nocase ascii wide
        $rundll_html = "RunHTMLApplication" nocase ascii wide
        // mshta vbscript:/javascript: inline code
        $mshta_inline = /mshta(\.exe)?["']?\s+["']?(vbscript|javascript):/ nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 10MB and any of them
}

rule CleanCore_LOLBin_Remote_Content
{
    meta:
        description = "Script starts mshta/rundll32/regsvr32/certutil with a remote URL (possible proxy execution or download)"
        severity = "medium"
        kind = "indicator"
        category = "script"
        confidence = 0.55
        action = "Review the referenced URL and the purpose of the script."
    strings:
        $mshta = /mshta(\.exe)?["']?\s+["']?https?:\/\// nocase ascii wide
        $rundll = /rundll32(\.exe)?["']?\s+[^\r\n]{0,120}https?:\/\// nocase ascii wide
        $certutil = /certutil(\.exe)?["']?\s+[^\r\n]{0,40}-urlcache[^\r\n]{0,40}https?:\/\// nocase ascii wide
        $bits = /bitsadmin(\.exe)?["']?\s+[^\r\n]{0,40}\/transfer[^\r\n]{0,120}https?:\/\// nocase ascii wide
    condition:
        uint16(0) != 0x5A4D and filesize < 10MB and any of them
}

/* ------------------------------------------------------------------------------------------------
   Ransomware behaviour
   ------------------------------------------------------------------------------------------------ */

rule CleanCore_Ransomware_Note_And_Recovery_Inhibition
{
    meta:
        description = "Ransom note text combined with deletion of shadow copies / backup catalog"
        severity = "critical"
        kind = "detection"
        category = "trojan"
        confidence = 0.85
        action = "Quarantine immediately. Disconnect affected systems and restore data from offline backups."
    strings:
        $del1 = /vssadmin(\.exe)?["']?\s+delete\s+shadows/ nocase ascii wide
        $del2 = /wmic(\.exe)?["']?\s+shadowcopy\s+delete/ nocase ascii wide
        $del3 = /wbadmin(\.exe)?["']?\s+delete\s+(catalog|systemstatebackup|backup)/ nocase ascii wide
        $del4 = /bcdedit(\.exe)?["']?\s+[^\r\n]{0,40}recoveryenabled\s+no/ nocase ascii wide
        $del5 = /Win32_ShadowCopy[^\r\n]{0,80}Delete/ nocase ascii wide
        $note1 = "your files have been encrypted" nocase ascii wide
        $note2 = "your files are encrypted" nocase ascii wide
        $note3 = "decrypt your files" nocase ascii wide
        $note4 = "to recover your files" nocase ascii wide
        $note5 = "bitcoin" nocase ascii wide
        $note6 = "decryption key" nocase ascii wide
        $note7 = /\b[a-z2-7]{56}\.onion\b/ nocase ascii wide
        $note8 = "private key" nocase ascii wide
    condition:
        any of ($del*) and 2 of ($note*)
}

rule CleanCore_Shadow_Copy_Deletion
{
    meta:
        description = "Command line deletes Volume Shadow Copies or the backup catalog (recovery inhibition; also used by some admin scripts)"
        severity = "medium"
        kind = "indicator"
        category = "script"
        confidence = 0.6
        action = "Confirm why backups/shadow copies are being deleted before running."
    strings:
        $del1 = /vssadmin(\.exe)?["']?\s+delete\s+shadows/ nocase ascii wide
        $del2 = /wmic(\.exe)?["']?\s+shadowcopy\s+delete/ nocase ascii wide
        $del3 = /wbadmin(\.exe)?["']?\s+delete\s+(catalog|systemstatebackup|backup)/ nocase ascii wide
        $del4 = /bcdedit(\.exe)?["']?\s+[^\r\n]{0,40}recoveryenabled\s+no/ nocase ascii wide
    condition:
        any of them
}

rule CleanCore_Ransom_Note_Text
{
    meta:
        description = "Text resembling a ransom note"
        severity = "medium"
        kind = "indicator"
        category = "information"
        confidence = 0.5
        action = "If found on disk after an incident, treat the system as compromised."
    strings:
        $n1 = "your files have been encrypted" nocase ascii wide
        $n2 = "your files are encrypted" nocase ascii wide
        $n3 = "decrypt your files" nocase ascii wide
        $n4 = "to recover your files" nocase ascii wide
        $n5 = "decryption key" nocase ascii wide
        $n6 = "bitcoin" nocase ascii wide
        $n7 = /\b[a-z2-7]{56}\.onion\b/ nocase ascii wide
    condition:
        3 of them
}

/* ------------------------------------------------------------------------------------------------
   PE downloaders (string combinations; legitimate updaters also use these APIs -> indicators)
   ------------------------------------------------------------------------------------------------ */

rule CleanCore_PE_Downloader_Execute
{
    meta:
        description = "Executable imports/references URL download APIs together with process execution APIs"
        severity = "low"
        kind = "indicator"
        category = "downloader"
        confidence = 0.45
        action = "Not proof of malware (updaters do this too). Correlate with other findings."
    strings:
        $d1 = "URLDownloadToFile" ascii wide
        $d2 = "InternetOpenUrl" ascii wide
        $d3 = "WinHttpOpenRequest" ascii wide
        $d4 = "InternetReadFile" ascii wide
        $x1 = "WinExec" ascii wide
        $x2 = "ShellExecute" ascii wide
        $x3 = "CreateProcess" ascii wide
    condition:
        uint16(0) == 0x5A4D and any of ($d*) and any of ($x*)
}

rule CleanCore_PE_Embedded_PowerShell_Cradle
{
    meta:
        description = "Executable embeds a PowerShell command line that downloads and executes remote code"
        severity = "high"
        kind = "detection"
        category = "downloader"
        confidence = 0.75
        action = "Quarantine. An executable launching a hidden PowerShell download cradle is a typical first-stage loader."
    strings:
        $ps = "powershell" nocase ascii wide
        $iex1 = /\biex\b/ nocase ascii wide
        $iex2 = "Invoke-Expression" nocase ascii wide
        $dl1 = "DownloadString" nocase ascii wide
        $dl2 = "Net.WebClient" nocase ascii wide
        $dl3 = "Invoke-WebRequest" nocase ascii wide
        $hidden = /-w(indowstyle)?\s+h(idden)?\b/ nocase ascii wide
    condition:
        uint16(0) == 0x5A4D and $ps and $hidden and any of ($iex*) and any of ($dl*)
}

rule CleanCore_PE_Downloader_Temp_Drop
{
    meta:
        description = "Executable downloads to a temp/AppData location and executes the result"
        severity = "medium"
        kind = "indicator"
        category = "downloader"
        confidence = 0.55
        action = "Correlate with signature status and other findings before trusting this file."
    strings:
        $d1 = "URLDownloadToFile" ascii wide
        $p1 = "%TEMP%" nocase ascii wide
        $p2 = "%APPDATA%" nocase ascii wide
        $p3 = "\\AppData\\Local\\Temp\\" nocase ascii wide
        $p4 = "GetTempPath" ascii wide
        $x1 = "WinExec" ascii wide
        $x2 = "ShellExecute" ascii wide
        $x3 = "CreateProcess" ascii wide
    condition:
        uint16(0) == 0x5A4D and $d1 and any of ($p*) and any of ($x*)
}
