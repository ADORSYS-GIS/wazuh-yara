# Set strict mode and define the error handling
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Variables
if (-not $env:WAZUH_YARA_REPO_REF) {
    $env:WAZUH_YARA_REPO_REF = "v0.4.2"
}
$WAZUH_YARA_REPO_REF = $env:WAZUH_YARA_REPO_REF
$WAZUH_YARA_REPO_URL = "https://raw.githubusercontent.com/ADORSYS-GIS/wazuh-yara/$WAZUH_YARA_REPO_REF"
$WAZUH_YARA_RULES_URL = "$WAZUH_YARA_REPO_URL/rules/yara_rules.yar"
$WAZUH_YARA_BAT_URL = "$WAZUH_YARA_REPO_URL/scripts/windows/yara.bat"

# Source shared utilities
$TEMP_DIR = $env:TEMP
try {
    $ChecksumsURL = "$WAZUH_YARA_REPO_URL/checksums.sha256"
    $UtilsURL = "$WAZUH_YARA_REPO_URL/scripts/shared/utils.ps1"

    $script:ChecksumsPath = Join-Path $TEMP_DIR "checksums.sha256"
    $UtilsPath = Join-Path $TEMP_DIR "utils.ps1"

    Invoke-WebRequest -Uri $ChecksumsURL -OutFile $ChecksumsPath -ErrorAction Stop
    Invoke-WebRequest -Uri $UtilsURL -OutFile $UtilsPath -ErrorAction Stop

    # Verification function (bootstrap)
    function Get-FileChecksum-Bootstrap {
        param([string]$FilePath)
        return (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLower()
    }

    $ExpectedHash = (Select-String -Path $ChecksumsPath -Pattern "scripts/shared/utils.ps1").Line.Split(" ")[0]
    $ActualHash = Get-FileChecksum-Bootstrap -FilePath $UtilsPath

    if ([string]::IsNullOrWhiteSpace($ExpectedHash) -or ($ActualHash -ne $ExpectedHash.ToLower())) {
        Write-Error "Checksum verification failed for utils.ps1"
        exit 1
    }

    . $UtilsPath
}
catch {
    Write-Error "Failed to initialize utilities: $($_.Exception.Message)"
    exit 1
}

function Cleanup {
    InfoMessage -Message "Cleaning up temporary files..."

    Remove-Item -Path "$TEMP_DIR\yr.exe" -Force -Recurse -ErrorAction SilentlyContinue
    Remove-Item -Path "$TEMP_DIR\yara64.exe" -Force -Recurse -ErrorAction SilentlyContinue
    Remove-Item -Path "$TEMP_DIR\yarac64.exe" -Force -Recurse -ErrorAction SilentlyContinue
    Remove-Item -Path "$TEMP_DIR\yara_rules.yar" -Force -Recurse -ErrorAction SilentlyContinue
}

# Function to download and extract YARA-X
function Get-YARA {
    # Determine the architecture (PowerShell 5.1 compatible under StrictMode)
    $rawArch = [Environment]::GetEnvironmentVariable("PROCESSOR_ARCHITEW6432")
    if ([string]::IsNullOrWhiteSpace($rawArch)) {
        $rawArch = [Environment]::GetEnvironmentVariable("PROCESSOR_ARCHITECTURE")
    }
    $targetTriple = if ($rawArch -eq "ARM64") { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }
    $yaraVersion = if ($env:YARA_VERSION) { $env:YARA_VERSION } else { "1.25.0" }
    $yaraUrl = "https://github.com/VirusTotal/yara-x/releases/download/v$yaraVersion/yara-x-v$yaraVersion-$targetTriple.zip"
    $yaraZipPath = "$TEMP_DIR\yara-x-v$yaraVersion-$targetTriple.zip"

    # Download the appropriate YARA-X version
    Get-File -Url $yaraUrl -Destination $yaraZipPath -Description "YARA-X $yaraVersion for $targetTriple"

    # Extract the downloaded archive
    Expand-Archive -Path $yaraZipPath -DestinationPath "$TEMP_DIR" -Force

    # Remove the downloaded archive
    Remove-Item -Path $yaraZipPath
}

# Function to install YARA-X
function Install-YARA {
    Assert-AdminPrivilege

    # Download and extract YARA-X
    Get-YARA

    # Create YARA directory and copy executable (plus yara64.exe compatibility copy)
    $yaraDir = "C:\Program Files (x86)\ossec-agent\active-response\bin\yara"
    New-Item -ItemType Directory -Path $yaraDir -Force
    Copy-Item -Path "$TEMP_DIR\yr.exe" -Destination "$yaraDir\yr.exe" -Force
    Copy-Item -Path "$TEMP_DIR\yr.exe" -Destination "$yaraDir\yara64.exe" -Force

    # Define the file path to save the YARA rules
    $yaraRulesFile = "$TEMP_DIR\yara_rules.yar"
    $rulesDir = "C:\Program Files (x86)\ossec-agent\active-response\bin\yara\rules"

    # Best-effort Windows Defender exclusion so signature files are not quarantined during setup
    try {
        Add-MpPreference -ExclusionPath $yaraDir, $rulesDir, $yaraRulesFile -ErrorAction SilentlyContinue
    } catch {
        WarnMessage -Message "Could not add Windows Defender exclusion for YARA rules (continuing)."
    }

    # Download the YARA rules file (no checksum verification available)
    Get-And-VerifyFile -Url $WAZUH_YARA_RULES_URL -Destination $yaraRulesFile -FileName "YARA rules" -ChecksumPattern "rules/yara_rules.yar" -ChecksumUrl $WAZUH_YARA_REPO_URL/checksums.sha256

    # Verify if the yara_rules.yar file exists
    $yaraRulesPath = "$TEMP_DIR\yara_rules.yar"
    if (Test-Path -Path $yaraRulesPath) {
        # Create YARA rules directory and copy the rules
        New-Item -ItemType Directory -Path $rulesDir -Force
        Copy-Item -Path $yaraRulesPath -Destination $rulesDir -Force
        InfoMessage -Message "YARA rules downloaded and copied to $rulesDir."

        # Pre-compile ruleset to .yarc for faster endpoint scans (-w suppresses warning spam)
        try {
            & "$yaraDir\yr.exe" compile -w "$rulesDir\yara_rules.yar" -o "$rulesDir\yara_rules.yarc"
            InfoMessage -Message "Compiled YARA-X ruleset to $rulesDir\yara_rules.yarc."
        } catch {
            WarnMessage -Message "Failed to compile .yarc ruleset; active response will fall back to .yar."
        }
    } else {
        ErrorExit -Message "Failed to download YARA rules. The file $yaraRulesPath does not exist."
    }

    #Download the yara.bat script
    $yaraBatDir =  "C:\Program Files (x86)\ossec-agent\active-response\bin\yara.bat"

    # Download the appropriate YARA version
    Get-And-VerifyFile -Url $WAZUH_YARA_BAT_URL -Destination $yaraBatDir -ChecksumPattern "scripts/windows/yara.bat" -FileName "YARA batch script" -ChecksumUrl $WAZUH_YARA_REPO_URL/checksums.sha256

    # Update Wazuh agent configuration
    Update-WazuhConfig

    # Add YARA to the environment variables if not already present
    $yaraPath = "C:\Program Files (x86)\ossec-agent\active-response\bin\yara"
    $currentPath = [System.Environment]::GetEnvironmentVariable("Path", "Machine")
    if ($currentPath -notcontains $yaraPath) {
        [System.Environment]::SetEnvironmentVariable("Path", "$currentPath;$yaraPath", "Machine")
        InfoMessage -Message "YARA path added to environment variables."
    } else {
        WarnMessage -Message "YARA path already exists in environment variables."
    }
}

# Function to add the Downloads directory and <file_limit> to the syscheck config
function Update-SyscheckConfig {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param(
        [xml]$ConfigXml,
        [string]$ConfigFilePath,
        [string]$UserName
    )
    $syscheckNode = $ConfigXml.ossec_config.syscheck
    if ($null -eq $syscheckNode) {
        ErrorMessage -Message "<syscheck> node not found in the configuration file."
        return
    }

    $existingNode = $syscheckNode.directories | Where-Object { $_.InnerText -eq "C:\Users\$UserName\Downloads" }
    if ($null -eq $existingNode) {
        if ($PSCmdlet.ShouldProcess("$ConfigFilePath", "Add Downloads directory to syscheck configuration")) {
            $newDirectoryNode = $ConfigXml.CreateElement("directories")
            $newDirectoryNode.SetAttribute("realtime", "yes")
            $newDirectoryNode.InnerText = "C:\Users\$UserName\Downloads"
            $syscheckNode.AppendChild($newDirectoryNode) | Out-Null
            $ConfigXml.Save($ConfigFilePath)
            InfoMessage -Message "Directory C:\Users\$UserName\Downloads added to syscheck configuration."
        }
    } else {
        InfoMessage -Message "Directory C:\Users\$UserName\Downloads is already in the syscheck configuration."
    }

    Add-FileLimitToSyscheck -ConfigXml $ConfigXml -ConfigFilePath $ConfigFilePath -SyscheckNode $syscheckNode
}

# Function to add a <file_limit> node to the syscheck configuration if missing
function Add-FileLimitToSyscheck {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param(
        [xml]$ConfigXml,
        [string]$ConfigFilePath,
        $SyscheckNode
    )
    $existingFileLimitNode = $SyscheckNode.SelectSingleNode("file_limit")
    if ($null -eq $existingFileLimitNode) {
        if ($PSCmdlet.ShouldProcess("$ConfigFilePath", "Add file_limit to syscheck configuration")) {
            InfoMessage -Message "Adding file_limit to Wazuh agent configuration..."
            try {
                $fileLimitNode = $ConfigXml.CreateElement("file_limit")
                $enabledNode = $ConfigXml.CreateElement("enabled")
                $enabledNode.InnerText = "no"
                $fileLimitNode.AppendChild($enabledNode) | Out-Null
                $SyscheckNode.AppendChild($fileLimitNode) | Out-Null
                $ConfigXml.Save($ConfigFilePath)
                InfoMessage -Message "file_limit added to syscheck configuration."
            } catch {
                WarnMessage -Message "Failed to add file_limit to syscheck configuration: $_"
                exit 1
            }
        }
    } else {
        InfoMessage -Message "file_limit is already in the syscheck configuration."
    }
}

# Function to update Wazuh agent configuration
function Update-WazuhConfig {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param()
    $userName = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name.Split('\')[1]
    $configFilePath = "C:\Program Files (x86)\ossec-agent\ossec.conf"

    [xml]$configXml = Get-Content -Path $configFilePath

    Update-SyscheckConfig -ConfigXml $configXml -ConfigFilePath $configFilePath -UserName $userName

     # Update frequency value in the configuration file
    if (-not (Test-Path $configFilePath)) { ErrorMessage -Message "Config file not found." }

    [xml]$configXml = Get-Content -Path $configFilePath
    $frequencyNode = $configXml.ossec_config.SelectSingleNode("//frequency")

    if ($frequencyNode) {
        if ($PSCmdlet.ShouldProcess("$configFilePath", "Update frequency value")) {
            if ($frequencyNode.InnerText -in "300", "43200") { $frequencyNode.InnerText = "21600" }
            SuccessMessage -Message "Frequency updated successfully in Wazuh agent configuration file."
        }
    } else {
        InfoMessage -Message "No frequency updates were necessary."
        if ($PSCmdlet.ShouldProcess("$configFilePath", "Add frequency node")) {
            $newNode = $configXml.CreateElement("frequency")
            $newNode.InnerText = "21600"
            $configXml.ossec_config.AppendChild($newNode) | Out-Null
        }
    }

    # Save the modified XML file
    if ($PSCmdlet.ShouldProcess("$configFilePath", "Save configuration changes")) {
        $configXml.Save($configFilePath)
    }

    if ($PSCmdlet.ShouldProcess("WazuhSvc", "Restart service")) {
        Restart-Service -Name WazuhSvc
    }
    SuccessMessage -Message "Configuration completed successfully."
}

try {
    Install-YARA
} finally {
    Cleanup
    InfoMessage -Message "Temporary files cleaned up."
}