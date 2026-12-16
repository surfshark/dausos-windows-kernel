# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Netflow UAB (Surfshark)

#Requires -Version 5.1
<#
.SYNOPSIS
    Builds dausos.sys for x64 or ARM64. Run from a Developer PowerShell with the WDK.
.PARAMETER Configuration
    Release (default) or Debug. Debug runs the anti-replay self-test at DriverEntry.
.PARAMETER Platform
    x64 (default) or ARM64. Output lands in build\<Platform>\<Configuration>\.
.PARAMETER Production
    Rebuilds with driver signing off and packs dausos.inf/.sys/.cat into .cab .
#>
param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",

    [ValidateSet("x64", "ARM64")]
    [string]$Platform = "x64",

    [switch]$Production
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$OutDir = Join-Path $Root "build\$Platform\$Configuration"

function Resolve-MSBuild
{
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere)
    {
        # Prefer 64-bit MSBuild: newer WDKs ship x64-only InfVerif/ApiValidator
        $found = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild `
            -find "MSBuild\**\Bin\amd64\MSBuild.exe" | Select-Object -First 1
        if ($found) { return $found }
    }

    $cmd = Get-Command msbuild -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    Write-Host "MSBuild.exe not found. Install Visual Studio (or Build Tools) with the C++ workload and the WDK."
    exit -1
}

function CreateCabFile
{
    $cabPath = Join-Path $OutDir "dausos.cab"
    $cabWork = Join-Path $OutDir "obj\cab"
    $ddf = Join-Path $cabWork "dausos.ddf"

    New-Item -ItemType Directory -Force $cabWork | Out-Null
    Remove-Item $cabPath -ErrorAction SilentlyContinue

    @(
        ".OPTION EXPLICIT"
        ".Set CabinetNameTemplate=dausos.cab"
        ".Set DiskDirectoryTemplate=`"$OutDir`""
        ".Set InfFileName=`"$cabWork\setup.inf`""
        ".Set RptFileName=`"$cabWork\setup.rpt`""
        ".Set DestinationDir=dausos"
        ".Set Cabinet=on"
        ".Set Compress=on"
        ".Set CompressionType=MSZIP"
        ".Set MaxDiskSize=0"
        ".Set MaxCabinetSize=0"
        ".Set FolderSizeThreshold=0"
        "`"$OutDir\driver\dausos.inf`""
        "`"$OutDir\driver\dausos.sys`""
        "`"$OutDir\driver\dausos.cat`""
    ) | Set-Content -Path $ddf -Encoding ASCII

    & MakeCab /F $ddf | Out-Null

    if ($LASTEXITCODE -ne 0)
    {
        Write-Host "MakeCab failed, see $cabWork\setup.rpt"
        exit $LASTEXITCODE
    }
}


$MSBuild = Resolve-MSBuild
Write-Host "Using MSBuild: $MSBuild"

$MSBuildArgs = @("$Root\dausos.sln", "/m", "/v:minimal", "/p:Configuration=$Configuration", "/p:Platform=$Platform")
if ($Production)
{
    $MSBuildArgs += "/p:SignMode=Off", "/t:Rebuild"
}

& $MSBuild @MSBuildArgs

if ($LASTEXITCODE -ne 0)
{
    exit $LASTEXITCODE
}

if ($Production)
{
    CreateCabFile
}

Write-Host "Outputs under $OutDir"
Get-ChildItem $OutDir -Recurse -Include *.sys, *.inf, *.cat, *.cab, *.exe, *.pdb |
    Where-Object { $_.FullName -notmatch '\\obj\\' } |
    ForEach-Object { Write-Host "  $($_.FullName)" }
