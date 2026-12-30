param(
    [string]$PluginFolderName = "AmneziaDecky",
    [string]$OutputDir = ".\release",
    [string]$CacheDir = ".npm-cache",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$resolvedOutputDir = Join-Path $projectRoot $OutputDir
$resolvedCacheDir = Join-Path $projectRoot $CacheDir
$stagingRoot = Join-Path $resolvedOutputDir "_staging"
$pluginRoot = Join-Path $stagingRoot $PluginFolderName
$zipPath = Join-Path $resolvedOutputDir "$PluginFolderName.zip"

$requiredFiles = @(
    "main.py",
    "plugin.json",
    "package.json",
    "README.md",
    "LICENSE"
)

$requiredDirectories = @(
    "dist",
    "py_modules"
)

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Assert-PathExists {
    param(
        [string]$Path,
        [string]$Description
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "$Description not found: $Path"
    }
}

function Copy-ProjectItem {
    param(
        [string]$RelativePath
    )

    $source = Join-Path $projectRoot $RelativePath
    $destination = Join-Path $pluginRoot $RelativePath
    $parentDir = Split-Path -Parent $destination

    if (-not (Test-Path -LiteralPath $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }

    Copy-Item -LiteralPath $source -Destination $destination -Recurse -Force
}

function Add-ZipDirectory {
    param(
        [System.IO.Compression.ZipArchive]$Archive,
        [string]$SourceRoot,
        [string]$BasePath
    )

    $resolvedBasePath = (Resolve-Path -LiteralPath $BasePath).Path
    if (-not $resolvedBasePath.EndsWith([System.IO.Path]::DirectorySeparatorChar)) {
        $resolvedBasePath = $resolvedBasePath + [System.IO.Path]::DirectorySeparatorChar
    }

    $entries = Get-ChildItem -LiteralPath $SourceRoot -Force
    foreach ($entry in $entries) {
        $resolvedEntryPath = (Resolve-Path -LiteralPath $entry.FullName).Path
        if ($resolvedEntryPath.StartsWith($resolvedBasePath)) {
            $relativePath = $resolvedEntryPath.Substring($resolvedBasePath.Length)
        }
        else {
            throw "Failed to calculate relative path for zip entry: $resolvedEntryPath"
        }

        $zipPath = $relativePath.Replace("\", "/")

        if ($entry.PSIsContainer) {
            Add-ZipDirectory -Archive $Archive -SourceRoot $entry.FullName -BasePath $BasePath
        }
        else {
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $Archive,
                $entry.FullName,
                $zipPath,
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
    }
}

if (-not $SkipBuild) {
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
        throw "npm is not available in PATH. Install Node.js/npm or rerun with -SkipBuild."
    }

    Write-Host "Building Decky frontend..."
    & npm install --cache $resolvedCacheDir
    if ($LASTEXITCODE -ne 0) {
        throw "npm install failed with exit code $LASTEXITCODE"
    }

    & npm run build --cache $resolvedCacheDir
    if ($LASTEXITCODE -ne 0) {
        throw "npm run build failed with exit code $LASTEXITCODE"
    }
}

foreach ($relativePath in $requiredFiles) {
    Assert-PathExists -Path (Join-Path $projectRoot $relativePath) -Description "Required file"
}

foreach ($relativePath in $requiredDirectories) {
    Assert-PathExists -Path (Join-Path $projectRoot $relativePath) -Description "Required directory"
}

if (-not (Test-Path -LiteralPath $resolvedOutputDir)) {
    New-Item -ItemType Directory -Path $resolvedOutputDir -Force | Out-Null
}

if (Test-Path -LiteralPath $stagingRoot) {
    Remove-Item -LiteralPath $stagingRoot -Recurse -Force
}

if (Test-Path -LiteralPath $zipPath) {
    Remove-Item -LiteralPath $zipPath -Force
}

New-Item -ItemType Directory -Path $pluginRoot -Force | Out-Null

foreach ($relativePath in $requiredFiles + $requiredDirectories) {
    Copy-ProjectItem -RelativePath $relativePath
}

$version = "26.12.22"
$archivePath = Join-Path $resolvedOutputDir "Xray-linux-64.zip"
$expected = "70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e"
if (!(Test-Path -LiteralPath $archivePath) -or (Get-FileHash $archivePath).Hash -ne $expected) {
    Invoke-WebRequest "https://github.com/XTLS/Xray-core/releases/download/v$version/Xray-linux-64.zip" -OutFile $archivePath
}
if ((Get-FileHash $archivePath).Hash -ne $expected) { throw "Xray SHA-256 mismatch" }
$bin = Join-Path $pluginRoot "bin/linux-x86_64"
New-Item -ItemType Directory -Force $bin | Out-Null
$core = [System.IO.Compression.ZipFile]::OpenRead($archivePath)
try {
    foreach ($name in "xray", "LICENSE", "README.md") {
        [System.IO.Compression.ZipFileExtensions]::ExtractToFile($core.GetEntry($name), (Join-Path $bin $name))
    }
} finally {
    $core.Dispose()
}
Write-Host "Creating zip archive..."
$archive = [System.IO.Compression.ZipFile]::Open(
    $zipPath,
    [System.IO.Compression.ZipArchiveMode]::Create
)

try {
    Add-ZipDirectory -Archive $archive -SourceRoot $pluginRoot -BasePath $stagingRoot
}
finally {
    $archive.Dispose()
}

Remove-Item -LiteralPath $stagingRoot -Recurse -Force

Write-Host ""
Write-Host "Decky package ready:"
Write-Host $zipPath
