# Builds native ironwarden_ffi library for Android ARM64 or Windows x64.
param(
    [ValidateSet('android', 'windows')]
    [string]$Target = 'android',
    [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path,
    [string]$NdkVersion = '28.2.13676358',
    [string]$ApiLevel = '26'
)

$ErrorActionPreference = 'Stop'

if ($Target -eq 'windows') {
    Push-Location $RepoRoot
    try {
        rustup target add x86_64-pc-windows-msvc
        cargo build --release -p iw_ffi --target x86_64-pc-windows-msvc
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build failed for x86_64-pc-windows-msvc (exit $LASTEXITCODE)"
        }
    } finally {
        Pop-Location
    }

    $dstDir = Join-Path $PSScriptRoot '..\build\windows\x64\runner\Release'
    New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
    $dstFile = Join-Path $dstDir 'ironwarden_ffi.dll'
    Copy-Item (Join-Path $RepoRoot 'target\x86_64-pc-windows-msvc\release\ironwarden_ffi.dll') $dstFile -Force
    Write-Host "Copied ironwarden_ffi.dll -> $dstFile"
    return
}

$sdkRoot = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { Join-Path $env:LOCALAPPDATA 'Android\Sdk' }
$ndkBin = Join-Path $sdkRoot "ndk\$NdkVersion\toolchains\llvm\prebuilt\windows-x86_64\bin"

if (-not (Test-Path $ndkBin)) {
    throw "Android NDK toolchain not found at $ndkBin"
}

$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = Join-Path $ndkBin "aarch64-linux-android$ApiLevel-clang.cmd"
$env:CC_aarch64_linux_android = Join-Path $ndkBin 'clang.exe'
$env:CFLAGS_aarch64_linux_android = "--target=aarch64-linux-android$ApiLevel"
$env:CXX_aarch64_linux_android = Join-Path $ndkBin 'clang++.exe'
$env:CXXFLAGS_aarch64_linux_android = "--target=aarch64-linux-android$ApiLevel"
$env:AR_aarch64_linux_android = Join-Path $ndkBin 'llvm-ar.exe'

Push-Location $RepoRoot
try {
    rustup target add aarch64-linux-android
    cargo build --release -p iw_ffi --target aarch64-linux-android
} finally {
    Pop-Location
}

$dstDir = Join-Path $PSScriptRoot '..\android\app\src\main\jniLibs\arm64-v8a'
New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
Copy-Item (Join-Path $RepoRoot 'target\aarch64-linux-android\release\libironwarden_ffi.so') (Join-Path $dstDir 'libironwarden_ffi.so') -Force
Write-Host "Copied libironwarden_ffi.so -> $dstDir"
