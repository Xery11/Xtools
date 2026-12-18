# Xtools 编译脚本：只用 Windows 自带 .NET Framework 的 csc，不装任何东西
# 用法：PowerShell 里执行 .\build.ps1
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path   # scripts\
$root = Split-Path -Parent $here                            # Xtools\
$src  = Join-Path $root "src\App.cs"
# exe 本体放 bin\，主目录只留一个快捷方式，看起来干净
$bin  = Join-Path $root "bin"
if (-not (Test-Path -LiteralPath $bin)) { New-Item -ItemType Directory -Path $bin | Out-Null }
$out  = Join-Path $bin "Xtools.exe"
# 应用图标：嵌进 exe 的资源里，资源管理器和任务栏都读它；缺文件就跳过，不影响编译
$icon = Join-Path $root "assets\Xtools.ico"

$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path $csc)) { $csc = "C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe" }
if (-not (Test-Path $csc)) { throw "这台机器上找不到 .NET Framework 自带的 csc.exe" }

# 程序还开着的时候 csc 只会丢一句 CS0016「文件被占用」，这里先说人话
if (Test-Path $out) {
    try {
        $h = [IO.File]::Open($out, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        $h.Close()
    } catch {
        throw "Xtools.exe 正在运行，先把它关掉再编译"
    }
}

$cscArgs = @("/nologo", "/target:winexe", "/out:$out", "/r:System.Management.dll")
if (Test-Path -LiteralPath $icon) { $cscArgs += "/win32icon:$icon" }
$cscArgs += $src

& $csc @cscArgs
if ($LASTEXITCODE -ne 0) { throw "编译失败，csc 退出码 $LASTEXITCODE" }

$lines = ([IO.File]::ReadAllLines($src)).Count
"编译完成：App.cs $lines 行  ->  bin\Xtools.exe " + (Get-Item $out).Length + " 字节"