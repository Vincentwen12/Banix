@echo off
rem ---------------------------------------------------------------------------
rem build.cmd -- run build.ps1 without fighting the PowerShell execution policy.
rem
rem A .cmd file is NOT subject to the PowerShell execution policy, so this works
rem even where ".\build.ps1 run" fails with "not digitally signed" / UnauthorizedAccess.
rem
rem Usage (from the repo root, in cmd OR PowerShell):
rem     .\build.cmd                same as .\build.ps1
rem     .\build.cmd run            build + headless boot + filtered serial log
rem     .\build.cmd run -Interactive
rem     .\build.cmd fs             same, but attach build\rootfs.img as the 2nd IDE disk
rem
rem All arguments are passed straight through to build.ps1.
rem ---------------------------------------------------------------------------
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build.ps1" %*
exit /b %ERRORLEVEL%
