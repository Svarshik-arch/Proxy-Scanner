@echo off
rem Netlore launcher: runs netlore.ps1 bypassing the PowerShell execution policy.
rem Usage: netlore.cmd [-User] [-NoInstall] [-CheckOnly] [program arguments]
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0netlore.ps1" %*
if errorlevel 1 pause
