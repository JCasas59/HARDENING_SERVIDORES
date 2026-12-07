@echo off
rem Lanza el analisis de hardening (solo lectura). Pide elevacion de administrador.
rem El informe se guarda en C:\Hardening
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Hardening-Windows.ps1" %*
