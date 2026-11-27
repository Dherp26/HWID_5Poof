@echo off
setlocal enabledelayedexpansion
set "OUTDIR=%~1"
set "LOG=%OUTDIR%\connections.txt"

echo === TCP Connection Monitor === > "%LOG%"
echo Started: %date% %time% >> "%LOG%"
echo. >> "%LOG%"

:loop
netstat -nob 2>nul | findstr /i "ESTABLISHED" > "%OUTDIR%\_netstat_tmp.txt" 2>nul
for /f "tokens=1-5" %%a in ('findstr ":80 :443 :8080 :8443" "%OUTDIR%\_netstat_tmp.txt"') do (
    set "LINE=%%a %%b %%c %%d %%e"
    findstr /c:"!LINE!" "%LOG%" >nul 2>&1
    if !errorlevel! neq 0 (
        echo [%time%] !LINE! >> "%LOG%"
    )
)

:: Also take a full snapshot every loop
netstat -nob 2>nul | findstr /i "ESTABLISHED" > "%OUTDIR%\netstat.txt" 2>nul

timeout /t 1 /nobreak >nul
goto loop
