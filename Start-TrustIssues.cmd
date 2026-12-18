@echo off
setlocal
pushd "%~dp0" || exit /b 1
where npm.cmd >nul 2>&1 || (
  echo Install Node.js 24 LTS with npm, then reopen this file.
  goto failed
)
call npm.cmd start
if errorlevel 1 goto failed
popd
exit /b 0
:failed
popd
pause
exit /b 1
