@echo off
setlocal
set "REPO_ROOT=%~dp0.."
set "PYTHONPATH=%REPO_ROOT%"
python -m fpv_mcp.installer %*
exit /b %ERRORLEVEL%
