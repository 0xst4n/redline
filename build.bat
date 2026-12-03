@echo off
setlocal
pushd "%~dp0"

if /I "%~1"=="--debug" (
    cargo build || goto :fail
    copy /Y "target\debug\redline.exe" "redline.exe" >nul || goto :fail
) else (
    cargo build --release || goto :fail
    copy /Y "target\release\redline.exe" "redline.exe" >nul || goto :fail
)

echo Built: %~dp0redline.exe
popd
exit /b 0

:fail
popd
exit /b 1
