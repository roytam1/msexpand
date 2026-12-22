@echo off
setlocal
pushd "%~dp0"
if not exist obj mkdir obj
if not exist expand_recon.exe goto :fail
set TD=testdata\legacy
set TMPOUT=obj\legacy_out.tmp
for %%F in (fixture_a1.bin fixture_a2.bin fixture_a3.bin fixture_a4.bin fixture_a5.bin fixture_qb.bin) do (
    if exist "%TMPOUT%" del "%TMPOUT%"
    expand_recon.exe "%TD%\%%F" "%TMPOUT%" >NUL
    if errorlevel 1 goto :fail
    fc /b "%TMPOUT%" "%TD%\expected.txt" >NUL
    if errorlevel 1 goto :fail
)
del "%TMPOUT%" 2>NUL
echo legacy formats: PASS
popd
endlocal
exit /b 0
:fail
echo === LEGACY TEST FAILED ===
if exist "%TMPOUT%" del "%TMPOUT%" 2>NUL
popd
endlocal
exit /b 1
