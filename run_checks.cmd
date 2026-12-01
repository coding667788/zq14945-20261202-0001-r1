@echo off
rem Run the full check suite: unit contract tests, property tests, and the
rem named reference scenarios with their snapshot self-checks.
setlocal
cd /d "%~dp0"

if not exist .runtime-tmp mkdir .runtime-tmp

python -B tests\test_mfa_rereview.py
if errorlevel 1 goto :fail

python -B tests\test_props_mfa_rereview.py 300 20261202
if errorlevel 1 goto :fail

python -B mfa_rereview.py scenarios\01-single-account.json --walk --check-snapshot 8 --out .runtime-tmp\s1.txt
if errorlevel 1 goto :fail
python -B mfa_rereview.py scenarios\02-window-boundary.json --check-snapshot 20 --out .runtime-tmp\s2.txt
if errorlevel 1 goto :fail
python -B mfa_rereview.py scenarios\03-ticket-race.json --check-snapshot 12 --out .runtime-tmp\s3.txt
if errorlevel 1 goto :fail
python -B mfa_rereview.py scenarios\04-same-tick-grab.json --check-snapshot 9 --out .runtime-tmp\s4.txt
if errorlevel 1 goto :fail
python -B mfa_rereview.py scenarios\05-migration-freeze.json --check-snapshot 13 --out .runtime-tmp\s5.txt
if errorlevel 1 goto :fail

echo.
echo ALL CHECKS PASSED
exit /b 0

:fail
echo.
echo CHECKS FAILED
exit /b 1
