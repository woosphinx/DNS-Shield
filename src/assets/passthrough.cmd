@echo off
setlocal enabledelayedexpansion
set last=
for %%A in (%*) do set "last=%%~A"
if defined last type "!last!"
