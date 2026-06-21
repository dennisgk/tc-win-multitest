@echo off
del /q *.obj *.pdb *.ilk *.exe 2>nul
del /q src\*.obj src\*.pdb src\*.ilk 2>nul
del /q tests\*.obj tests\*.pdb tests\*.ilk tests\*.exe 2>nul
