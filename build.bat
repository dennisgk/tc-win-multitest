@echo off
setlocal
cl /std:c++20 /EHsc /Zi /W4 /DUNICODE /D_UNICODE /Fe:tc-win-multitest.exe src\*.cpp /link /DEBUG Dbghelp.lib
if errorlevel 1 exit /b 1
cl /std:c++20 /EHsc /Zi /W4 /DUNICODE /D_UNICODE /Fe:tests\test_file_io.exe tests\test_file_io.cpp
if errorlevel 1 exit /b 1
cl /std:c++20 /EHsc /Zi /W4 /DUNICODE /D_UNICODE /Fe:tests\test_memory.exe tests\test_memory.cpp
if errorlevel 1 exit /b 1
cl /std:c++20 /EHsc /Zi /W4 /DUNICODE /D_UNICODE /Fe:tests\test_threads.exe tests\test_threads.cpp
if errorlevel 1 exit /b 1
cl /std:c++20 /EHsc /Zi /W4 /DUNICODE /D_UNICODE /Fe:tests\test_concurrent_syscalls.exe tests\test_concurrent_syscalls.cpp
if errorlevel 1 exit /b 1
cl /std:c++20 /EHsc /Zi /W4 /DUNICODE /D_UNICODE /Fe:tests\test_registry.exe tests\test_registry.cpp Advapi32.lib
if errorlevel 1 exit /b 1
cl /std:c++20 /EHsc /Zi /W4 /DUNICODE /D_UNICODE /Fe:tests\test_sections.exe tests\test_sections.cpp
if errorlevel 1 exit /b 1
cl /std:c++20 /EHsc /Zi /W4 /DUNICODE /D_UNICODE /Fe:tests\test_sync.exe tests\test_sync.cpp
if errorlevel 1 exit /b 1
cl /std:c++20 /EHsc /Zi /W4 /DUNICODE /D_UNICODE /Fe:tests\test_relative_oa.exe tests\test_relative_oa.cpp
if errorlevel 1 exit /b 1
cl /std:c++20 /EHsc /Zi /W4 /DUNICODE /D_UNICODE /Fe:tests\test_direct_syscall.exe tests\test_direct_syscall.cpp
if errorlevel 1 exit /b 1
cl /std:c++20 /EHsc /Zi /W4 /DUNICODE /D_UNICODE /Fe:tests\test_minidump_exception.exe tests\test_minidump_exception.cpp
if errorlevel 1 exit /b 1
cl /std:c++20 /EHsc /Zi /W4 /DUNICODE /D_UNICODE /Fe:tests\test_privacy.exe tests\test_privacy.cpp
if errorlevel 1 exit /b 1
