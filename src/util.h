#pragma once
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

std::string narrow(const std::wstring& s);
std::wstring widen(const std::string& s);
std::wstring lower_w(std::wstring s);
std::wstring basename_w(const std::wstring& s);
uint64_t qpc_now();
uint64_t filetime_now();
std::string hex64(uint64_t v);
std::wstring join_command_line(const std::vector<std::wstring>& args);
void append_bytes(std::vector<uint8_t>& out, const void* data, size_t size);
template<class T> void append_pod(std::vector<uint8_t>& out, const T& v) { append_bytes(out, &v, sizeof(v)); }
void append_u32_string(std::vector<uint8_t>& out, const std::string& s);
uint64_t parse_u64(const std::wstring& s, bool* ok = nullptr);
