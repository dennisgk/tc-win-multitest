#pragma once
#include "tcwt_format.h"
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

struct ReadRecord {
    uint64_t offset = 0;
    TCWT_RECORD_HEADER header{};
    std::vector<uint8_t> payload;
};

struct ValidateResult {
    bool valid = false;
    uint64_t count = 0;
    uint64_t first_error_offset = 0;
    std::string error;
};

class TcwtReader {
public:
    bool open(const std::wstring& path, std::string* error);
    const TCWT_FILE_HEADER& header() const { return header_; }
    bool next(ReadRecord& rec, std::string* error);
    const std::unordered_map<uint32_t, std::string>& strings() const { return strings_; }
private:
    void absorb_strings(const ReadRecord& rec);
    FILE* f_ = nullptr;
    TCWT_FILE_HEADER header_{};
    uint64_t pos_ = 0;
    std::unordered_map<uint32_t, std::string> strings_;
};

ValidateResult validate_trace(const std::wstring& path);
int inspect_trace(const std::wstring& path, uint64_t limit, const std::wstring& syscallSpec, bool json, bool verbose, bool replayReadiness, bool objects, bool paths, bool handles, bool gaps, bool blobs, uint32_t threadFilter);
