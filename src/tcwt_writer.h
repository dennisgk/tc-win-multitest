#pragma once
#include "tcwt_format.h"
#include <fstream>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

class TcwtWriter {
public:
    bool open(const std::wstring& path, uint64_t flags);
    void close(bool finalized);
    bool good() const { return out_.good(); }
    void set_suppress_blob_contents(bool suppress) { suppressBlobContents_ = suppress; }
    uint32_t sid(const std::string& s);
    uint64_t write_record(uint16_t type, const std::vector<uint8_t>& payload, uint16_t flags = 0);
    TCWT_BLOB_REF write_blob(uint64_t source, uint64_t requested, uint32_t status, const std::vector<uint8_t>& bytes);
    TCWT_BLOB_REF write_blob_ex(uint64_t source, uint64_t requested, uint32_t status, const std::vector<uint8_t>& bytes, const std::string& reason, const std::string& sourceLabel);
    void write_text_record(uint16_t type, const std::string& message);
private:
    void write_string_table();
    std::ofstream out_;
    TCWT_FILE_HEADER header_{};
    uint64_t seq_ = 0;
    uint64_t nextBlob_ = 1;
    bool wroteStrings_ = false;
    std::vector<std::string> strings_{""};
    std::unordered_map<std::string, uint32_t> stringIds_;
    std::map<std::string, TCWT_BLOB_REF> blobByHash_;
    bool suppressBlobContents_ = false;
};
