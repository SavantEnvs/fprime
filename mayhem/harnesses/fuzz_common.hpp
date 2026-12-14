// Shared helpers for the F Prime fuzz harnesses (mayhem/ layer, not upstream code).
#ifndef MAYHEM_FUZZ_COMMON_HPP
#define MAYHEM_FUZZ_COMMON_HPP
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <string>
#include <unistd.h>

namespace MayhemFuzz {
// A per-process scratch file under $TMPDIR (fallback /tmp); the name is fixed for the process so
// every input overwrites the previous one (no state carried between inputs through the file).
inline std::string scratchDir() {
    const char* dir = getenv("TMPDIR");
    if (dir == nullptr || dir[0] == '\0') {
        dir = "/tmp";
    }
    return std::string(dir);
}

inline std::string scratchPath(const char* suffix) {
    const std::string d = scratchDir();
    const char* dir = d.c_str();
    char buf[256];
    snprintf(buf, sizeof buf, "%s/fprime_fuzz_%d_%s", dir, static_cast<int>(getpid()), suffix);
    return std::string(buf);
}

inline bool writeFile(const std::string& path, const uint8_t* data, size_t size) {
    FILE* f = fopen(path.c_str(), "wb");
    if (f == nullptr) {
        return false;
    }
    bool ok = (size == 0) || (fwrite(data, 1, size, f) == size);
    fclose(f);
    return ok;
}
}  // namespace MayhemFuzz
#endif
