// Shared input splitting for the frame/packet harnesses (mayhem/ layer, not upstream code).
#ifndef MAYHEM_FUZZ_CHUNKS_HPP
#define MAYHEM_FUZZ_CHUNKS_HPP
#include <cstddef>
#include <cstdint>
#include <vector>

namespace MayhemFuzz {
// Input layout: a sequence of [2-byte big-endian length][bytes]; a short last chunk is truncated.
// Each chunk is handed to `fn` as an exact-size heap copy, so ASan sees any read past its end.
template <typename Fn>
void forEachChunk(const uint8_t* data, size_t size, Fn fn) {
    size_t pos = 0;
    while (pos + 2 <= size) {
        size_t len = (static_cast<size_t>(data[pos]) << 8) | data[pos + 1];
        pos += 2;
        if (len > size - pos) {
            len = size - pos;
        }
        std::vector<uint8_t> chunk(data + pos, data + pos + len);
        fn(chunk);
        pos += len;
    }
}

// Heap buffers handed out on a component's allocate port; all freed when the pool is destroyed.
struct BufferPool {
    std::vector<uint8_t*> blocks;
    uint8_t* get(size_t size) {
        uint8_t* p = new uint8_t[size == 0 ? 1 : size];
        blocks.push_back(p);
        return p;
    }
    ~BufferPool() {
        for (uint8_t* p : blocks) {
            delete[] p;
        }
    }
};
}  // namespace MayhemFuzz
#endif
