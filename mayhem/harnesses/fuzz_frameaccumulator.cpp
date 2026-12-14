// Fuzz Svc::FrameAccumulator with the F Prime frame detector (FprimeFrameDetector): the raw uplink
// byte stream as a byte-stream driver delivers it, in arbitrary pieces, on dataIn. The component
// accumulates the pieces in its ring buffer, scans for the start word, reads the length and checks the
// CRC trailer, and emits each detected frame on dataOut.
// Input layout: a sequence of [2-byte big-endian length][bytes]; each piece is one dataIn call.
// Ring buffer of 2048 bytes (as upstream's UT); frame buffers come from heap allocations on
// bufferAllocate. A fresh component per input: the ring buffer never carries bytes across inputs.
#include <FrameAccumulatorTesterBase.hpp>
#include <Fw/Types/MallocAllocator.hpp>
#include <Svc/FrameAccumulator/FrameAccumulator.hpp>
#include <Svc/FrameAccumulator/FrameDetector/FprimeFrameDetector.hpp>
#include <memory>
#include "fuzz_chunks.hpp"

namespace Svc {
// Named FrameAccumulatorTester: the autocoded component base befriends that class.
class FrameAccumulatorTester : public FrameAccumulatorTesterBase {
  public:
    MayhemFuzz::BufferPool pool;  // declared before the component: outlives it
    Fw::MallocAllocator mallocator;
    FrameDetectors::FprimeFrameDetector detector;
    FrameAccumulator component;
    FrameAccumulatorTester() : FrameAccumulatorTesterBase("FrameAccumulatorTester", 64), component("FrameAccumulator") {
        this->init();
        this->component.init(0);
        // logOut/logTextOut/tlmOut stay unconnected: the autocoded log_*/tlmWrite_* skip an unconnected
        // port, and recording them would overflow the tester's fixed-size history within one chunk.
        this->component.set_timeCaller_OutputPort(0, this->get_from_timeCaller(0));
        this->connect_to_dataIn(0, this->component.get_dataIn_InputPort(0));
        this->connect_to_dataReturnIn(0, this->component.get_dataReturnIn_InputPort(0));
        this->component.set_bufferAllocate_OutputPort(0, this->get_from_bufferAllocate(0));
        this->component.set_bufferDeallocate_OutputPort(0, this->get_from_bufferDeallocate(0));
        this->component.set_dataOut_OutputPort(0, this->get_from_dataOut(0));
        this->component.set_dataReturnOut_OutputPort(0, this->get_from_dataReturnOut(0));
        this->component.configure(this->detector, 1, this->mallocator, 2048);
    }
    ~FrameAccumulatorTester() { this->component.cleanup(); }
    Fw::Buffer from_bufferAllocate_handler(FwIndexType, FwSizeType size) override {
        return Fw::Buffer(this->pool.get(size), static_cast<Fw::Buffer::SizeType>(size));
    }
    // Not recorded: one piece can complete more frames than the tester's fixed-size port history holds.
    void from_dataOut_handler(FwIndexType, Fw::Buffer&, const ComCfg::FrameContext&) override {}
    void from_bufferDeallocate_handler(FwIndexType, Fw::Buffer&) override {}
    void feed(std::vector<U8>& piece) {
        Fw::Buffer buffer(piece.data(), static_cast<Fw::Buffer::SizeType>(piece.size()));
        ComCfg::FrameContext context;
        this->invoke_to_dataIn(0, buffer, context);
        this->clearHistory();
    }
};
}  // namespace Svc

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::unique_ptr<Svc::FrameAccumulatorTester> tester(new Svc::FrameAccumulatorTester());
    MayhemFuzz::forEachChunk(data, size, [&](std::vector<U8>& p) { tester->feed(p); });
    return 0;
}
