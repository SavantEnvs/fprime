// Fuzz Svc::Ccsds::AosDeframer: CCSDS AOS transfer frames (CCSDS 732.0-B) arriving on dataIn, through
// header validation, the FECF (CRC-16) trailer and M_PDU packet extraction/reassembly across frames.
// Input layout: byte 0 = flags (bit 0: frames carry a FECF trailer), then a sequence of
// [2-byte big-endian length][frame bytes]; each frame is one dataIn call. Configured like upstream's
// UT default: 256-byte fixed frames, the ComCfg spacecraft ID, VCID 0, SPP and EPP extraction.
// Packet buffers come from heap allocations on the allocate port. Extracted packets on dataOut are
// dropped rather than recorded (as are events and telemetry): one frame can emit more of them than the
// tester's fixed-size histories hold. A fresh component per input, so
// reassembly state never crosses inputs.
#include <AosDeframerTesterBase.hpp>
#include <Svc/Ccsds/AosDeframer/AosDeframer.hpp>
#include <memory>
#include "fuzz_chunks.hpp"

namespace Svc {
namespace Ccsds {
// Named AosDeframerTester: the autocoded component base befriends that class.
class AosDeframerTester : public AosDeframerTesterBase {
  public:
    MayhemFuzz::BufferPool pool;  // declared before the component: outlives it
    AosDeframer component;
    explicit AosDeframerTester(bool fecf) : AosDeframerTesterBase("AosDeframerTester", 64), component("AosDeframer") {
        this->init();
        this->component.init(0);
        // logOut/logTextOut/tlmOut stay unconnected: the autocoded log_*/tlmWrite_* skip an unconnected
        // port, and recording them would overflow the tester's fixed-size history within one chunk.
        this->component.set_timeCaller_OutputPort(0, this->get_from_timeCaller(0));
        this->connect_to_dataIn(0, this->component.get_dataIn_InputPort(0));
        this->connect_to_dataReturnIn(0, this->component.get_dataReturnIn_InputPort(0));
        this->component.set_allocate_OutputPort(0, this->get_from_allocate(0));
        this->component.set_dataOut_OutputPort(0, this->get_from_dataOut(0));
        this->component.set_dataReturnOut_OutputPort(0, this->get_from_dataReturnOut(0));
        this->component.set_deallocate_OutputPort(0, this->get_from_deallocate(0));
        this->component.set_errorNotify_OutputPort(0, this->get_from_errorNotify(0));
        this->component.configure(256, fecf, ComCfg::SpacecraftId, 0,
                                  PvnBitfield::SPP_MASK | PvnBitfield::EPP_MASK);
    }
    Fw::Buffer from_allocate_handler(FwIndexType, FwSizeType size) override {
        if (size > 65536) {
            return Fw::Buffer();  // allocation failure path, as a bounded buffer manager would
        }
        return Fw::Buffer(this->pool.get(size), static_cast<Fw::Buffer::SizeType>(size));
    }
    // Output ports are not recorded: their histories are fixed-size and one frame can hit them many times.
    void from_dataOut_handler(FwIndexType, Fw::Buffer&, const ComCfg::FrameContext&) override {}
    void from_dataReturnOut_handler(FwIndexType, Fw::Buffer&, const ComCfg::FrameContext&) override {}
    void from_deallocate_handler(FwIndexType, Fw::Buffer&) override {}
    void from_errorNotify_handler(FwIndexType, const Svc::Ccsds::FrameError&) override {}
    void feed(std::vector<U8>& frame) {
        Fw::Buffer buffer(frame.data(), static_cast<Fw::Buffer::SizeType>(frame.size()));
        ComCfg::FrameContext context;
        this->invoke_to_dataIn(0, buffer, context);
        this->clearHistory();
    }
};
}  // namespace Ccsds
}  // namespace Svc

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1) {
        return 0;
    }
    std::unique_ptr<Svc::Ccsds::AosDeframerTester> tester(new Svc::Ccsds::AosDeframerTester((data[0] & 1) != 0));
    MayhemFuzz::forEachChunk(data + 1, size - 1, [&](std::vector<U8>& f) { tester->feed(f); });
    return 0;
}
