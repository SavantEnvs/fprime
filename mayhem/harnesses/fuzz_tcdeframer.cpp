// Fuzz Svc::Ccsds::TcDeframer: CCSDS TC transfer frames (CCSDS 232.0-B) arriving on dataIn, as the
// frame accumulator hands them over, through header/length/SCID/VCID checks and the CRC-16 trailer.
// Input layout: a sequence of [2-byte big-endian length][frame bytes]; each frame is one dataIn call.
// Default configuration (the spacecraft ID from ComCfg.fpp, every VCID accepted), as a deployment
// that does not call configure() gets. A fresh component per input: no state crosses inputs.
#include <TcDeframerTesterBase.hpp>
#include <Svc/Ccsds/TcDeframer/TcDeframer.hpp>
#include <memory>
#include "fuzz_chunks.hpp"

namespace Svc {
namespace Ccsds {
// Named TcDeframerTester: the autocoded component base befriends that class.
class TcDeframerTester : public TcDeframerTesterBase {
  public:
    TcDeframer component;
    TcDeframerTester() : TcDeframerTesterBase("TcDeframerTester", 64), component("TcDeframer") {
        this->init();
        this->component.init(0);
        // logOut/logTextOut/tlmOut stay unconnected: the autocoded log_*/tlmWrite_* skip an unconnected
        // port, and recording them would overflow the tester's fixed-size history within one chunk.
        this->component.set_timeCaller_OutputPort(0, this->get_from_timeCaller(0));
        this->connect_to_dataIn(0, this->component.get_dataIn_InputPort(0));
        this->connect_to_dataReturnIn(0, this->component.get_dataReturnIn_InputPort(0));
        this->component.set_dataOut_OutputPort(0, this->get_from_dataOut(0));
        this->component.set_dataReturnOut_OutputPort(0, this->get_from_dataReturnOut(0));
        this->component.set_errorNotify_OutputPort(0, this->get_from_errorNotify(0));
    }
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
    std::unique_ptr<Svc::Ccsds::TcDeframerTester> tester(new Svc::Ccsds::TcDeframerTester());
    MayhemFuzz::forEachChunk(data, size, [&](std::vector<U8>& f) { tester->feed(f); });
    return 0;
}
