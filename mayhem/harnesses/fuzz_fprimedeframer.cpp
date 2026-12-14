// Fuzz Svc::FprimeDeframer: uplink frames (start word, length, payload, CRC trailer) arriving on
// its dataIn port, as a FrameAccumulator would hand them over.
// Input layout: a sequence of [2-byte big-endian length][frame bytes]; each frame is one dataIn call.
#include <FprimeDeframerTesterBase.hpp>
#include <Svc/FprimeDeframer/FprimeDeframer.hpp>
#include <vector>

namespace Svc {
// Named FprimeDeframerTester: the autocoded component base befriends that class.
class FprimeDeframerTester : public FprimeDeframerTesterBase {
  public:
    FprimeDeframer component;
    FprimeDeframerTester() : FprimeDeframerTesterBase("FprimeDeframerTester", 64), component("FprimeDeframer") {
        this->init();
        this->component.init(0);
        // logOut/logTextOut/tlmOut stay unconnected: the autocoded log_*/tlmWrite_* skip an unconnected
        // port, and recording them would overflow the tester's fixed-size history within one chunk.
        this->component.set_timeCaller_OutputPort(0, this->get_from_timeCaller(0));
        this->connect_to_dataIn(0, this->component.get_dataIn_InputPort(0));
        this->connect_to_dataReturnIn(0, this->component.get_dataReturnIn_InputPort(0));
        this->component.set_dataOut_OutputPort(0, this->get_from_dataOut(0));
        this->component.set_dataReturnOut_OutputPort(0, this->get_from_dataReturnOut(0));
    }
    void feed(U8* data, FwSizeType size) {
        Fw::Buffer buffer(data, static_cast<Fw::Buffer::SizeType>(size));
        ComCfg::FrameContext context;
        this->invoke_to_dataIn(0, buffer, context);
        this->clearHistory();
    }
};
}  // namespace Svc

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    static Svc::FprimeDeframerTester* tester = new Svc::FprimeDeframerTester();
    size_t pos = 0;
    while (pos + 2 <= size) {
        size_t len = (static_cast<size_t>(data[pos]) << 8) | data[pos + 1];
        pos += 2;
        if (len > size - pos) {
            len = size - pos;
        }
        // Exact-size heap copy so ASan sees any read past the frame.
        std::vector<U8> frame(data + pos, data + pos + len);
        tester->feed(frame.data(), frame.size());
        pos += len;
    }
    return 0;
}
