// Fuzz Svc::Ccsds::SpacePacketDeframer: CCSDS Space Packets (CCSDS 133.0-B) arriving on dataIn, as
// the TC deframer hands them over: primary header, packet length and APID handling.
// Input layout: a sequence of [2-byte big-endian length][packet bytes]; each packet is one dataIn
// call. validateApidSeqCount (the ApidManager's port) answers with the packet's own sequence count
// from the default handler. A fresh component per input: no state crosses inputs.
#include <SpacePacketDeframerTesterBase.hpp>
#include <Svc/Ccsds/SpacePacketDeframer/SpacePacketDeframer.hpp>
#include <memory>
#include "fuzz_chunks.hpp"

namespace Svc {
namespace Ccsds {
// Named SpacePacketDeframerTester: the autocoded component base befriends that class.
class SpacePacketDeframerTester : public SpacePacketDeframerTesterBase {
  public:
    SpacePacketDeframer component;
    SpacePacketDeframerTester()
        : SpacePacketDeframerTesterBase("SpacePacketDeframerTester", 64), component("SpacePacketDeframer") {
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
        this->component.set_validateApidSeqCount_OutputPort(0, this->get_from_validateApidSeqCount(0));
    }
    U16 from_validateApidSeqCount_handler(FwIndexType, const ComCfg::Apid&, U16 sequenceCount) override {
        return sequenceCount;
    }
    void feed(std::vector<U8>& packet) {
        Fw::Buffer buffer(packet.data(), static_cast<Fw::Buffer::SizeType>(packet.size()));
        ComCfg::FrameContext context;
        this->invoke_to_dataIn(0, buffer, context);
        this->clearHistory();
    }
};
}  // namespace Ccsds
}  // namespace Svc

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::unique_ptr<Svc::Ccsds::SpacePacketDeframerTester> tester(new Svc::Ccsds::SpacePacketDeframerTester());
    MayhemFuzz::forEachChunk(data, size, [&](std::vector<U8>& p) { tester->feed(p); });
    return 0;
}
