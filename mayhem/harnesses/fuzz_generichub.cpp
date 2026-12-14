// Fuzz Svc::GenericHub's receive side: buffers arriving from the transport driver on fromBufferDriver
// (the bytes another deployment, or the link, sent). The hub unpacks [type][port][size][payload] and
// deserializes events, telemetry channels, command buffers + context and command responses from it.
// Input layout: a sequence of [2-byte big-endian length][bytes]; each chunk is one fromBufferDriver
// call on an exact-size heap copy. Every output port is connected to a no-op handler, so the hub
// takes its "connected" paths; nothing is recorded (the tester's port histories are fixed-size).
// A fresh component per input; the hub keeps no state between buffers anyway.
#include <GenericHubTesterBase.hpp>
#include <Svc/GenericHub/GenericHub.hpp>
#include <memory>
#include "fuzz_chunks.hpp"

namespace Svc {
// Named GenericHubTester: the autocoded component base befriends that class.
class GenericHubTester : public GenericHubTesterBase {
  public:
    GenericHub component;
    GenericHubTester() : GenericHubTesterBase("GenericHubTester", 8), component("GenericHub") {
        this->init();
        this->component.init(0);
        this->connect_to_fromBufferDriver(0, this->component.get_fromBufferDriver_InputPort(0));
        this->component.set_fromBufferDriverReturn_OutputPort(0, this->get_from_fromBufferDriverReturn(0));
        this->component.set_eventOut_OutputPort(0, this->get_from_eventOut(0));
        this->component.set_tlmOut_OutputPort(0, this->get_from_tlmOut(0));
        for (FwIndexType i = 0; i < this->component.getNum_bufferOut_OutputPorts(); i++) {
            this->component.set_bufferOut_OutputPort(i, this->get_from_bufferOut(i));
        }
        for (FwIndexType i = 0; i < this->component.getNum_serialOut_OutputPorts(); i++) {
            this->component.set_serialOut_OutputPort(i, this->get_from_serialOut(i));
        }
        for (FwIndexType i = 0; i < this->component.getNum_cmdDispOut_OutputPorts(); i++) {
            this->component.set_cmdDispOut_OutputPort(i, this->get_from_cmdDispOut(i));
        }
        for (FwIndexType i = 0; i < this->component.getNum_cmdRespOut_OutputPorts(); i++) {
            this->component.set_cmdRespOut_OutputPort(i, this->get_from_cmdRespOut(i));
        }
    }
    void from_fromBufferDriverReturn_handler(FwIndexType, Fw::Buffer&) override {}
    void from_eventOut_handler(FwIndexType, FwEventIdType, Fw::Time&, const Fw::LogSeverity&, Fw::LogBuffer&) override {}
    void from_tlmOut_handler(FwIndexType, FwChanIdType, Fw::Time&, Fw::TlmBuffer&) override {}
    void from_bufferOut_handler(FwIndexType, Fw::Buffer&) override {}
    void from_serialOut_handler(FwIndexType, Fw::LinearBufferBase&) override {}
    void from_cmdDispOut_handler(FwIndexType, Fw::ComBuffer&, U32) override {}
    void from_cmdRespOut_handler(FwIndexType, FwOpcodeType, U32, const Fw::CmdResponse&) override {}
    void feed(std::vector<U8>& chunk) {
        Fw::Buffer buffer(chunk.data(), static_cast<Fw::Buffer::SizeType>(chunk.size()));
        this->invoke_to_fromBufferDriver(0, buffer);
        this->clearHistory();
    }
};
}  // namespace Svc

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::unique_ptr<Svc::GenericHubTester> tester(new Svc::GenericHubTester());
    MayhemFuzz::forEachChunk(data, size, [&](std::vector<U8>& c) { tester->feed(c); });
    return 0;
}
