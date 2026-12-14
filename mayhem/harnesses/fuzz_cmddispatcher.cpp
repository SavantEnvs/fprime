// Fuzz Svc::CommandDispatcherImpl: command packets arriving on seqCmdBuff, the port the uplink
// (FprimeRouter / GenericHub) and the sequencers feed. Each buffer goes through Fw::CmdPacket
// deserialization, the opcode table and the sequence tracker; the dispatcher's own commands
// (NO_OP, NO_OP_STRING, TEST_CMD_1, CLEAR_TRACKING) are wired back to its CmdDisp port as in a
// deployment, so their argument buffers are deserialized too. Two more opcodes are registered on
// compCmdSend[0], answered with OK, and every response travels back through compCmdStat.
// Input layout: a sequence of [2-byte big-endian length][bytes]; each chunk is one seqCmdBuff call
// (context = chunk index), then the component queue is drained. A fresh component per input.
#include <CommandDispatcherTesterBase.hpp>
#include <Svc/CmdDispatcher/CommandDispatcherImpl.hpp>
#include <memory>
#include "fuzz_chunks.hpp"

namespace Svc {
// Named CommandDispatcherTester: the autocoded component base befriends that class.
class CommandDispatcherTester : public CommandDispatcherTesterBase {
  public:
    CommandDispatcherImpl component;
    CommandDispatcherTester() : CommandDispatcherTesterBase("CommandDispatcherTester", 8), component("CmdDisp") {
        this->init();
        this->component.init(10, 0);
        this->connect_to_seqCmdBuff(0, this->component.get_seqCmdBuff_InputPort(0));
        this->connect_to_compCmdStat(0, this->component.get_compCmdStat_InputPort(0));
        this->connect_to_compCmdReg(0, this->component.get_compCmdReg_InputPort(0));
        this->component.set_compCmdSend_OutputPort(0, this->get_from_compCmdSend(0));
        this->component.set_seqCmdStatus_OutputPort(0, this->get_from_seqCmdStatus(0));
        // The dispatcher's own commands, wired as in a deployment (and upstream's UT).
        this->component.set_CmdReg_OutputPort(0, this->component.get_compCmdReg_InputPort(1));
        this->component.set_CmdStatus_OutputPort(0, this->component.get_compCmdStat_InputPort(0));
        this->component.set_compCmdSend_OutputPort(1, this->component.get_CmdDisp_InputPort(0));
        // Log/LogText/Tlm stay unconnected: nothing is recorded (fixed-size tester histories).
        this->component.regCommands();
        this->invoke_to_compCmdReg(0, 0x100);
        this->invoke_to_compCmdReg(0, 0x101);
        this->drain();
    }
    // deinit() tears down the component's message queue (its storage is not freed otherwise).
    ~CommandDispatcherTester() { this->component.deinit(); }
    void from_compCmdSend_handler(FwIndexType, FwOpcodeType opCode, U32 cmdSeq, Fw::CmdArgBuffer&) override {
        this->invoke_to_compCmdStat(0, opCode, cmdSeq, Fw::CmdResponse::OK);
    }
    void from_seqCmdStatus_handler(FwIndexType, FwOpcodeType, U32, const Fw::CmdResponse&) override {}
    void drain() {
        while (this->component.m_queue.getMessagesAvailable() > 0) {
            this->component.doDispatch();
        }
        this->clearHistory();
    }
    void feed(std::vector<U8>& chunk, U32 context) {
        // Fw::ComBuffer's contract: it holds at most FW_COM_BUFFER_MAX_SIZE bytes (the constructor asserts).
        if (chunk.size() > FW_COM_BUFFER_MAX_SIZE) {
            chunk.resize(FW_COM_BUFFER_MAX_SIZE);
        }
        // An empty chunk is an empty ComBuffer (setBuff asserts on the null data() of an empty vector).
        Fw::ComBuffer buffer;
        if (!chunk.empty()) {
            buffer.setBuff(chunk.data(), static_cast<FwSizeType>(chunk.size()));
        }
        this->invoke_to_seqCmdBuff(0, buffer, context);
        this->drain();
    }
};
}  // namespace Svc

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::unique_ptr<Svc::CommandDispatcherTester> tester(new Svc::CommandDispatcherTester());
    U32 context = 0;
    MayhemFuzz::forEachChunk(data, size, [&](std::vector<U8>& c) { tester->feed(c, context++); });
    return 0;
}
