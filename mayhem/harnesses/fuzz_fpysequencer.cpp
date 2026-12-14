// Fuzz Svc::FpySequencer on an uplinked Fpy sequence file: the RUN command loads and validates it
// (header, argument specs, statements, CRC footer) and then executes its directives, with the
// harness acknowledging dispatched commands and ticking checkTimers with an advancing clock.
//
// Input layout: byte 0 = flags; the rest is the sequence file. Flag bit 0 set => the harness
// overwrites the 4-byte CRC footer with the CRC the validator computes (Utils::Hash over the rest of
// the file), so mutations reach the directive parsers/executor; clear => file used verbatim.
#include <FpySequencerTesterBase.hpp>
#include <Fw/Types/MallocAllocator.hpp>
#include <Svc/FpySequencer/FpySequencer.hpp>
#include <Utils/Hash/Hash.hpp>
#include <vector>
#include "fuzz_common.hpp"

namespace Svc {
// Named FpySequencerTester: the component and its autocoded base befriend that class.
class FpySequencerTester : public FpySequencerTesterBase {
  public:
    FpySequencer component;
    Fw::MallocAllocator allocator;
    bool cmdPending = false;
    U32 cmdContext = 0;

    FpySequencerTester() : FpySequencerTesterBase("FpySequencerTester", 64), component("FpySequencer") {
        this->init();
        this->component.init(10, 0);
        this->connect_to_cmdIn(0, this->component.get_cmdIn_InputPort(0));
        this->component.set_cmdRegOut_OutputPort(0, this->get_from_cmdRegOut(0));
        this->component.set_cmdResponseOut_OutputPort(0, this->get_from_cmdResponseOut(0));
        this->component.set_logOut_OutputPort(0, this->get_from_logOut(0));
#if FW_ENABLE_TEXT_LOGGING == 1
        this->component.set_logTextOut_OutputPort(0, this->get_from_logTextOut(0));
#endif
        this->component.set_prmGet_OutputPort(0, this->get_from_prmGet(0));
        this->component.set_prmSet_OutputPort(0, this->get_from_prmSet(0));
        this->component.set_timeCaller_OutputPort(0, this->get_from_timeCaller(0));
        this->component.set_tlmOut_OutputPort(0, this->get_from_tlmOut(0));
        this->connect_to_checkTimers(0, this->component.get_checkTimers_InputPort(0));
        this->connect_to_cmdResponseIn(0, this->component.get_cmdResponseIn_InputPort(0));
        this->connect_to_pingIn(0, this->component.get_pingIn_InputPort(0));
        this->connect_to_seqCancelIn(0, this->component.get_seqCancelIn_InputPort(0));
        this->connect_to_seqRunIn(0, this->component.get_seqRunIn_InputPort(0));
        this->connect_to_tlmWrite(0, this->component.get_tlmWrite_InputPort(0));
        this->component.set_cmdOut_OutputPort(0, this->get_from_cmdOut(0));
        this->component.set_getParam_OutputPort(0, this->get_from_getParam(0));
        this->component.set_getTlmChan_OutputPort(0, this->get_from_getTlmChan(0));
        this->component.set_pingOut_OutputPort(0, this->get_from_pingOut(0));
        this->component.set_seqDoneOut_OutputPort(0, this->get_from_seqDoneOut(0));
        this->component.set_seqStartOut_OutputPort(0, this->get_from_seqStartOut(0));
        for (FwIndexType i = 0; i < 5; i++) {
            this->component.set_serialOut_OutputPort(i, this->get_from_serialOut(i));
        }
        this->component.allocateBuffer(0, this->allocator, 64 * 1024);
        this->component.regCommands();
    }

    void textLogIn(FwEventIdType, const Fw::Time&, const Fw::LogSeverity, const Fw::TextLogString& text) override {
        if (getenv("FPRIME_FUZZ_VERBOSE") != nullptr) {
            fprintf(stderr, "EVR: %s\n", text.toChar());
        }
    }

    void from_cmdOut_handler(FwIndexType, Fw::ComBuffer&, U32 context) override {
        this->cmdPending = true;
        this->cmdContext = context;
    }

    void dispatchAll() {
        // Bounded: a sequence can keep re-queueing directives.
        for (int i = 0; i < 256 && this->component.m_queue.getMessagesAvailable() > 0; i++) {
            this->component.doDispatch();
        }
        this->clearHistory();
    }

    void run(const std::string& path) {
        this->setTestTime(Fw::Time(TimeBase::TB_WORKSTATION_TIME, 0, 0, 0));
        this->sendCmd_RUN(0, 1, Fw::String(path.c_str()), BlockState::NO_BLOCK);
        this->dispatchAll();
        for (U32 step = 1; step <= 32; step++) {
            if (this->cmdPending) {
                this->cmdPending = false;
                this->invoke_to_cmdResponseIn(0, this->component.m_runtime.currentCmdOpcode, this->cmdContext,
                                              Fw::CmdResponse::OK);
                this->dispatchAll();
            }
            this->setTestTime(Fw::Time(TimeBase::TB_WORKSTATION_TIME, 0, step, step * 1000));
            this->invoke_to_checkTimers(0, 0);
            this->dispatchAll();
        }
        // Back to IDLE for the next input.
        this->sendCmd_CANCEL(0, 2);
        this->dispatchAll();
        this->cmdPending = false;
    }
};
}  // namespace Svc

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    static Svc::FpySequencerTester* tester = new Svc::FpySequencerTester();
    static const std::string path = MayhemFuzz::scratchPath("seq.bin");
    if (size < 1) {
        return 0;
    }
    std::vector<U8> file(data + 1, data + size);
    if ((data[0] & 1) != 0 && file.size() > 4) {
        Utils::Hash crc;
        crc.init();
        crc.update(file.data(), file.size() - 4);
        U32 v = 0;
        crc.finalize(v);
        U8* out = &file[file.size() - 4];
        out[0] = static_cast<U8>(v >> 24);
        out[1] = static_cast<U8>(v >> 16);
        out[2] = static_cast<U8>(v >> 8);
        out[3] = static_cast<U8>(v);
    }
    MayhemFuzz::writeFile(path, file.data(), file.size());
    tester->run(path);
    return 0;
}
