// Fuzz Svc::CmdSequencer on an uplinked sequence file: CS_VALIDATE, then CS_RUN, then the
// record/time-tag execution loop driven by schedIn, through the component's own command ports.
//
// Built twice: the F Prime binary format (FPrimeSequence, the default) and, with -DFUZZ_AMPCS, the
// AMPCS format (AMPCSSequence: sequence file + a separate "<file>.CRC32" file).
//
// Input layout: byte 0 = flags; the rest is the sequence file. Flag bit 0 set => the harness
// writes the correct CRC (FPrime: overwrites the 4-byte trailer; AMPCS: the .CRC32 side file)
// so mutations reach the header/record parsers; clear => the file is used verbatim (FPrime) or the
// .CRC32 file is the first 4 bytes of the payload (AMPCS), so the CRC checks are fuzzed too.
#include <CmdSequencerTesterBase.hpp>
#include <Fw/Types/MallocAllocator.hpp>
#include <Svc/CmdSequencer/CmdSequencerImpl.hpp>
#include <Svc/CmdSequencer/formats/AMPCSSequence.hpp>
#include <cstring>
#include <vector>
#include "fuzz_common.hpp"

namespace Svc {
// Named CmdSequencerTester: the autocoded component base befriends that class (port/queue access).
class CmdSequencerTester : public Svc::CmdSequencerTesterBase {
  public:
    Svc::CmdSequencerComponentImpl component;
    Fw::MallocAllocator allocator;
#ifdef FUZZ_AMPCS
    Svc::AMPCSSequence ampcs;
#endif
    U32 pendingCmds = 0;

    CmdSequencerTester()
        : Svc::CmdSequencerTesterBase("CmdSequencerTester", 64),
          component("CmdSequencer")
#ifdef FUZZ_AMPCS
          ,
          ampcs(component)
#endif
    {
        this->init();
        this->component.init(10, 0);
        this->component.set_LogText_OutputPort(0, this->get_from_LogText(0));
        this->connect_to_cmdIn(0, this->component.get_cmdIn_InputPort(0));
        this->component.set_cmdRegOut_OutputPort(0, this->get_from_cmdRegOut(0));
        this->connect_to_cmdResponseIn(0, this->component.get_cmdResponseIn_InputPort(0));
        this->component.set_cmdResponseOut_OutputPort(0, this->get_from_cmdResponseOut(0));
        this->component.set_comCmdOut_OutputPort(0, this->get_from_comCmdOut(0));
        this->component.set_logOut_OutputPort(0, this->get_from_logOut(0));
        this->connect_to_pingIn(0, this->component.get_pingIn_InputPort(0));
        this->component.set_pingOut_OutputPort(0, this->get_from_pingOut(0));
        this->connect_to_schedIn(0, this->component.get_schedIn_InputPort(0));
        this->component.set_seqDone_OutputPort(0, this->get_from_seqDone(0));
        this->connect_to_seqRunIn(0, this->component.get_seqRunIn_InputPort(0));
        this->connect_to_seqDispatchIn(0, this->component.get_seqDispatchIn_InputPort(0));
        this->component.set_timeCaller_OutputPort(0, this->get_from_timeCaller(0));
        this->component.set_tlmOut_OutputPort(0, this->get_from_tlmOut(0));
#ifdef FUZZ_AMPCS
        this->component.setSequenceFormat(this->ampcs);
#endif
        this->component.allocateBuffer(100, this->allocator, 4096);
        static_cast<Svc::CmdSequencerComponentBase&>(this->component).preamble();
        this->component.setTimeout(100);
        this->component.regCommands();
    }

    void textLogIn(FwEventIdType, const Fw::Time&, const Fw::LogSeverity, const Fw::TextLogString& text) override {
        if (getenv("FPRIME_FUZZ_VERBOSE") != nullptr) {
            fprintf(stderr, "EVR: %s\n", text.toChar());
        }
    }

    void from_comCmdOut_handler(FwIndexType, Fw::ComBuffer&, U32) override { this->pendingCmds++; }

    void dispatchAll() {
        // Dispatch exactly the queued messages (doDispatch blocks on an empty queue).
        Svc::CmdSequencerComponentBase& base = this->component;
        while (base.m_queue.getMessagesAvailable() > 0) {
            base.doDispatch();
        }
        this->clearHistory();
    }

    void run(const std::string& path) {
        Fw::String name(path.c_str());
        this->setTestTime(Fw::Time(TimeBase::TB_WORKSTATION_TIME, 0, 0));
        this->sendCmd_CS_VALIDATE(0, 1, name);
        this->dispatchAll();
        this->sendCmd_CS_RUN(0, 2, name, Svc::BlockState::NO_BLOCK);
        this->dispatchAll();
        // Execute up to 64 steps: acknowledge each dispatched command, tick the clock.
        for (U32 step = 1; step <= 64; step++) {
            while (this->pendingCmds > 0) {
                this->pendingCmds--;
                this->invoke_to_cmdResponseIn(0, 0, 0, Fw::CmdResponse::OK);
                this->dispatchAll();
            }
            this->setTestTime(Fw::Time(TimeBase::TB_WORKSTATION_TIME, step, step * 1000));
            this->invoke_to_schedIn(0, 0);
            this->dispatchAll();
        }
        // Return the component to IDLE for the next input.
        this->sendCmd_CS_CANCEL(0, 3);
        this->dispatchAll();
        this->pendingCmds = 0;
    }
};
}  // namespace Svc

namespace {
Svc::CmdSequencerTester* harness = nullptr;

void putCrc(U8* out, const U8* data, size_t size) {
    Svc::CmdSequencerComponentImpl::FPrimeSequence::CRC crc;
    crc.init();
    if (size > 0) {  // CRC::update asserts on a null buffer (an empty vector's data())
        crc.update(data, size);
    }
    U32 v = crc.finalize();
    out[0] = static_cast<U8>(v >> 24);
    out[1] = static_cast<U8>(v >> 16);
    out[2] = static_cast<U8>(v >> 8);
    out[3] = static_cast<U8>(v);
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (harness == nullptr) {
        harness = new Svc::CmdSequencerTester();
    }
    if (size < 1) {
        return 0;
    }
    const bool fixCrc = (data[0] & 1) != 0;
    std::vector<U8> file(data + 1, data + size);
    static const std::string path = MayhemFuzz::scratchPath("seq.bin");
#ifdef FUZZ_AMPCS
    static const std::string crcPath = path + ".CRC32";
    U8 crcBytes[4] = {0, 0, 0, 0};
    size_t crcLen = 0;
    if (fixCrc) {
        putCrc(crcBytes, file.data(), file.size());
        crcLen = 4;
    } else {
        crcLen = file.size() < 4 ? file.size() : 4;
        if (crcLen > 0) {
            memcpy(crcBytes, file.data(), crcLen);
        }
        file.erase(file.begin(), file.begin() + static_cast<long>(crcLen));
    }
    MayhemFuzz::writeFile(crcPath, crcBytes, crcLen);
#else
    if (fixCrc && file.size() >= 4) {
        putCrc(&file[file.size() - 4], file.data(), file.size() - 4);
    }
#endif
    MayhemFuzz::writeFile(path, file.data(), file.size());
    harness->run(path);
    return 0;
}
